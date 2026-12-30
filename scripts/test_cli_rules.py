#!/usr/bin/env python3
"""
Verify Format 2 recording rules (`pl-cli recording allow`, `pl-cli recording seal`,
`serve`, `replay`) and `pl-cli recording diff` across TCP, UDP, and on POSIX PTY.

Covers:
  1. Recorded bench scale (request: sequence number + CRC-16; reply: echoed sequence,
     UTC clock, weight, CRC-16) plus `values`, `hex`, `xor`, `sum`, `crc8`, binary BE/LE.
  2. `pl-cli replay` with rules: passes with `byte_exact=false` and `allowed_differences > 0`
     across TCP, UDP, and PTY; fails with exit 3 on out-of-rule byte or bad checksum.
  3. `pl-cli serve` with rules: echoes live sequence number, fills UTC time, computes
     checksum before `--fault`, handles requests in small pieces over TCP/PTY, handles
     `--loop` over TCP/UDP/PTY, treats exact repeat UDP datagrams as repetitions before
     trying rules (returning the same synthesized bytes), and fails with exit 3 + rule
     details on invalid digits, values, checksums, out-of-rule bytes, or truncated input.
  4. Hand-editing + `pl-cli recording seal`: unsealed edits fail; `seal` upgrades to
     format 2 and recomputes digests, but refuses changed recorded bytes; format 1 with
     rules and format 2 with unknown fields or rule kinds are refused; unknown options
     exit 2. A write that fails leaves the recording as it was.
  5. `pl-cli recording diff`: compares two 200-exchange recordings across a `--firmware`
     change, stays silent on fields allowed by old rules, finds the 1 changed reply,
     supports `--suggest`, added/removed exchanges, UDP, and exits 0/3/2.

Usage: test_cli_rules.py <path-to-pl-cli>
"""
from __future__ import annotations

import errno
import getpass
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_cli_serve import LoopServer, _configure_raw_pty, parse_ndjson_lines, write_verified_pairs_recording


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc


def crc8_smbus(data: bytes) -> int:
    crc = 0x00
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else ((crc << 1) & 0xFF)
    return crc


def make_scale_req(seq_num: int) -> bytes:
    body = f"SEQ={seq_num:04d} W? C=".encode("ascii")
    return body + f"{crc16_ccitt_false(body):04X}\r\n".encode("ascii")


def make_scale_rep(seq_num: int, hms: str, weight: str) -> bytes:
    body = f"SEQ={seq_num:04d} T={hms} W={weight} C=".encode("ascii")
    return body + f"{crc16_ccitt_false(body):04X}\r\n".encode("ascii")


def make_status_req(seq_num: int) -> bytes:
    body = f"SEQ={seq_num:04d} ST? X=".encode("ascii")
    return body + f"{crc8_smbus(body):02X}\r\n".encode("ascii")


def make_status_rep(seq_num: int, state: str) -> bytes:
    assert len(state) == 4
    body = f"SEQ={seq_num:04d} S={state} B=".encode("ascii")
    crc = crc16_ccitt_false(body)
    return body + struct.pack(">H", crc) + b"\r\n"


def verify_scale_rep(rep: bytes, expected_seq: int) -> None:
    assert len(rep) == 37 and rep.endswith(b"\r\n"), repr(rep)
    assert rep[:9] == f"SEQ={expected_seq:04d} ".encode("ascii"), repr(rep)
    hms = rep[11:19].decode("ascii")
    assert re.fullmatch(r"\d{2}:\d{2}:\d{2}", hms), f"bad UTC clock: {hms!r}"
    got_crc = rep[31:35].decode("ascii")
    want_crc = f"{crc16_ccitt_false(rep[:31]):04X}"
    assert got_crc == want_crc, f"CRC mismatch in reply {rep!r}: got {got_crc} want {want_crc}"


def verify_status_rep(rep: bytes, expected_seq: int) -> None:
    assert len(rep) == 22 and rep.endswith(b"\r\n"), repr(rep)
    assert rep[:9] == f"SEQ={expected_seq:04d} ".encode("ascii"), repr(rep)
    got_crc = struct.unpack(">H", rep[18:20])[0]
    want_crc = crc16_ccitt_false(rep[:18])
    assert got_crc == want_crc, f"binary BE CRC mismatch: got {got_crc:04X} want {want_crc:04X}"


def run_cli(cli_exe: str, args: list[str], *, cwd: Path | None = None, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [cli_exe] + args,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def build_scale_recording_with_rules(cli_exe: str, path: Path, target_uri: str) -> None:
    pairs = [
        (make_scale_req(1), make_scale_rep(1, "00:00:00", "010.00")),
        (make_status_req(2), make_status_rep(2, "OK  ")),
    ]
    write_verified_pairs_recording(path, pairs, target_uri=target_uri, profile_id="scale-test")
    orig_footer = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])

    allow_cmds = [
        # Exchange 1 & 2 requests: SEQ= digits
        ["recording", "allow", str(path), "--direction", "tx", "--after", "SEQ=", "--length", "4", "--kind", "digits"],
        # Exchange 1 request: C= CRC-16/CCITT-FALSE hex_upper
        ["recording", "allow", str(path), "--exchange", "1", "--direction", "tx", "--after", "C=", "--length", "4",
         "--kind", "checksum", "--algorithm", "crc16", "--encoding", "hex_upper", "--cover-offset", "0"],
        # Exchange 2 request: X= CRC-8/SMBUS hex_upper
        ["recording", "allow", str(path), "--exchange", "2", "--direction", "tx", "--after", "X=", "--length", "2",
         "--kind", "checksum", "--algorithm", "crc8", "--encoding", "hex_upper", "--cover-offset", "0"],
        # Exchange 1 & 2 replies: SEQ= echoed from request offset 4
        ["recording", "allow", str(path), "--direction", "rx", "--after", "SEQ=", "--length", "4",
         "--kind", "digits", "--from-request", "4"],
        # Exchange 1 reply: UTC clock + weight + CRC-16 hex_upper
        ["recording", "allow", str(path), "--exchange", "1", "--direction", "rx", "--after", "T=", "--length", "8",
         "--kind", "any", "--fill-time", "hms_utc"],
        ["recording", "allow", str(path), "--exchange", "1", "--direction", "rx", "--after", "W=", "--length", "6",
         "--kind", "any"],
        ["recording", "allow", str(path), "--exchange", "1", "--direction", "rx", "--after", "C=", "--length", "4",
         "--kind", "checksum", "--algorithm", "crc16", "--encoding", "hex_upper", "--cover-offset", "0"],
        # Exchange 2 reply: state in fixed-length set + binary big-endian CRC-16
        ["recording", "allow", str(path), "--exchange", "2", "--direction", "rx", "--after", "S=", "--length", "4",
         "--kind", "values", "--value", "OK  ", "--value", "WARN"],
        ["recording", "allow", str(path), "--exchange", "2", "--direction", "rx", "--after", "B=", "--length", "2",
         "--kind", "checksum", "--algorithm", "crc16", "--encoding", "be", "--cover-offset", "0"],
    ]
    for cmd in allow_cmds:
        r = run_cli(cli_exe, ["--json"] + cmd)
        assert r.returncode == 0, f"allow failed for {cmd}: rc={r.returncode} out={r.stdout} err={r.stderr}"
        j = json.loads(r.stdout)
        assert j["ok"] is True and j["format_version"] == 2, j

    lines = path.read_text(encoding="utf-8").splitlines()
    hdr = json.loads(lines[0])
    ftr = json.loads(lines[-1])
    assert hdr["format_version"] == 2, hdr
    # payload_sha256 must stay unchanged because recorded payload bytes did not change.
    assert ftr["payload_sha256"] == orig_footer["payload_sha256"], (ftr, orig_footer)


def _recv_exact_sock(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        assert chunk, f"unexpected EOF after {len(buf)} of {n} bytes"
        buf.extend(chunk)
    return bytes(buf)


def _recv_exact_fd(fd: int, n: int, timeout_s: float = 20.0, stop: threading.Event | None = None) -> bytes:
    import select
    buf = bytearray()
    end = time.monotonic() + timeout_s
    while len(buf) < n:
        if stop is not None and stop.is_set():
            return bytes(buf)
        rem = max(0.0, end - time.monotonic())
        if rem <= 0.0:
            raise AssertionError(f"PTY read timed out after {len(buf)} of {n} bytes")
        r, _, _ = select.select([fd], [], [], min(rem, 0.05) if stop is not None else rem)
        if not r:
            continue
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            if stop is not None and stop.is_set():
                return bytes(buf)
            raise AssertionError("unexpected PTY EOF")
        buf.extend(chunk)
    return bytes(buf)


def test_replay_with_rules(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = tmp / f"scale-replay-{transport}.jsonl"
    build_scale_recording_with_rules(cli_exe, rec, f"{'udp' if transport == 'udp' else 'tcp'}:127.0.0.1:9100")
    q1_len = len(make_scale_req(1))
    q2_len = len(make_status_req(2))

    def run_against_live(rep1_fn, rep2_fn) -> subprocess.CompletedProcess[str]:
        stop = threading.Event()
        if transport == "pty":
            master, slave = os.openpty()
            _configure_raw_pty(master)
            _configure_raw_pty(slave)
            uri = f"serial:{os.ttyname(slave)}@115200,8N1,none"

            def pty_dev() -> None:
                try:
                    q1 = _recv_exact_fd(master, q1_len, timeout_s=20.0, stop=stop)
                    if len(q1) < q1_len:
                        return
                    os.write(master, rep1_fn(q1))
                    q2 = _recv_exact_fd(master, q2_len, timeout_s=20.0, stop=stop)
                    if len(q2) < q2_len:
                        return
                    os.write(master, rep2_fn(q2))
                except OSError:
                    pass
                finally:
                    time.sleep(0.05)
                    os.close(master)

            th = threading.Thread(target=pty_dev, daemon=True)
            th.start()
            try:
                res = run_cli(cli_exe, ["--json", "--timeout", "15000", "replay", str(rec), uri])
            finally:
                stop.set()
                th.join(timeout=20)
                os.close(slave)
            return res

        if transport == "udp":
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.bind(("127.0.0.1", 0))
            srv.settimeout(0.1)
            port = srv.getsockname()[1]

            def recv_one(deadline: float) -> tuple[bytes, tuple[str, int]] | None:
                while not stop.is_set() and time.monotonic() < deadline:
                    try:
                        return srv.recvfrom(4096)
                    except socket.timeout:
                        continue
                return None

            def udp_dev() -> None:
                try:
                    dl = time.monotonic() + 20.0
                    got1 = recv_one(dl)
                    if got1 is None:
                        return
                    srv.sendto(rep1_fn(got1[0]), got1[1])
                    got2 = recv_one(dl)
                    if got2 is None:
                        return
                    srv.sendto(rep2_fn(got2[0]), got2[1])
                except OSError:
                    pass
                finally:
                    srv.close()

            th = threading.Thread(target=udp_dev, daemon=True)
            th.start()
            try:
                res = run_cli(cli_exe, ["--json", "--timeout", "15000", "replay", str(rec), f"udp:127.0.0.1:{port}"])
            finally:
                stop.set()
                th.join(timeout=20)
            return res

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(20.0)
        port = srv.getsockname()[1]

        def tcp_dev() -> None:
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(20.0)
                    q1 = _recv_exact_sock(conn, q1_len)
                    conn.sendall(rep1_fn(q1))
                    q2 = _recv_exact_sock(conn, q2_len)
                    conn.sendall(rep2_fn(q2))
            except (OSError, AssertionError):
                pass
            finally:
                srv.close()

        th = threading.Thread(target=tcp_dev, daemon=True)
        th.start()
        try:
            res = run_cli(cli_exe, ["--json", "--timeout", "15000", "replay", str(rec), f"tcp:127.0.0.1:{port}"])
        finally:
            stop.set()
            th.join(timeout=20)
        return res

    # 1. Valid live replies with new clock, new weight, new state in values set, and new CRCs
    ok_res = run_against_live(
        lambda _q: make_scale_rep(1, "19:45:12", "098.75"),
        lambda _q: make_status_rep(2, "WARN"),
    )
    assert ok_res.returncode == 0, f"replay with rules failed ({transport}): {ok_res.stdout} {ok_res.stderr}"
    ok_j = json.loads(ok_res.stdout)
    assert ok_j["ok"] is True and ok_j["byte_exact"] is False and ok_j["allowed_differences"] > 0, (transport, ok_j)

    # 2. Wrong byte outside any rule -> exit 3 naming exchange 1
    bad_fixed = bytearray(make_scale_rep(1, "19:45:12", "098.75"))
    bad_fixed[20] = ord("X")  # 'W' in "W=" -> 'X'
    bad_fixed[31:35] = f"{crc16_ccitt_false(bytes(bad_fixed[:31])):04X}".encode("ascii")
    r_fixed = run_against_live(lambda _q: bytes(bad_fixed), lambda _q: make_status_rep(2, "OK  "))
    assert r_fixed.returncode == 3, (transport, r_fixed.returncode, r_fixed.stdout)
    j_fixed = json.loads(r_fixed.stdout)
    assert j_fixed["ok"] is False and j_fixed["mismatch_exchange"] == 1 and j_fixed["mismatch_byte_offset"] == 20, j_fixed

    # 3. Wrong checksum -> exit 3 naming exchange 1 and checksum rule
    bad_crc = bytearray(make_scale_rep(1, "19:45:12", "098.75"))
    bad_crc[31] = ord("0") if bad_crc[31] != ord("0") else ord("1")
    r_crc = run_against_live(lambda _q: bytes(bad_crc), lambda _q: make_status_rep(2, "OK  "))
    assert r_crc.returncode == 3, (transport, r_crc.returncode, r_crc.stdout)
    j_crc = json.loads(r_crc.stdout)
    assert j_crc["mismatch_exchange"] == 1 and j_crc["rule"]["kind"] == "checksum" and "expected_checksum_hex" in j_crc, j_crc

    # 4. Value outside values set -> exit 3 naming exchange 2 and values rule
    r_val = run_against_live(
        lambda _q: make_scale_rep(1, "19:45:12", "098.75"),
        lambda _q: make_status_rep(2, "FAIL"),
    )
    assert r_val.returncode == 3, (transport, r_val.returncode, r_val.stdout)
    j_val = json.loads(r_val.stdout)
    assert j_val["mismatch_exchange"] == 2 and j_val["rule"]["kind"] == "values", j_val


def test_serve_with_rules(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = tmp / f"scale-serve-{transport}.jsonl"
    build_scale_recording_with_rules(cli_exe, rec, f"{'udp' if transport == 'udp' else 'tcp'}:127.0.0.1:9100")

    # 1. --loop with 3 clients in turn, each using fresh sequence numbers + CRCs (TCP/PTY also split into pieces)
    with LoopServer(cli_exe, rec, transport, "--count", "3", timeout_ms=20000) as server:
        for c_idx, base_seq in enumerate((10, 42, 99), start=1):
            q1 = make_scale_req(base_seq)
            q2 = make_status_req(base_seq + 1)
            if transport == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(15.0)
                    addr = (server.ready["host"], server.ready["port"])
                    sock.sendto(q1, addr)
                    rep1, _ = sock.recvfrom(4096)
                    verify_scale_rep(rep1, base_seq)
                    if c_idx == 1:
                        # Repeat exact datagram q1 before sending q2: must be treated as repetition
                        # (before trying exchange 2 rules) and return identical synthesized reply bytes.
                        sock.sendto(q1, addr)
                        rep1_again, _ = sock.recvfrom(4096)
                        assert rep1_again == rep1, (rep1, rep1_again)
                    sock.sendto(q2, addr)
                    rep2, _ = sock.recvfrom(4096)
                    verify_status_rep(rep2, base_seq + 1)
            elif transport == "tcp":
                with socket.create_connection((server.ready["host"], server.ready["port"]), timeout=15.0) as sock:
                    sock.settimeout(15.0)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    if c_idx == 1:
                        # Send request in small pieces to test streaming prefix rule checks.
                        for off in range(0, len(q1), 3):
                            sock.sendall(q1[off:off + 3])
                            time.sleep(0.01)
                    else:
                        sock.sendall(q1)
                    rep1 = _recv_exact_sock(sock, 37)
                    verify_scale_rep(rep1, base_seq)
                    sock.sendall(q2)
                    rep2 = _recv_exact_sock(sock, 22)
                    verify_status_rep(rep2, base_seq + 1)
            else:
                fd = os.open(server.ready["pty_path"], os.O_RDWR | os.O_NOCTTY)
                _configure_raw_pty(fd)
                try:
                    if c_idx == 1:
                        for off in range(0, len(q1), 4):
                            os.write(fd, q1[off:off + 4])
                            time.sleep(0.01)
                    else:
                        os.write(fd, q1)
                    rep1 = _recv_exact_fd(fd, 37)
                    verify_scale_rep(rep1, base_seq)
                    os.write(fd, q2)
                    rep2 = _recv_exact_fd(fd, 22)
                    verify_status_rep(rep2, base_seq + 1)
                finally:
                    os.close(fd)
        rc, lines, summary = server.finish()
        assert rc == 0 and summary["clients_complete"] == 3, (transport, rc, lines, summary)
        if transport == "udp":
            assert lines[0].get("repeated_requests_answered") == 1, lines[0]

    # 2. Fault order: --fault byte_corruption runs AFTER checksum computation -> reply fails CRC-16
    where = ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "5000", "serve", str(rec), *where,
         "--fault", "byte_corruption", "--max-activations", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        rdy = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
        q1 = make_scale_req(77)
        if transport == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5.0)
                sock.sendto(q1, (rdy["host"], rdy["port"]))
                rep1, _ = sock.recvfrom(4096)
        elif transport == "tcp":
            with socket.create_connection((rdy["host"], rdy["port"]), timeout=5.0) as sock:
                sock.settimeout(5.0)
                sock.sendall(q1)
                rep1 = _recv_exact_sock(sock, 37)
        else:
            fd = os.open(rdy["pty_path"], os.O_RDWR | os.O_NOCTTY)
            _configure_raw_pty(fd)
            try:
                os.write(fd, q1)
                rep1 = _recv_exact_fd(fd, 37)
            finally:
                os.close(fd)
        # Corrupted reply must NOT pass CRC-16 check
        crc_ok = False
        try:
            verify_scale_rep(rep1, 77)
            crc_ok = True
        except AssertionError:
            pass
        assert not crc_ok, f"byte_corruption reply unexpectedly kept valid CRC-16 ({transport}): {rep1!r}"
        proc.terminate()
        proc.communicate(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    # 3. Negative checks: invalid digit in rule, invalid checksum, wrong byte outside rule
    bad_cases = [
        ("bad_digits", b"SEQ=00A1 W? C=0000\r\n", "digits"),
        ("bad_crc", make_scale_req(55)[:-3] + b"Z\r\n", "checksum"),
        ("bad_fixed", b"SEQ=0055 X? C=0000\r\n", None),
    ]
    for label, bad_q, expected_rule_kind in bad_cases:
        if label == "bad_crc":
            # Keep valid hex chars so it fails specifically on checksum rather than anything else
            good = bytearray(make_scale_req(55))
            good[14] = ord("0") if good[14] != ord("0") else ord("1")
            bad_q = bytes(good)
        proc = subprocess.Popen(
            [cli_exe, "--json", "--timeout", "15000", "serve", str(rec), *where],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            rdy = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
            if transport == "udp":
                # First exchange mismatch is ignored as non-matching peer until timeout; test on exchange 2!
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(15.0)
                    addr = (rdy["host"], rdy["port"])
                    sock.sendto(make_scale_req(55), addr)
                    _ = sock.recvfrom(4096)
                    if label == "bad_digits":
                        sock.sendto(b"SEQ=00A6 ST? X=00\r\n", addr)
                    elif label == "bad_crc":
                        g2 = bytearray(make_status_req(56))
                        g2[15] = ord("0") if g2[15] != ord("0") else ord("1")
                        sock.sendto(bytes(g2), addr)
                    else:
                        sock.sendto(b"SEQ=0056 ZZ? X=00\r\n", addr)
                rest, _ = proc.communicate(timeout=20)
                err = parse_ndjson_lines(rest, expected_count=1)[0]
                assert proc.returncode == 3 and err["mismatch_exchange"] == 2 and err.get("incomplete") is False, (transport, label, err)
            elif transport == "tcp":
                with socket.create_connection((rdy["host"], rdy["port"]), timeout=5.0) as sock:
                    sock.sendall(bad_q)
                    rest, _ = proc.communicate(timeout=10)
                err = parse_ndjson_lines(rest, expected_count=1)[0]
                assert proc.returncode == 3 and err["mismatch_exchange"] == 1 and err.get("incomplete") is False, (transport, label, err)
            else:
                fd = os.open(rdy["pty_path"], os.O_RDWR | os.O_NOCTTY)
                _configure_raw_pty(fd)
                try:
                    os.write(fd, bad_q)
                    rest, _ = proc.communicate(timeout=10)
                finally:
                    os.close(fd)
                err = parse_ndjson_lines(rest, expected_count=1)[0]
                assert proc.returncode == 3 and err["mismatch_exchange"] == 1 and err.get("incomplete") is False, (transport, label, err)
            if expected_rule_kind is not None:
                assert err.get("rule", {}).get("kind") == expected_rule_kind, (transport, label, err)
            else:
                assert "rule" not in err, (transport, label, err)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def test_seal_and_strict_schema(cli_exe: str, tmp: Path) -> None:
    rec = tmp / "hand.jsonl"
    write_verified_pairs_recording(rec, [(b"PING 01\r\n", b"PONG 01\r\n")], target_uri="tcp:127.0.0.1:9100")

    # Hand-edit to add a rule without sealing -> refused by serve/replay (exit 3) and diff (exit 2)
    lines = rec.read_text(encoding="utf-8").splitlines()
    e1 = json.loads(lines[1])
    e1["rules"] = [{"offset": 5, "length": 2, "kind": "digits"}]
    lines[1] = json.dumps(e1, separators=(",", ":"))
    rec.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    assert run_cli(cli_exe, ["--json", "serve", str(rec), "--tcp", "127.0.0.1:0"]).returncode == 3
    assert run_cli(cli_exe, ["--json", "replay", str(rec)]).returncode == 3
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(rec), str(rec)]).returncode == 2

    # Seal upgrades to format 2 and recomputes digests -> accepted!
    r_seal = run_cli(cli_exe, ["--json", "recording", "seal", str(rec)])
    assert r_seal.returncode == 0, (r_seal.stdout, r_seal.stderr)
    js = json.loads(r_seal.stdout)
    assert js["ok"] is True and js["format_version"] == 2 and js["rule_count"] == 1, js

    # Forged format 1 with rules must be refused by serve/replay
    f1_bad = tmp / "f1_with_rules.jsonl"
    raw_lines = rec.read_text(encoding="utf-8").splitlines()
    hdr = json.loads(raw_lines[0])
    hdr["format_version"] = 1
    body_lines = [json.dumps(hdr, separators=(",", ":"))] + raw_lines[1:-1]
    body = ("\n".join(body_lines) + "\n").encode("utf-8")
    ftr = json.loads(raw_lines[-1])
    ftr["entries_sha256"] = hashlib.sha256(body).hexdigest()
    f1_bad.write_bytes(body + (json.dumps(ftr, separators=(",", ":")) + "\n").encode("utf-8"))
    assert run_cli(cli_exe, ["--json", "serve", str(f1_bad), "--tcp", "127.0.0.1:0"]).returncode == 3

    # Unknown field in format 2 rule or unknown rule kind refused by seal (exit 2)
    bad_rule = tmp / "bad_rule.jsonl"
    rl = rec.read_text(encoding="utf-8").splitlines()
    e1b = json.loads(rl[1])
    e1b["rules"] = [{"offset": 5, "length": 2, "kind": "digits", "extra_unknown": 1}]
    rl[1] = json.dumps(e1b, separators=(",", ":"))
    bad_rule.write_text("\n".join(rl) + "\n", encoding="utf-8")
    assert run_cli(cli_exe, ["--json", "recording", "seal", str(bad_rule)]).returncode == 2

    e1b["rules"] = [{"offset": 5, "length": 2, "kind": "future_kind"}]
    rl[1] = json.dumps(e1b, separators=(",", ":"))
    bad_rule.write_text("\n".join(rl) + "\n", encoding="utf-8")
    assert run_cli(cli_exe, ["--json", "recording", "seal", str(bad_rule)]).returncode == 2

    # Unknown options / extra args to recording subcommands -> exit 2
    assert run_cli(cli_exe, ["--json", "recording", "seal", str(rec), "--bogus"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "recording", "seal", str(rec), "extra"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "recording", "allow", str(rec), "--bogus"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(rec), str(rec), "extra"]).returncode == 2


def sealed_with(lines: list[str]) -> bytes:
    """The lines of a recording with a footer whose digests are right."""
    body = ("\n".join(lines[:-1]) + "\n").encode("utf-8")
    footer = json.loads(lines[-1])
    footer["entries_sha256"] = hashlib.sha256(body).hexdigest()
    return body + (json.dumps(footer, separators=(",", ":")) + "\n").encode("utf-8")


def test_unknown_rule_with_right_digests(cli_exe: str, tmp: Path) -> None:
    """A rule from a later version is refused by what uses a recording, even when nobody has touched the file."""
    rec = tmp / "later_version.jsonl"
    write_verified_pairs_recording(rec, [(b"PING 01\r\n", b"PONG 01\r\n")], target_uri="tcp:127.0.0.1:9100")
    allowed = run_cli(cli_exe, ["recording", "allow", str(rec), "--entry", "1", "--offset", "5", "--length", "2", "--kind", "digits"])
    assert allowed.returncode == 0, (allowed.stdout, allowed.stderr)
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(rec), str(rec)]).returncode == 0
    lines = rec.read_text(encoding="utf-8").splitlines()
    for change in ({"kind": "future_kind"}, {"future_field": 1}):
        entry = json.loads(lines[1])
        entry["rules"][0].update(change)
        rec.write_bytes(sealed_with([lines[0], json.dumps(entry, separators=(",", ":")), *lines[2:]]))
        for command in (["serve", str(rec), "--tcp", "127.0.0.1:0"], ["replay", str(rec)]):
            refused = run_cli(cli_exe, ["--json", *command])
            assert refused.returncode == 3 and json.loads(refused.stdout)["ok"] is False, (change, command, refused.stdout, refused.stderr)


def test_seal_refuses_edited_bytes(cli_exe: str, tmp: Path) -> None:
    """`seal` does not sign recorded bytes that somebody has changed, unless it is told to."""
    original = tmp / "bytes.jsonl"
    pairs = [(b"PING 01\r\n", b"PONG 01\r\n"), (b"BYE\r\n", b"OK\r\n")]
    write_verified_pairs_recording(original, pairs, target_uri="tcp:127.0.0.1:9100")
    lines = original.read_text(encoding="utf-8").splitlines()
    reply = json.loads(lines[2])
    reply["payload_hex"] = b"PONG 02\r\n".hex()
    footer = json.loads(lines[-1])
    del footer["payload_sha256"]
    edits = {
        "changed": [*lines[:2], json.dumps(reply, separators=(",", ":")), *lines[3:]],
        "removed": [*lines[:3], lines[-1]],
        "no_digest": [*lines[:-1], json.dumps(footer, separators=(",", ":"))],
    }
    for name, edited_lines in edits.items():
        rec = tmp / f"bytes-{name}.jsonl"
        edited = ("\n".join(edited_lines) + "\n").encode("utf-8")
        rec.write_bytes(edited)
        refused = run_cli(cli_exe, ["--json", "recording", "seal", str(rec)])
        assert refused.returncode == 3, (name, refused.returncode, refused.stdout, refused.stderr)
        said = json.loads(refused.stdout)
        assert said["ok"] is False and said["subcommand"] == "seal" and "--accept-edited-bytes" in said["error"], (name, said)
        assert rec.read_bytes() == edited, name
        accepted = run_cli(cli_exe, ["--json", "recording", "seal", str(rec), "--accept-edited-bytes"])
        assert accepted.returncode == 0 and json.loads(accepted.stdout)["ok"] is True, (name, accepted.stdout, accepted.stderr)
        assert run_cli(cli_exe, ["--json", "recording", "diff", str(rec), str(rec)]).returncode == 0, name


def names_beside(rec: Path) -> list[str]:
    return sorted(p.name for p in rec.parent.iterdir() if p != rec)


def assert_beside(rec: Path, expected: list[str], what: object) -> None:
    """On Windows a deleted file goes only when a virus scanner that reads it has finished."""
    until = time.monotonic() + (10.0 if os.name == "nt" else 0.0)
    while names_beside(rec) != expected and time.monotonic() < until:
        time.sleep(0.1)
    assert names_beside(rec) == expected, (what, names_beside(rec), expected)


def test_failed_write_keeps_the_recording(cli_exe: str, tmp: Path) -> None:
    """A write of `allow` or `seal` that fails leaves the recording as it was, and nothing beside it."""
    commands = (["allow", "--after", "PONG ", "--length", "2", "--kind", "digits"], ["seal"])

    # A coverage build would write its profile under the same limits and leave a damaged file.
    env = {**os.environ, "LLVM_PROFILE_FILE": os.devnull}

    def check_kept(rec: Path, how: str, **popen_args: object) -> None:
        before, others = rec.read_bytes(), names_beside(rec)
        for sub, *options in commands:
            failed = subprocess.run([cli_exe, "--json", "recording", sub, str(rec), *options],
                                    capture_output=True, text=True, timeout=30, check=False, env=env, **popen_args)
            assert failed.returncode == 1, (how, sub, failed.returncode, failed.stdout, failed.stderr)
            said = json.loads(failed.stdout)
            assert said["ok"] is False and said["error"].endswith("; the file is unchanged"), (how, sub, said)
            assert rec.read_bytes() == before, (how, sub)
            assert_beside(rec, others, (how, sub))

    pairs = [(b"PING\r\n", b"PONG 01\r\n")] * 100
    home = tmp / "failed-write"
    home.mkdir()
    rec = home / "kept.jsonl"
    write_verified_pairs_recording(rec, pairs, target_uri="tcp:127.0.0.1:9100")
    size = rec.stat().st_size

    if os.name == "nt":
        with rec.open("rb"):
            check_kept(rec, "held open")
    else:
        import resource
        import signal

        def allow_half_of_it() -> None:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (size // 2, size // 2))

        check_kept(rec, "limit on the size of files", preexec_fn=allow_half_of_it)
        if small := os.environ.get("PL_TEST_SMALL_FILE_SYSTEM"):
            full = Path(small) / "kept.jsonl"
            write_verified_pairs_recording(full, pairs, target_uri="tcp:127.0.0.1:9100")
            room = os.statvfs(small)
            free = room.f_bavail * room.f_frsize
            assert 0 < free, room
            if free > size // 2:
                (Path(small) / "filler").write_bytes(bytes(free - size // 2))
            check_kept(full, "full file system")
            print("FULL_FILE_SYSTEM_OK")

    for sub, *options in commands:  # and what failed can be done again
        again = run_cli(cli_exe, ["--json", "recording", sub, str(rec), *options])
        assert again.returncode == 0, (sub, again.stdout, again.stderr)
        assert_beside(rec, [], sub)


def test_blocked_record_stays_beside(cli_exe: str, tmp: Path) -> None:
    """A new recording that cannot take the place of an old one stays beside it, and nobody else may read it."""
    if os.name != "nt":
        return  # here an open file can be replaced
    home = tmp / "blocked-record"
    home.mkdir()
    rec = home / "old.jsonl"
    commands = home.parent / "blocked-record.txt"
    commands.write_text("@ID?\n", encoding="utf-8")
    record = ["--json", "--commands", str(commands), "record", str(rec), "sim-tcp:192.0.2.10:9100"]

    def rights(path: Path) -> list[str]:
        shown = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=True).stdout
        return sorted(line.strip() for line in shown.replace(str(path), "").splitlines() if ":(" in line)

    first = run_cli(cli_exe, record)
    assert first.returncode == 0, (first.stdout, first.stderr)
    usual = rights(rec)
    subprocess.run(["icacls", str(rec), "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"], capture_output=True, check=True)
    others = ("*S-1-5-32-544", "*S-1-5-18", "*S-1-3-4")  # administrators, the system, and the owner, whoever that is
    subprocess.run(["icacls", str(rec), "/remove:g", *others], capture_output=True, check=True)
    before, restricted = rec.read_bytes(), rights(rec)
    assert len(restricted) == 1 and restricted != usual, (usual, restricted)
    with rec.open("rb"):
        blocked = run_cli(cli_exe, record)
    assert blocked.returncode == 1, (blocked.returncode, blocked.stdout, blocked.stderr)
    names = names_beside(rec)
    assert len(names) == 1 and names[0] in blocked.stdout and rec.read_bytes() == before, (names, blocked.stdout)
    assert rights(home / names[0]) == restricted, (rights(home / names[0]), restricted)
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(rec), str(home / names[0])]).returncode == 0
    (home / names[0]).unlink()
    again = run_cli(cli_exe, record)
    assert again.returncode == 0 and rights(rec) == restricted, (again.stdout, again.stderr, rights(rec))
    assert_beside(rec, [], "record")


def test_write_keeps_link_and_permissions(cli_exe: str, tmp: Path) -> None:
    home = tmp / "links"
    (home / "elsewhere").mkdir(parents=True)
    rec = home / "elsewhere" / "real.jsonl"
    write_verified_pairs_recording(rec, [(b"PING\r\n", b"PONG 01\r\n")], target_uri="tcp:127.0.0.1:9100")
    before = rec.read_bytes()
    hard = home / "hard.jsonl"
    os.link(rec, hard)
    path = home / "link.jsonl"
    try:
        path.symlink_to(Path("elsewhere") / "real.jsonl")
    except OSError as e:
        if os.name != "nt":
            raise
        print(f"No symbolic links here: {e}")  # Windows allows them to administrators and in developer mode
        path = rec
    if os.name == "posix":
        rec.chmod(0o640)
    allowed = run_cli(cli_exe, ["--json", "recording", "allow", str(path), "--after", "PONG ", "--length", "2", "--kind", "digits"])
    assert allowed.returncode == 0, (allowed.stdout, allowed.stderr)
    assert rec.read_bytes() != before and hard.read_bytes() == before
    if path != rec:
        assert path.is_symlink() and not rec.is_symlink() and path.read_bytes() == rec.read_bytes()
    assert_beside(rec, [], "link")
    if path != rec:
        loop = home / "loop.jsonl"
        loop.symlink_to("loop.jsonl")
        commands = home / "commands.txt"
        commands.write_text("@ID?\n", encoding="utf-8")
        refused = run_cli(cli_exe, ["--json", "--commands", str(commands), "record", str(loop), "sim-tcp:192.0.2.10:9100"])
        assert refused.returncode == 1 and loop.is_symlink(), (refused.returncode, refused.stdout, refused.stderr)
        assert not list(home.glob("pl-recording-*"))
    if os.name == "posix":
        assert rec.stat().st_mode & 0o7777 == 0o640, oct(rec.stat().st_mode)

    # A file that is protected against writing stays so. For root it is not protected.
    if os.name == "nt" or os.geteuid() != 0:
        rec.chmod(0o440)
        kept = rec.read_bytes()
        refused = run_cli(cli_exe, ["--json", "recording", "seal", str(path)])
        assert refused.returncode == 1 and rec.read_bytes() == kept, (refused.returncode, refused.stdout)
        rec.chmod(0o640)


def test_write_keeps_access_list(cli_exe: str, tmp: Path) -> None:
    """The new file has the access control list of the old one, and none that its folder would give it."""
    if os.name == "nt":
        return  # ReplaceFileW does this
    home = tmp / "access"
    home.mkdir()
    listed, plain = home / "listed.jsonl", home / "plain.jsonl"
    for rec in (listed, plain):
        write_verified_pairs_recording(rec, [(b"PING\r\n", b"PONG 01\r\n")], target_uri="tcp:127.0.0.1:9100")
        rec.chmod(0o640)

    if sys.platform == "darwin":
        def access(rec: Path) -> list[str]:
            return subprocess.run(["/bin/ls", "-le", str(rec)], capture_output=True, text=True, check=True).stdout.splitlines()[1:]

        subprocess.run(["/bin/chmod", "+a", "user:nobody allow read", str(listed)], check=True)
        subprocess.run(["/bin/chmod", "+a", "user:nobody allow read,file_inherit", str(home)], check=True)
        new = home / "new"
        new.touch()
        assert len(access(listed)) == 1 and access(plain) == [] and len(access(new)) == 1, (access(listed), access(plain), access(new))
    else:
        def access(rec: Path) -> bytes | None:
            try:
                return os.getxattr(rec, "system.posix_acl_access")
            except OSError as e:
                assert e.errno == errno.ENODATA, e
                return None

        # A named user may read the file, and its group may not. The mode bits of the group then show the mask.
        nobody = 0xFFFFFFFF
        entries = ((0x01, 6, nobody), (0x02, 4, 12345), (0x04, 0, nobody), (0x10, 4, nobody), (0x20, 0, nobody))
        value = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
        try:
            os.setxattr(listed, "system.posix_acl_access", value)
        except OSError as e:
            if e.errno != errno.ENOTSUP:
                raise
            print("No access control lists on this file system")
            return
        os.setxattr(home, "system.posix_acl_default", value)
        new = home / "new"
        new.touch()
        assert access(listed) == value and access(plain) is None and access(new) is not None

    for rec in (listed, plain):
        before, content = access(rec), rec.read_bytes()
        allowed = run_cli(cli_exe, ["--json", "recording", "allow", str(rec), "--after", "PONG ", "--length", "2", "--kind", "digits"])
        assert allowed.returncode == 0 and rec.read_bytes() != content, (allowed.stdout, allowed.stderr)
        assert access(rec) == before, (rec.name, before, access(rec))
        assert rec.stat().st_mode & 0o7777 == 0o640, (rec.name, oct(rec.stat().st_mode))
    print("ACCESS_LISTS_OK")


def test_write_refuses_a_recording_of_another_user_or_group(cli_exe: str, tmp: Path) -> None:
    """The rights of a file mean something else when it belongs to another user or group."""
    if not os.environ.get("PL_TEST_SUDO"):
        return
    # With the mode 0604 everybody but the group may read the file: in another group, that would shut out others.
    for what, mode, change in (("user", 0o660, ["chown", "nobody"]), ("group", 0o604, ["chgrp", "daemon"])):
        home = tmp / f"another-{what}"
        home.mkdir()
        rec = home / "theirs.jsonl"
        write_verified_pairs_recording(rec, [(b"PING\r\n", b"PONG 01\r\n")], target_uri="tcp:127.0.0.1:9100")
        rec.chmod(mode)
        mine = rec.stat()
        subprocess.run(["sudo", "-n", *change, str(rec)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["/bin/chmod", "+a", "user:nobody allow read,file_inherit", str(home)], check=True)

        def state() -> tuple:
            now = rec.stat()
            return rec.read_bytes(), now.st_uid, now.st_gid, now.st_mode & 0o7777

        before = state()
        assert (before[1] != mine.st_uid) is (what == "user") and (before[2] != mine.st_gid) is (what == "group"), (what, before[1:])
        assert before[3] == mode and os.access(rec, os.W_OK), (what, before[1:])
        allowed = run_cli(cli_exe, ["--json", "recording", "allow", str(rec), "--after", "PONG ", "--length", "2", "--kind", "digits"])
        assert allowed.returncode == 1 and state() == before, (what, allowed.returncode, allowed.stdout, state()[1:])
        assert_beside(rec, [], f"another {what}")
        recorded = run_cli(cli_exe, ["--json", "record", str(rec), "sim-tcp:192.0.2.10:9100"])
        names = names_beside(rec)
        assert recorded.returncode == 1 and state() == before, (what, recorded.returncode, recorded.stdout, state()[1:])
        assert len(names) == 1 and names[0] in recorded.stdout, (what, names, recorded.stdout)
        # The new recording is for its owner alone, also where the folder lets another user read new files.
        kept = subprocess.run(["ls", "-le" if sys.platform == "darwin" else "-l", str(home / names[0])],
                              capture_output=True, text=True, check=True).stdout.splitlines()
        assert len(kept) == 1 and kept[0].startswith("-rw-------"), (what, kept)
    print("RECORDING_OF_ANOTHER_USER_OR_GROUP_OK")


def test_wrong_first_datagram(cli_exe: str, tmp: Path) -> None:
    """Over UDP a request that does not fit exchange 1 may be from anybody, so it is reported when the time limit ends."""
    rec = tmp / "wrong-first.jsonl"
    build_scale_recording_with_rules(cli_exe, rec, "udp:127.0.0.1:9100")
    proc = subprocess.Popen([cli_exe, "--json", "--timeout", "3000", "serve", str(rec), "--udp", "127.0.0.1:0"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        ready = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"SEQ=00A1 W? C=0000\r\n", (ready["host"], ready["port"]))
            rest, _ = proc.communicate(timeout=30)
        said = parse_ndjson_lines(rest, expected_count=1)[0]
        assert proc.returncode == 3 and said["timed_out"] is True and said["mismatch_exchange"] == 1, (proc.returncode, said)
        assert said["ignored_other_sender_datagrams"] == 1 and said["rule"]["kind"] == "digits", said
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_recording_diff_200_exchanges(cli_exe: str, tmp: Path) -> None:
    # Create two named virtual devices differing by --firmware 1.1.0, record 200 exchanges each
    # (1 @ID? + 1 @PRINT 1 + 198 @STAT?), with an extra @PRINT 1 before the second recording so
    # JOBS= and LABELS= differ on all 198 @STAT? replies.
    vstate = tmp / "vstate.json"
    assert run_cli(cli_exe, ["--virtual-state", str(vstate), "virtual", "create", "sim-tcp:192.0.2.10:9100",
                             "--name", "lp-old", "--firmware", "1.0.0"]).returncode == 0
    assert run_cli(cli_exe, ["--virtual-state", str(vstate), "virtual", "create", "sim-tcp:192.0.2.10:9100",
                             "--name", "lp-new", "--firmware", "1.1.0"]).returncode == 0
    # Advance JOBS/LABELS on lp-new by 1 before recording so every @STAT? differs in JOBS= and LABELS=.
    assert run_cli(cli_exe, ["--virtual-state", str(vstate), "send", "lp-new", "@PRINT 1"]).returncode == 0

    cmds = tmp / "cmds200.txt"
    cmds.write_text("@ID?\n@PRINT 1\n" + "@STAT?\n" * 198, encoding="utf-8")
    old_rec = tmp / "old.jsonl"
    new_rec = tmp / "new.jsonl"
    r1 = run_cli(cli_exe, ["--virtual-state", str(vstate), "--commands", str(cmds), "record", str(old_rec), "lp-old"], timeout=60)
    r2 = run_cli(cli_exe, ["--virtual-state", str(vstate), "--commands", str(cmds), "record", str(new_rec), "lp-new"], timeout=60)
    assert r1.returncode == 0 and r2.returncode == 0, (r1.stdout, r1.stderr, r2.stdout, r2.stderr)

    # Allow JOBS= and LABELS= on old_rec
    assert run_cli(cli_exe, ["recording", "allow", str(old_rec), "--after", "JOBS=", "--length", "1", "--kind", "digits"]).returncode == 0
    assert run_cli(cli_exe, ["recording", "allow", str(old_rec), "--after", "LABELS=", "--length", "1", "--kind", "digits"]).returncode == 0

    # Diff must find ONLY 1 changed reply (@ID?, exchange 1) among 200 exchanges, silent on JOBS=/LABELS=
    rd = run_cli(cli_exe, ["--json", "recording", "diff", str(old_rec), str(new_rec), "--suggest"])
    assert rd.returncode == 3, (rd.returncode, rd.stdout, rd.stderr)
    jd = json.loads(rd.stdout)
    assert jd["equal"] is False and jd["old_exchanges"] == 200 and jd["new_exchanges"] == 200, jd
    assert jd["difference_count"] == 1 and len(jd["differences"]) == 1, jd
    d0 = jd["differences"][0]
    assert d0["kind"] == "changed" and d0["old_exchange"] == 1 and d0["side"] == "reply", d0
    assert len(jd["suggested_rules"]) == 1 and jd["suggested_rules"][0]["kind"] == "digits", jd["suggested_rules"]

    # Apply the suggested rule -> diff now returns 0 (equal)!
    sg = jd["suggested_rules"][0]
    r_apply = run_cli(cli_exe, [
        "recording", "allow", str(old_rec),
        "--exchange", str(sg["exchange"]),
        "--direction", sg["direction"],
        "--offset", str(sg["offset"]),
        "--length", str(sg["length"]),
        "--kind", sg["kind"],
    ])
    assert r_apply.returncode == 0, (r_apply.stdout, r_apply.stderr)
    rd_eq = run_cli(cli_exe, ["--json", "recording", "diff", str(old_rec), str(new_rec)])
    assert rd_eq.returncode == 0 and json.loads(rd_eq.stdout)["equal"] is True, rd_eq.stdout

    # Added / removed exchanges and missing file exit 2
    a = tmp / "a.jsonl"
    b = tmp / "b.jsonl"
    write_verified_pairs_recording(a, [(b"ONE\n", b"1\n"), (b"TWO\n", b"2\n"), (b"THREE\n", b"3\n")], target_uri="udp:127.0.0.1:9100")
    write_verified_pairs_recording(b, [(b"ONE\n", b"1\n"), (b"NEW\n", b"N\n"), (b"THREE\n", b"3\n")], target_uri="udp:127.0.0.1:9100")
    r_ar = run_cli(cli_exe, ["--json", "recording", "diff", str(a), str(b)])
    assert r_ar.returncode == 3, r_ar.stdout
    jar = json.loads(r_ar.stdout)
    kinds = sorted(d["kind"] for d in jar["differences"])
    assert kinds == ["added", "removed"], jar

    assert run_cli(cli_exe, ["--json", "recording", "diff", str(tmp / "missing.jsonl"), str(b)]).returncode == 2


def write_verified_entries_recording(path: Path, entries: list[tuple[str, bytes]], *, target_uri: str) -> None:
    """Write a sealed Format 1 recording with arbitrary explicit (direction, payload) entries."""
    header = {
        "record_type": "pl_session_header",
        "format_version": 1,
        "target_uri": target_uri,
        "profile_id": "custom-rules-entries",
        "sim_seed": 0,
        "sdk_version": "0.14.0",
    }
    lines = [json.dumps(header, separators=(",", ":"))]
    payload_hash = hashlib.sha256()
    for seq, (dir_name, payload) in enumerate(entries, start=1):
        direction = 0 if dir_name == "tx" else 1
        payload_hash.update(struct.pack(">BI", direction, len(payload)))
        payload_hash.update(payload)
        entry = {
            "seq": seq,
            "timestamp_ns": seq * 1000,
            "correlation_id": f"c{seq}",
            "device_id": "custom-rules",
            "transport": target_uri,
            "direction": direction,
            "summary": dir_name,
            "payload_hex": payload.hex(),
            "redacted": False,
        }
        lines.append(json.dumps(entry, separators=(",", ":")))
    body = ("\n".join(lines) + "\n").encode("utf-8")
    footer = {
        "record_type": "pl_session_footer",
        "entry_count": len(entries),
        "entries_sha256": hashlib.sha256(body).hexdigest(),
        "payload_sha256": payload_hash.hexdigest(),
    }
    path.write_bytes(body + (json.dumps(footer, separators=(",", ":")) + "\n").encode("utf-8"))


def test_diff_suggest_multi_entry_and_udp_zero_len_retry(cli_exe: str, tmp: Path) -> None:
    # 1. Multi-entry stream reply: ABC + DEF1 vs ABC + DEF2 -> suggestion targets entry 3 at local offset 3
    old_m = tmp / "multi_old.jsonl"
    new_m = tmp / "multi_new.jsonl"
    write_verified_entries_recording(old_m, [("tx", b"Q\n"), ("rx", b"ABC"), ("rx", b"DEF1")], target_uri="tcp:127.0.0.1:9100")
    write_verified_entries_recording(new_m, [("tx", b"Q\n"), ("rx", b"ABC"), ("rx", b"DEF2")], target_uri="tcp:127.0.0.1:9100")
    rd = run_cli(cli_exe, ["--json", "recording", "diff", str(old_m), str(new_m), "--suggest"])
    assert rd.returncode == 3, (rd.returncode, rd.stdout, rd.stderr)
    jd = json.loads(rd.stdout)
    sgs = jd["suggested_rules"]
    assert len(sgs) == 1 and sgs[0]["entry"] == 3 and sgs[0]["offset"] == 3 and sgs[0]["length"] == 1 and sgs[0]["kind"] == "digits", sgs
    assert "--entry 3 --offset 3 --length 1 --kind digits" in sgs[0]["command"], sgs[0]
    r_ap = run_cli(cli_exe, ["recording", "allow", str(old_m), "--entry", str(sgs[0]["entry"]),
                             "--offset", str(sgs[0]["offset"]), "--length", str(sgs[0]["length"]), "--kind", sgs[0]["kind"]])
    assert r_ap.returncode == 0, (r_ap.stdout, r_ap.stderr)
    # Entry 2 must remain without rules, entry 3 must have the single rule at offset 3
    rec_lines = [json.loads(line) for line in old_m.read_text(encoding="utf-8").splitlines()]
    assert "rules" not in rec_lines[2] and len(rec_lines[3].get("rules", [])) == 1 and rec_lines[3]["rules"][0]["offset"] == 3, rec_lines
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(old_m), str(new_m)]).returncode == 0

    # 2. Cross-boundary stream reply: AB1 + 2CD vs AB9 + 8CD -> split into entry 2 offset 2 and entry 3 offset 0
    old_cb = tmp / "cross_old.jsonl"
    new_cb = tmp / "cross_new.jsonl"
    write_verified_entries_recording(old_cb, [("tx", b"Q\n"), ("rx", b"AB1"), ("rx", b"2CD")], target_uri="tcp:127.0.0.1:9100")
    write_verified_entries_recording(new_cb, [("tx", b"Q\n"), ("rx", b"AB9"), ("rx", b"8CD")], target_uri="tcp:127.0.0.1:9100")
    rd_cb = run_cli(cli_exe, ["--json", "recording", "diff", str(old_cb), str(new_cb), "--suggest"])
    assert rd_cb.returncode == 3, (rd_cb.returncode, rd_cb.stdout, rd_cb.stderr)
    sgs_cb = json.loads(rd_cb.stdout)["suggested_rules"]
    assert [(s["entry"], s["offset"], s["length"], s["kind"]) for s in sgs_cb] == [
        (2, 2, 1, "digits"),
        (3, 0, 1, "digits"),
    ], sgs_cb
    for s in sgs_cb:
        assert run_cli(cli_exe, ["recording", "allow", str(old_cb), "--entry", str(s["entry"]),
                                 "--offset", str(s["offset"]), "--length", str(s["length"]), "--kind", s["kind"]]).returncode == 0
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(old_cb), str(new_cb)]).returncode == 0

    # 3. Multi-reply UDP exchange: Q -> P1, P2 vs Q -> P1, P9 -> targets entry 3 only
    old_ur = tmp / "udp_mr_old.jsonl"
    new_ur = tmp / "udp_mr_new.jsonl"
    write_verified_entries_recording(old_ur, [("tx", b"Q"), ("rx", b"P1"), ("rx", b"P2")], target_uri="udp:127.0.0.1:9100")
    write_verified_entries_recording(new_ur, [("tx", b"Q"), ("rx", b"P1"), ("rx", b"P9")], target_uri="udp:127.0.0.1:9100")
    rd_ur = run_cli(cli_exe, ["--json", "recording", "diff", str(old_ur), str(new_ur), "--suggest"])
    assert rd_ur.returncode == 3, rd_ur.stdout
    sgs_ur = json.loads(rd_ur.stdout)["suggested_rules"]
    assert len(sgs_ur) == 1 and sgs_ur[0]["entry"] == 3 and sgs_ur[0]["offset"] == 1 and "--entry 3" in sgs_ur[0]["command"], sgs_ur
    assert run_cli(cli_exe, ["recording", "allow", str(old_ur), "--entry", "3", "--offset", "1", "--length", "1", "--kind", "digits"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(old_ur), str(new_ur)]).returncode == 0

    # 3b. Suggested command must shell-escape recording paths with spaces (and metacharacters on POSIX)
    sp_dir = tmp / ("device 'captures' $x" if os.name == "posix" else "device captures")
    sp_dir.mkdir(parents=True, exist_ok=True)
    old_sp = sp_dir / "old rec.jsonl"
    new_sp = sp_dir / "new rec.jsonl"
    write_verified_pairs_recording(old_sp, [(b"Q\n", b"VAL=1\n")], target_uri="tcp:127.0.0.1:9100")
    write_verified_pairs_recording(new_sp, [(b"Q\n", b"VAL=2\n")], target_uri="tcp:127.0.0.1:9100")
    rd_sp = run_cli(cli_exe, ["--json", "recording", "diff", str(old_sp), str(new_sp), "--suggest"])
    assert rd_sp.returncode == 3, (rd_sp.returncode, rd_sp.stdout, rd_sp.stderr)
    sgs_sp = json.loads(rd_sp.stdout)["suggested_rules"]
    assert len(sgs_sp) == 1, sgs_sp
    env = os.environ.copy()
    env["PATH"] = str(Path(cli_exe).parent) + os.pathsep + env.get("PATH", "")
    r_shell = subprocess.run(sgs_sp[0]["command"], shell=True, env=env, text=True, capture_output=True, timeout=30.0)
    assert r_shell.returncode == 0, (sgs_sp[0]["command"], r_shell.returncode, r_shell.stdout, r_shell.stderr)
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(old_sp), str(new_sp)]).returncode == 0

    # 4. Per-entry 256-rule cap: two consecutive stream Tx (and Rx) entries with 130 rules each (=260 total)
    #    must pass seal, diff, and serve (including reply synthesis), while 257 on a single entry is rejected.
    many = tmp / "many_entries_rules.jsonl"
    write_verified_entries_recording(
        many,
        [("tx", b"0" * 130), ("tx", b"0" * 130), ("rx", b"0" * 130), ("rx", b"0" * 130)],
        target_uri="tcp:127.0.0.1:9100",
    )
    mlines = [json.loads(line) for line in many.read_text(encoding="utf-8").splitlines()]
    tx_rules_130 = [{"offset": i, "length": 1, "kind": "digits"} for i in range(130)]
    rx_rules_130_a = [{"offset": 0, "length": 1, "kind": "digits", "fill": "request", "from_offset": 0}] + [
        {"offset": i, "length": 1, "kind": "digits"} for i in range(1, 130)
    ]
    rx_rules_130_b = [{"offset": i, "length": 1, "kind": "digits"} for i in range(130)]
    mlines[1]["rules"] = tx_rules_130
    mlines[2]["rules"] = tx_rules_130
    mlines[3]["rules"] = rx_rules_130_a
    mlines[4]["rules"] = rx_rules_130_b
    many.write_text("\n".join(json.dumps(obj, separators=(",", ":")) for obj in mlines) + "\n", encoding="utf-8", newline="\n")
    r_ms = run_cli(cli_exe, ["--json", "recording", "seal", str(many)])
    assert r_ms.returncode == 0 and json.loads(r_ms.stdout).get("rule_count") == 520, (r_ms.returncode, r_ms.stdout, r_ms.stderr)
    assert run_cli(cli_exe, ["--json", "recording", "diff", str(many), str(many)]).returncode == 0
    proc_m = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(many), "--tcp", "127.0.0.1:0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        rdy_m = parse_ndjson_lines(proc_m.stdout.readline(), expected_count=1)[0]
        with socket.create_connection((rdy_m["host"], rdy_m["port"]), timeout=5.0) as sock:
            sock.settimeout(5.0)
            sock.sendall(b"7" + b"9" * 259)
            got_m = _recv_exact_sock(sock, 260)
            assert got_m == b"7" + b"0" * 259, repr(got_m[:16])
        rest_m, _ = proc_m.communicate(timeout=15)
        res_m = parse_ndjson_lines(rest_m, expected_count=1)[0]
        assert proc_m.returncode == 0 and res_m.get("ok") is True, (proc_m.returncode, res_m)
    finally:
        if proc_m.poll() is None:
            proc_m.kill()
            proc_m.wait(timeout=5)
    too_many = tmp / "too_many_single_entry.jsonl"
    write_verified_entries_recording(too_many, [("tx", b"0" * 257), ("rx", b"OK")], target_uri="tcp:127.0.0.1:9100")
    tlines = [json.loads(line) for line in too_many.read_text(encoding="utf-8").splitlines()]
    tlines[1]["rules"] = [{"offset": i, "length": 1, "kind": "digits"} for i in range(257)]
    too_many.write_text("\n".join(json.dumps(obj, separators=(",", ":")) for obj in tlines) + "\n", encoding="utf-8", newline="\n")
    assert run_cli(cli_exe, ["--json", "recording", "seal", str(too_many)]).returncode == 2

    # 5. Zero-length UDP request retries: both between exchanges AND during the final quiet period
    udp_z2 = tmp / "udp_zero_2ex.jsonl"
    write_verified_pairs_recording(udp_z2, [(b"", b"ACK0"), (b"NEXT", b"ACK1")], target_uri="udp:127.0.0.1:9100")
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(udp_z2), "--udp", "127.0.0.1:0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        rdy = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
        addr = (rdy["host"], rdy["port"])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5.0)
            sock.sendto(b"", addr)
            assert sock.recvfrom(4096)[0] == b"ACK0"
            # Retry zero-length request before exchange 2
            sock.sendto(b"", addr)
            assert sock.recvfrom(4096)[0] == b"ACK0"
            sock.sendto(b"NEXT", addr)
            assert sock.recvfrom(4096)[0] == b"ACK1"
        rest, _ = proc.communicate(timeout=15)
        res = parse_ndjson_lines(rest, expected_count=1)[0]
        assert proc.returncode == 0 and res.get("ok") is True and res.get("repeated_requests_answered") == 1, (proc.returncode, res)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    udp_z1 = tmp / "udp_zero_1ex.jsonl"
    write_verified_pairs_recording(udp_z1, [(b"", b"ACK0")], target_uri="udp:127.0.0.1:9100")
    proc2 = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(udp_z1), "--udp", "127.0.0.1:0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        rdy2 = parse_ndjson_lines(proc2.stdout.readline(), expected_count=1)[0]
        addr2 = (rdy2["host"], rdy2["port"])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5.0)
            sock.sendto(b"", addr2)
            assert sock.recvfrom(4096)[0] == b"ACK0"
            # Retry zero-length request during the final 1s quiet period
            sock.sendto(b"", addr2)
            assert sock.recvfrom(4096)[0] == b"ACK0"
        rest2, _ = proc2.communicate(timeout=15)
        res2 = parse_ndjson_lines(rest2, expected_count=1)[0]
        assert proc2.returncode == 0 and res2.get("ok") is True and res2.get("repeated_requests_answered") == 1, (proc2.returncode, res2)
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait(timeout=5)


def verify_packaged_rules(cli_exe: str, tmp: Path) -> list[str]:
    transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
    for tr in transports:
        test_replay_with_rules(cli_exe, tmp, tr)
        test_serve_with_rules(cli_exe, tmp, tr)
    test_wrong_first_datagram(cli_exe, tmp)
    test_seal_and_strict_schema(cli_exe, tmp)
    test_unknown_rule_with_right_digests(cli_exe, tmp)
    test_seal_refuses_edited_bytes(cli_exe, tmp)
    test_failed_write_keeps_the_recording(cli_exe, tmp)
    test_blocked_record_stays_beside(cli_exe, tmp)
    test_write_keeps_link_and_permissions(cli_exe, tmp)
    test_write_keeps_access_list(cli_exe, tmp)
    test_write_refuses_a_recording_of_another_user_or_group(cli_exe, tmp)
    test_recording_diff_200_exchanges(cli_exe, tmp)
    test_diff_suggest_multi_entry_and_udp_zero_len_retry(cli_exe, tmp)
    return transports


def verify_old_cli_refuses(new_cli: str, old_cli: str, tmp: Path, format_version: int, rule: list[str]) -> None:
    """Prove that a published pl-cli refuses a recording of a newer format, which this build makes with `rule`."""
    rec = tmp / "for_old_cli.jsonl"
    r_rec = run_cli(new_cli, ["--json", "record", str(rec), "sim-tcp:192.0.2.10:9100"])
    assert r_rec.returncode == 0, (r_rec.returncode, r_rec.stdout, r_rec.stderr)
    r_allow = run_cli(new_cli, ["recording", "allow", str(rec), *rule])
    assert r_allow.returncode == 0, (r_allow.returncode, r_allow.stdout, r_allow.stderr)
    hdr = json.loads(rec.read_text(encoding="utf-8").splitlines()[0])
    assert hdr.get("format_version") == format_version, hdr

    # New pl-cli accepts it.
    r_new = run_cli(new_cli, ["--json", "replay", str(rec), "sim-tcp:192.0.2.10:9100"])
    assert r_new.returncode == 0 and json.loads(r_new.stdout).get("ok") is True, (r_new.returncode, r_new.stdout, r_new.stderr)

    # The old one refuses it in both `serve` and `replay` with exit 3.
    r_old_serve = run_cli(old_cli, ["--json", "serve", str(rec), "--tcp", "127.0.0.1:0"])
    assert r_old_serve.returncode == 3, (r_old_serve.returncode, r_old_serve.stdout, r_old_serve.stderr)
    j_s = json.loads(r_old_serve.stdout)
    assert j_s.get("ok") is False and ("format" in j_s.get("error", "").lower() or "header" in j_s.get("error", "").lower()), j_s

    r_old_replay = run_cli(old_cli, ["--json", "replay", str(rec), "sim-tcp:192.0.2.10:9100"])
    assert r_old_replay.returncode == 3, (r_old_replay.returncode, r_old_replay.stdout, r_old_replay.stderr)
    j_r = json.loads(r_old_replay.stdout)
    assert j_r.get("ok") is False and ("format" in j_r.get("error", "").lower() or "header" in j_r.get("error", "").lower()), j_r


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_cli_rules.py <path-to-pl-cli> [--old-cli <path-to-v0.11.0-pl-cli>]", file=sys.stderr)
        return 2
    cli_exe = str(Path(sys.argv[1]).resolve())
    old_cli = ""
    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "--old-cli" and i + 1 < len(sys.argv):
            old_cli = str(Path(sys.argv[i + 1]).resolve())
            i += 2
        else:
            print(f"Unknown argument: {sys.argv[i]}", file=sys.stderr)
            return 2
    with tempfile.TemporaryDirectory(prefix="pl_cli_rules_") as td:
        tmp = Path(td)
        if old_cli:
            verify_old_cli_refuses(cli_exe, old_cli, tmp, 2, ["--after", "FW=", "--length", "5", "--kind", "any"])
            print(f"OLD_CLI_REFUSES_FORMAT2_OK old_cli={Path(old_cli).name}")
            return 0
        transports = verify_packaged_rules(cli_exe, tmp)
    print(f"CLI_RECORDING_RULES_AND_DIFF_OK transports={','.join(transports)} diff_200=1_changed_silent_rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
