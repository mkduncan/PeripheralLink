#!/usr/bin/env python3
"""
Independent Python client verification for `pl-cli serve <recording>`.

Verifies:
1. Records a deterministic 6-exchange simulator session via `pl-cli record`.
2. Records a 4-exchange session against an independent non-simulator Python TCP
   responder speaking a custom protocol, closes the responder, and serves that
   recording over loopback TCP (all OSes) and POSIX PTY (Linux/macOS), checking
   every reply byte-for-byte.
3. Asserts every single line emitted on stdout under `--json` parses
   independently as a JSON object (strict NDJSON).
4. Verifies a stalled client that sends a matching request and stops reading
   terminates the server within `--timeout` + 1 second with exit code `1` and
   `timed_out == true` (TCP on all OSes with 6 MiB reply; PTY on POSIX with
   256 KiB reply).
5. On POSIX, verifies a client that waits 2.1 seconds before reading the final
   PTY reply still receives every byte intact, and the server exits `0` once
   the slave closes.
6. Sends an unexpected request at exchange 2 and asserts `pl-cli serve` exits
   with code `3` and reports `mismatch_exchange == 2` (1-based).
7. Refuses a tampered recording (flipped nibble) with exit code `3` BEFORE
   opening any TCP port (no `ready` event; unbound probe port stays refused).
8. Refuses non-loopback / non-RFC5737 bind addresses (exit `2`) and missing
   arguments (exit `2`, single-line NDJSON).
"""
from __future__ import annotations

import hashlib
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def parse_ndjson_lines(raw: str, expected_count: int | None = None) -> list[dict]:
    lines = raw.splitlines()
    if not lines:
        raise AssertionError("expected NDJSON output on stdout, got empty output")
    objs: list[dict] = []
    for idx, line in enumerate(lines, start=1):
        assert line.strip(), f"empty NDJSON line {idx} in stdout: {raw!r}"
        obj = json.loads(line)
        assert isinstance(obj, dict), f"NDJSON line {idx} is not a JSON object: {line!r}"
        objs.append(obj)
    if expected_count is not None:
        assert len(objs) == expected_count, (
            f"expected {expected_count} NDJSON lines, got {len(objs)}: {raw!r}"
        )
    return objs


def load_pairs(rec_path: Path) -> list[tuple[bytes, bytes]]:
    lines = rec_path.read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines[1:-1]]
    pairs: list[tuple[bytes, bytes]] = []
    for i in range(0, len(entries), 2):
        assert entries[i]["direction"] == 0
        assert entries[i + 1]["direction"] == 1
        pairs.append((bytes.fromhex(entries[i]["payload_hex"]), bytes.fromhex(entries[i + 1]["payload_hex"])))
    return pairs


def write_verified_single_pair_recording(path: Path, tx: bytes, rx: bytes) -> None:
    hdr = {
        "record_type": "pl_session_header",
        "format_version": 1,
        "target_uri": "tcp:127.0.0.1:9100",
        "profile_id": "custom-bulk-test",
        "sim_seed": 0,
        "sdk_version": "0.8.0",
    }
    e_tx = {
        "seq": 1,
        "timestamp_ns": 1000,
        "correlation_id": "stall-1",
        "device_id": "custom-bulk",
        "transport": "tcp:127.0.0.1:9100",
        "direction": 0,
        "summary": "tx",
        "payload_hex": tx.hex(),
        "redacted": False,
    }
    e_rx = {
        "seq": 2,
        "timestamp_ns": 2000,
        "correlation_id": "stall-1",
        "device_id": "custom-bulk",
        "transport": "tcp:127.0.0.1:9100",
        "direction": 1,
        "summary": "rx",
        "payload_hex": rx.hex(),
        "redacted": False,
    }
    body_lines = [
        json.dumps(hdr, separators=(",", ":")),
        json.dumps(e_tx, separators=(",", ":")),
        json.dumps(e_rx, separators=(",", ":")),
    ]
    body = ("\n".join(body_lines) + "\n").encode("utf-8")
    entries_sha = hashlib.sha256(body).hexdigest()
    ph = hashlib.sha256()
    for direction, payload in ((0, tx), (1, rx)):
        ph.update(struct.pack(">BI", direction, len(payload)))
        ph.update(payload)
    payload_sha = ph.hexdigest()
    ftr = {
        "record_type": "pl_session_footer",
        "entry_count": 2,
        "entries_sha256": entries_sha,
        "payload_sha256": payload_sha,
    }
    path.write_bytes(body + (json.dumps(ftr, separators=(",", ":")) + "\n").encode("utf-8"))


def record_from_nonsim_server(cli_exe: str, tmp: Path) -> tuple[Path, list[tuple[bytes, bytes]]]:
    expected_map = {
        b"?IDENT": b"CUSTOM-METER-V1 SN=TEST-9001\r\n",
        b"?TEMP": b"TEMP=23.45C\r\n",
        b"!MODE HIGH": b"OK MODE=HIGH\r\n",
        b"?STATUS": b"STATUS=ONLINE MODE=HIGH\r\n",
    }
    cmds = [b"?IDENT", b"?TEMP", b"!MODE HIGH", b"?STATUS"]
    cmds_file = tmp / "nonsim_cmds.txt"
    cmds_file.write_text("\n".join(c.decode("ascii") for c in cmds) + "\n", encoding="utf-8", newline="\n")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(10.0)
    port = srv.getsockname()[1]
    stop_ev = threading.Event()
    srv_err: list[BaseException] = []

    def serve_once() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(5.0)
                buf = bytearray()
                while not stop_ev.is_set():
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    while b"\n" in buf:
                        idx = buf.index(b"\n")
                        line = bytes(buf[:idx]).rstrip(b"\r")
                        del buf[: idx + 1]
                        reply = expected_map.get(line, b"ERR UNKNOWN\r\n")
                        conn.sendall(reply)
        except BaseException as exc:  # pragma: no cover - surfaced below
            srv_err.append(exc)
        finally:
            srv.close()

    thr = threading.Thread(target=serve_once, daemon=True)
    thr.start()
    rec_path = tmp / "nonsim_session.jsonl"
    try:
        r = subprocess.run(
            [cli_exe, "--json", "--timeout", "5000", "record", str(rec_path), f"tcp:127.0.0.1:{port}", "--commands", str(cmds_file)],
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert r.returncode == 0, f"non-sim record failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
    finally:
        stop_ev.set()
        thr.join(timeout=5.0)
    assert not srv_err, f"non-sim responder error: {srv_err}"

    pairs = load_pairs(rec_path)
    expected_pairs = [(c + b"\r\n", expected_map[c]) for c in cmds]
    assert pairs == expected_pairs, f"non-sim recording mismatch: got={pairs!r} expected={expected_pairs!r}"
    return rec_path, pairs


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def read_fd_exact(fd: int, n: int, timeout_s: float = 5.0) -> bytes:
    got = bytearray()
    deadline = time.monotonic() + timeout_s
    while len(got) < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            break
        chunk = os.read(fd, n - len(got))
        if not chunk:
            break
        got.extend(chunk)
    return bytes(got)


def test_missing_args_ndjson(cli_exe: str) -> None:
    res = subprocess.run([cli_exe, "--json", "serve"], text=True, capture_output=True, timeout=10)
    assert res.returncode == 2, f"expected exit 2 for missing args, got {res.returncode}: {res.stdout!r}"
    objs = parse_ndjson_lines(res.stdout, expected_count=1)
    assert objs[0].get("ok") is False and objs[0].get("command") == "serve"


def test_tcp_happy_path(cli_exe: str, rec_path: Path, pairs: list[tuple[bytes, bytes]]) -> None:
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(rec_path), "--tcp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        assert ready_line, f"serve did not emit ready line; stderr={proc.stderr.read()}"
        ready = parse_ndjson_lines(ready_line, expected_count=1)[0]
        assert ready["ok"] is True and ready["event"] == "ready" and ready["transport"] == "tcp"
        port = int(ready["port"])
        assert port > 0 and ready["exchanges"] == len(pairs)

        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
            s.settimeout(5.0)
            for idx, (tx, exp_rx) in enumerate(pairs, start=1):
                s.sendall(tx)
                got_rx = recv_exact(s, len(exp_rx))
                assert got_rx == exp_rx, (
                    f"TCP byte mismatch at exchange {idx}: expected={exp_rx!r} got={got_rx!r}"
                )

        rest, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"serve tcp failed rc={proc.returncode} out={rest!r} err={stderr!r}"
        done = parse_ndjson_lines(rest, expected_count=1)[0]
        assert done["ok"] is True and done["event"] == "done"
        assert done["exchanges_served"] == len(pairs)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_tcp_unexpected_request_exchange2(cli_exe: str, rec_path: Path, pairs: list[tuple[bytes, bytes]]) -> None:
    assert len(pairs) >= 2
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "5000", "serve", str(rec_path), "--tcp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
        port = int(ready["port"])
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
            s.settimeout(5.0)
            tx1, rx1 = pairs[0]
            s.sendall(tx1)
            assert recv_exact(s, len(rx1)) == rx1
            bad = bytearray(pairs[1][0])
            bad[0] = ord("X") if bad[0] != ord("X") else ord("Y")
            s.sendall(bytes(bad))

        rest, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 3, f"expected exit 3 on unexpected request, got {proc.returncode} out={rest!r} err={stderr!r}"
        err = parse_ndjson_lines(rest, expected_count=1)[0]
        assert err["ok"] is False
        assert err["mismatch_exchange"] == 2, f"expected 1-based mismatch_exchange=2, got {err}"
        assert "exchange 2" in err["error"], err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_tcp_stalled_client_timeout(cli_exe: str, tmp: Path) -> None:
    tx = b"?BULK\r\n"
    rx = b"B" * (6 * 1024 * 1024)
    bulk_rec = tmp / "bulk_tcp.jsonl"
    write_verified_single_pair_recording(bulk_rec, tx, rx)

    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "2000", "serve", str(bulk_rec), "--tcp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        assert ready_line, f"stalled tcp: missing ready line; stderr={proc.stderr.read()}"
        ready = parse_ndjson_lines(ready_line, expected_count=1)[0]
        port = int(ready["port"])

        t0 = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.settimeout(5.0)
            s.connect(("127.0.0.1", port))
            s.sendall(tx)
            # Intentionally stop reading while keeping socket open.
            rest, stderr = proc.communicate(timeout=6.0)
            elapsed = time.monotonic() - t0
        assert proc.returncode == 1, f"expected exit 1 on stalled TCP client, got {proc.returncode} out={rest!r} err={stderr!r}"
        assert 1.2 <= elapsed <= 3.0, f"stalled TCP server elapsed={elapsed:.2f}s outside [1.2, 3.0]"
        err = parse_ndjson_lines(rest, expected_count=1)[0]
        assert err["ok"] is False and err.get("timed_out") is True, f"unexpected stalled TCP error: {err}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_tampered_refused_before_port_opens(cli_exe: str, rec_path: Path, tmp: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        unused_port = probe.getsockname()[1]

    lines = rec_path.read_text(encoding="utf-8").splitlines()
    rx_entry = json.loads(lines[2])
    ph = rx_entry["payload_hex"]
    rx_entry["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
    lines[2] = json.dumps(rx_entry, separators=(",", ":"))
    tampered = tmp / "tampered.jsonl"
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    res = subprocess.run(
        [cli_exe, "--json", "--timeout", "3000", "serve", str(tampered), "--tcp", f"127.0.0.1:{unused_port}"],
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert res.returncode == 3, f"expected exit 3 on tampered recording, got {res.returncode}: {res.stdout} {res.stderr}"
    obj = parse_ndjson_lines(res.stdout, expected_count=1)[0]
    assert obj.get("event") != "ready" and obj["ok"] is False and obj.get("tampered") is True

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as chk:
        chk.settimeout(0.5)
        try:
            chk.connect(("127.0.0.1", unused_port))
            raise AssertionError("port unexpectedly accepted connection after tampered recording")
        except OSError:
            pass


def test_refuses_non_loopback_bind(cli_exe: str, rec_path: Path) -> None:
    for bad_addr in ("0.0.0.0:0", "8.8.8.8:9100"):
        res = subprocess.run(
            [cli_exe, "--json", "serve", str(rec_path), "--tcp", bad_addr],
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert res.returncode == 2, f"expected exit 2 for {bad_addr}, got {res.returncode}: {res.stdout}"
        obj = parse_ndjson_lines(res.stdout, expected_count=1)[0]
        assert obj["ok"] is False


def _configure_raw_pty(fd: int) -> None:
    import termios

    attrs = termios.tcgetattr(fd)
    attrs[0] = 0
    attrs[1] = 0
    attrs[2] = (attrs[2] & ~termios.CSIZE) | termios.CS8 | termios.CLOCAL | termios.CREAD
    attrs[3] = 0
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)


def test_pty_happy_and_slow_final_reply(cli_exe: str, rec_path: Path, pairs: list[tuple[bytes, bytes]], final_delay_s: float = 0.0) -> None:
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(rec_path), "--pty"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        assert ready_line, f"serve --pty did not emit ready line; stderr={proc.stderr.read()}"
        ready = parse_ndjson_lines(ready_line, expected_count=1)[0]
        assert ready["ok"] is True and ready["event"] == "ready" and ready["transport"] == "pty"
        pty_path = ready["pty_path"]
        assert os.path.exists(pty_path), f"PTY path missing: {pty_path}"

        fd = os.open(pty_path, os.O_RDWR | os.O_NOCTTY)
        try:
            _configure_raw_pty(fd)
            for idx, (tx, exp_rx) in enumerate(pairs, start=1):
                mv = memoryview(tx)
                sent = 0
                while sent < len(tx):
                    sent += os.write(fd, mv[sent:])
                if final_delay_s > 0.0 and idx == len(pairs):
                    time.sleep(final_delay_s)
                got = read_fd_exact(fd, len(exp_rx), timeout_s=5.0)
                assert got == exp_rx, (
                    f"PTY byte mismatch at exchange {idx} (delay={final_delay_s}s): "
                    f"expected={exp_rx!r} got={got!r}"
                )
        finally:
            t_close = time.monotonic()
            os.close(fd)

        rest, stderr = proc.communicate(timeout=3.0)
        close_elapsed = time.monotonic() - t_close
        assert proc.returncode == 0, f"serve pty failed rc={proc.returncode} out={rest!r} err={stderr!r}"
        assert close_elapsed <= 3.0, f"serve pty took {close_elapsed:.2f}s after slave close"
        done = parse_ndjson_lines(rest, expected_count=1)[0]
        assert done["ok"] is True and done["event"] == "done"
        assert done["exchanges_served"] == len(pairs)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_pty_stalled_client_timeout(cli_exe: str, tmp: Path) -> None:
    tx = b"?BULK\r\n"
    rx = b"P" * (256 * 1024)
    bulk_rec = tmp / "bulk_pty.jsonl"
    write_verified_single_pair_recording(bulk_rec, tx, rx)

    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "2000", "serve", str(bulk_rec), "--pty"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        assert ready_line, f"stalled pty: missing ready line; stderr={proc.stderr.read()}"
        ready = parse_ndjson_lines(ready_line, expected_count=1)[0]
        pty_path = ready["pty_path"]

        t0 = time.monotonic()
        fd = os.open(pty_path, os.O_RDWR | os.O_NOCTTY)
        try:
            _configure_raw_pty(fd)
            mv = memoryview(tx)
            sent = 0
            while sent < len(tx):
                sent += os.write(fd, mv[sent:])
            # Intentionally stop reading while keeping slave open.
            rest, stderr = proc.communicate(timeout=6.0)
            elapsed = time.monotonic() - t0
        finally:
            os.close(fd)
        assert proc.returncode == 1, f"expected exit 1 on stalled PTY client, got {proc.returncode} out={rest!r} err={stderr!r}"
        assert 1.2 <= elapsed <= 3.0, f"stalled PTY server elapsed={elapsed:.2f}s outside [1.2, 3.0]"
        err = parse_ndjson_lines(rest, expected_count=1)[0]
        assert err["ok"] is False and err.get("timed_out") is True, f"unexpected stalled PTY error: {err}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_cli_serve.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    cli_exe = sys.argv[1]

    with tempfile.TemporaryDirectory(prefix="pl_cli_serve_") as tmpdir:
        tmp = Path(tmpdir)
        rec_path = tmp / "session.jsonl"
        r = subprocess.run(
            [cli_exe, "--json", "record", str(rec_path), "sim-tcp:192.0.2.10:9100"],
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert r.returncode == 0, f"record failed: {r.returncode} {r.stdout} {r.stderr}"
        pairs = load_pairs(rec_path)
        assert len(pairs) == 6

        nonsim_rec, nonsim_pairs = record_from_nonsim_server(cli_exe, tmp)

        test_missing_args_ndjson(cli_exe)
        test_tampered_refused_before_port_opens(cli_exe, rec_path, tmp)
        test_refuses_non_loopback_bind(cli_exe, rec_path)
        test_tcp_happy_path(cli_exe, rec_path, pairs)
        test_tcp_happy_path(cli_exe, nonsim_rec, nonsim_pairs)
        test_tcp_unexpected_request_exchange2(cli_exe, rec_path, pairs)
        test_tcp_stalled_client_timeout(cli_exe, tmp)
        if os.name == "posix":
            test_pty_happy_and_slow_final_reply(cli_exe, rec_path, pairs, final_delay_s=0.0)
            test_pty_happy_and_slow_final_reply(cli_exe, nonsim_rec, nonsim_pairs, final_delay_s=2.1)
            test_pty_stalled_client_timeout(cli_exe, tmp)
            print(
                f"CLI_SERVE_OK tcp_exchanges={len(pairs)} nonsim_exchanges={len(nonsim_pairs)} "
                f"pty_exchanges={len(pairs)} pty_slow_reply_ok=true stalled_timeout_ok=true "
                "ndjson_ok=true tampered_refused=true mismatch_exchange=2"
            )
        else:
            pr = subprocess.run(
                [cli_exe, "--json", "serve", str(rec_path), "--pty"],
                text=True,
                capture_output=True,
                timeout=10,
            )
            assert pr.returncode == 4, f"expected exit 4 for --pty on Windows, got {pr.returncode}: {pr.stdout}"
            parse_ndjson_lines(pr.stdout, expected_count=1)
            print(
                f"CLI_SERVE_OK tcp_exchanges={len(pairs)} nonsim_exchanges={len(nonsim_pairs)} "
                "pty_unsupported_exit4=true stalled_timeout_ok=true "
                "ndjson_ok=true tampered_refused=true mismatch_exchange=2"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
