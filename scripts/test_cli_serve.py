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
9. Checks from the client's side what every `--fault` does over TCP, UDP, and
   (POSIX) PTY, how the server ends, and that a fault the transport cannot show
   is refused before a port opens.
10. Serves twenty clients one after another with `--loop` over TCP, UDP, and
    (POSIX) PTY, and goes on after a client that fails, leaves, or saw a fault.
    A client that sends a request in pieces (TCP, POSIX PTY) or reads a long
    reply slowly (POSIX PTY) is served as long as each pause is shorter than
    `--timeout`.
11. Reports a request after the last recorded exchange over TCP, UDP, and (POSIX)
    PTY, with exit code `3`, whether it comes together with the last request or
    after the last reply, and also with `--loop` (TCP, UDP).
"""
from __future__ import annotations

import hashlib
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from clock_limits import lasted_at_least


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
        "sdk_version": "0.15.0",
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
        assert "exchange 2" in err["error"] and err["incomplete"] is False, err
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


def write_verified_pairs_recording(
    path: Path,
    pairs: list[tuple[bytes, bytes]],
    *,
    target_uri: str = "udp:127.0.0.1:9100",
    profile_id: str = "custom-udp-test",
) -> None:
    hdr = {
        "record_type": "pl_session_header",
        "format_version": 1,
        "target_uri": target_uri,
        "profile_id": profile_id,
        "sim_seed": 0,
        "sdk_version": "0.15.0",
    }
    body_lines = [json.dumps(hdr, separators=(",", ":"))]
    ph = hashlib.sha256()
    seq = 0
    for idx, (tx, rx) in enumerate(pairs, start=1):
        replies = rx if isinstance(rx, list) else [rx]
        for direction, summary, payload in ((0, "tx", tx), *((1, "rx", reply) for reply in replies)):
            seq += 1
            entry = {
                "seq": seq,
                "timestamp_ns": seq * 1000,
                "correlation_id": f"udp-{idx}",
                "device_id": "custom-udp",
                "transport": target_uri,
                "direction": direction,
                "summary": summary,
                "payload_hex": payload.hex(),
                "redacted": False,
            }
            body_lines.append(json.dumps(entry, separators=(",", ":")))
            ph.update(struct.pack(">BI", direction, len(payload)))
            ph.update(payload)
    body = ("\n".join(body_lines) + "\n").encode("utf-8")
    ftr = {
        "record_type": "pl_session_footer",
        "entry_count": seq,
        "entries_sha256": hashlib.sha256(body).hexdigest(),
        "payload_sha256": ph.hexdigest(),
    }
    path.write_bytes(body + (json.dumps(ftr, separators=(",", ":")) + "\n").encode("utf-8"))


def record_from_nonsim_udp_server(cli_exe: str, tmp: Path) -> tuple[Path, list[tuple[bytes, bytes]]]:
    scripted = [
        (b"PING\r\n", b"PONG 1\n"),
        (b"HELLO\r\n", b"WORLD\x00\x01!\n"),
        (b"SIZE?\r\n", b"1400\n"),
    ]
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(5.0)
    port = srv.getsockname()[1]

    def _run() -> None:
        try:
            for exp_tx, rep_rx in scripted:
                data, peer = srv.recvfrom(65536)
                assert data == exp_tx, f"UDP responder got {data!r}, expected {exp_tx!r}"
                srv.sendto(rep_rx, peer)
        finally:
            srv.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()

    cmds_file = tmp / "nonsim_udp_cmds.txt"
    cmds_file.write_text("PING\nHELLO\nSIZE?\n", encoding="utf-8")
    rec_path = tmp / "nonsim_udp.jsonl"
    r = subprocess.run(
        [
            cli_exe, "--json", "--timeout", "3000", "record", str(rec_path),
            f"udp:127.0.0.1:{port}", "--commands", str(cmds_file),
        ],
        text=True,
        capture_output=True,
        timeout=15,
    )
    t.join(timeout=5.0)
    assert r.returncode == 0, f"non-sim UDP record failed: {r.returncode} {r.stdout} {r.stderr}"
    pairs = load_pairs(rec_path)
    assert pairs == scripted, f"recorded UDP pairs mismatch: {pairs!r} != {scripted!r}"
    return rec_path, pairs


def test_udp_happy_and_replay(cli_exe: str, rec_path: Path, pairs: list[tuple[bytes, bytes]]) -> None:
    # 1. Independent Python SOCK_DGRAM client
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "8000", "serve", str(rec_path), "--udp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        ready = parse_ndjson_lines(ready_line, expected_count=1)[0]
        assert ready["ok"] is True and ready["event"] == "ready" and ready["transport"] == "udp"
        port = ready["port"]
        assert isinstance(ready["host"], str) and isinstance(port, int) and port > 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
            cli.settimeout(4.0)
            for idx, (tx, exp_rx) in enumerate(pairs, start=1):
                cli.sendto(tx, ("127.0.0.1", port))
                got, addr = cli.recvfrom(65536)
                assert addr[1] == port
                assert got == exp_rx, f"UDP exchange {idx}: got {got!r}, expected {exp_rx!r}"
        rest, stderr = proc.communicate(timeout=5.0)
        assert proc.returncode == 0, f"serve udp failed: {proc.returncode} {rest} {stderr}"
        done = parse_ndjson_lines(rest, expected_count=1)[0]
        assert done["ok"] is True and done["event"] == "done" and done["transport"] == "udp"
        assert done["exchanges_served"] == len(pairs)
        assert done["ignored_other_sender_datagrams"] == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    # 2. `pl-cli replay` against a fresh `pl-cli serve --udp`
    proc2 = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "8000", "serve", str(rec_path), "--udp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready2 = parse_ndjson_lines(proc2.stdout.readline(), expected_count=1)[0]
        port2 = ready2["port"]
        rep = subprocess.run(
            [cli_exe, "--json", "--timeout", "3000", "replay", str(rec_path), f"udp:127.0.0.1:{port2}"],
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert rep.returncode == 0, f"UDP replay failed: {rep.returncode} {rep.stdout} {rep.stderr}"
        rest2, stderr2 = proc2.communicate(timeout=5.0)
        assert proc2.returncode == 0, f"serve udp (for replay) failed: {proc2.returncode} {rest2} {stderr2}"
        done2 = parse_ndjson_lines(rest2, expected_count=1)[0]
        assert done2["exchanges_served"] == len(pairs)
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait(timeout=5)


def test_udp_boundaries_and_second_sender(cli_exe: str, tmp: Path) -> None:
    pairs = [
        (b"START", b"OK1"),
        (b"BIN\x00\r\n\xffDATA", b"\x00\x01\r\n\xfe\xff"),
        (b"BIG:" + bytes(range(256)) * 5, b"R:" + (b"0123456789abcdef" * 87) + b"END"),
        (b"A", b"111"),
        (b"B", b"2222"),
    ]
    rec = tmp / "udp_bounds.jsonl"
    write_verified_pairs_recording(rec, pairs)

    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "8000", "serve", str(rec), "--udp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
        port = ready["port"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as primary, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            primary.settimeout(4.0)
            other.settimeout(0.35)
            primary.bind(("127.0.0.1", 0))
            other.bind(("127.0.0.1", 0))

            # A stray datagram before the first request must not take the client's place.
            other.sendto(b"STRAY", ("127.0.0.1", port))
            time.sleep(0.05)

            # Exchange 1 locks onto primary; an exact repeat gets the same reply and does not count as exchange 2.
            for _ in range(3):
                primary.sendto(pairs[0][0], ("127.0.0.1", port))
                r1, _ = primary.recvfrom(65536)
                assert r1 == pairs[0][1], r1

            # Second sender sends bogus datagram AND exact copy of exchange 2; neither must be answered
            other.sendto(b"ROGUE", ("127.0.0.1", port))
            other.sendto(pairs[1][0], ("127.0.0.1", port))
            for attempt in range(2):
                try:
                    rogue_rep, _ = other.recvfrom(65536)
                    raise AssertionError(f"second sender unexpectedly received reply {rogue_rep!r} on attempt {attempt}")
                except socket.timeout:
                    pass

            # Exchanges 2 and 3 (binary + 1400-byte payload)
            for idx in (1, 2):
                primary.sendto(pairs[idx][0], ("127.0.0.1", port))
                got, _ = primary.recvfrom(65536)
                assert got == pairs[idx][1], f"UDP boundary mismatch at {idx + 1}: len {len(got)} vs {len(pairs[idx][1])}"

            # Exchanges 4 & 5 sent back-to-back before reading either; boundaries must stay intact
            primary.sendto(pairs[3][0], ("127.0.0.1", port))
            time.sleep(0.05)
            primary.sendto(pairs[4][0], ("127.0.0.1", port))
            got4, _ = primary.recvfrom(65536)
            got5, _ = primary.recvfrom(65536)
            assert got4 == b"111", f"expected separate datagram b'111', got {got4!r}"
            assert got5 == b"2222", f"expected separate datagram b'2222', got {got5!r}"

            # The last reply can be lost too, so its request may also be repeated.
            time.sleep(0.2)
            primary.sendto(pairs[4][0], ("127.0.0.1", port))
            again, _ = primary.recvfrom(65536)
            assert again == b"2222", f"expected the last reply again, got {again!r}"

        rest, stderr = proc.communicate(timeout=5.0)
        assert proc.returncode == 0, f"UDP bounds serve failed: {proc.returncode} {rest} {stderr}"
        done = parse_ndjson_lines(rest, expected_count=1)[0]
        assert done["ok"] is True and done["exchanges_served"] == len(pairs)
        assert done["ignored_other_sender_datagrams"] == 3, f"unexpected ignored count: {done}"
        assert done["repeated_requests_answered"] == 3, f"unexpected repeat count: {done}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_udp_boundary_mismatch(cli_exe: str, tmp: Path) -> None:
    pairs = [(b"AA", b"11"), (b"BB", b"22"), (b"CC", b"33")]
    rec = tmp / "udp_mismatch.jsonl"
    write_verified_pairs_recording(rec, pairs)
    # (requests that are answered, the datagram that joins two requests, exchange, byte offset, timeout in ms)
    for answered, joined, exchange, offset, timeout_ms in (
        (0, b"AABB", 1, 2, 700),  # no client yet: named once the time is up
        (1, b"BBCC", 2, 2, 5000),
    ):
        proc = subprocess.Popen(
            [cli_exe, "--json", "--timeout", str(timeout_ms), "serve", str(rec), "--udp", "127.0.0.1:0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
            port = ready["port"]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
                cli.settimeout(4.0)
                for idx in range(answered):
                    cli.sendto(pairs[idx][0], ("127.0.0.1", port))
                    assert cli.recvfrom(65536)[0] == pairs[idx][1]
                cli.sendto(joined, ("127.0.0.1", port))
                rest, stderr = proc.communicate(timeout=5.0)
            assert proc.returncode == 3, f"expected exit 3 on boundary mismatch, got {proc.returncode} {rest} {stderr}"
            err = parse_ndjson_lines(rest, expected_count=1)[0]
            assert err["ok"] is False and err.get("mismatch_exchange") == exchange, err
            assert err.get("mismatch_byte_offset") == offset and err.get("actual_hex", "").lower() == joined.hex(), err
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def test_udp_arg_and_tamper_guards(cli_exe: str, rec_path: Path, tmp: Path) -> None:
    # Tampered recording refused BEFORE binding UDP port
    tampered = tmp / "tampered_udp.jsonl"
    raw = rec_path.read_text(encoding="utf-8")
    tampered.write_text(raw.replace('"direction":0', '"direction":0 ', 1), encoding="utf-8")
    r_tamp = subprocess.run(
        [cli_exe, "--json", "--timeout", "2000", "serve", str(tampered), "--udp", "127.0.0.1:0"],
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert r_tamp.returncode == 3, f"expected exit 3 on tampered UDP rec, got {r_tamp.returncode}: {r_tamp.stdout}"
    t_obj = parse_ndjson_lines(r_tamp.stdout, expected_count=1)[0]
    assert t_obj["ok"] is False and t_obj.get("event") != "ready"

    # Disallowed bind addresses
    for bad_addr in ("0.0.0.0:9100", "8.8.8.8:9100"):
        r_bad = subprocess.run(
            [cli_exe, "--json", "serve", str(rec_path), "--udp", bad_addr],
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert r_bad.returncode == 2, f"expected exit 2 for --udp {bad_addr}, got {r_bad.returncode}: {r_bad.stdout}"
        parse_ndjson_lines(r_bad.stdout, expected_count=1)

    # Conflicting --tcp + --udp
    r_dup = subprocess.run(
        [cli_exe, "--json", "serve", str(rec_path), "--tcp", "127.0.0.1:0", "--udp", "127.0.0.1:0"],
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert r_dup.returncode == 2, f"expected exit 2 for --tcp + --udp, got {r_dup.returncode}: {r_dup.stdout}"
    parse_ndjson_lines(r_dup.stdout, expected_count=1)


FAULT_PAIRS = [
    (b"Q1\r\n", b"ANSWER-ONE-0123456789\r\n"),
    (b"Q2\r\n", b"ANSWER-TWO\r\n"),
    (b"Q3\r\n", b"ANSWER-THREE\r\n"),
]


class FaultClient:
    """A client of `serve` that reports exactly what arrives: the pieces of a reply, silence, or a lost connection."""

    def __init__(self, ready: dict) -> None:
        self.transport = ready["transport"]
        self.lost = False
        self.ended = ""  # how the last ask() ended
        if self.transport == "pty":
            self.fd = os.open(ready["pty_path"], os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            _configure_raw_pty(self.fd)
        else:
            kind = socket.SOCK_STREAM if self.transport == "tcp" else socket.SOCK_DGRAM
            self.sock = socket.socket(socket.AF_INET, kind)
            self.sock.connect(("127.0.0.1", ready["port"]))

    def ask(self, request: bytes, expected_len: int, wait_s: float = 0.4) -> list[bytes]:
        """Send a request and collect the pieces of the reply until it is complete, silent for `wait_s`, or cut off."""
        pieces: list[bytes] = []
        began = time.monotonic()
        self.ended = "complete"
        try:
            if self.transport == "pty":
                os.write(self.fd, request)
            else:
                self.sock.send(request)
            while sum(map(len, pieces)) < expected_len:
                if self.transport == "pty":
                    if not select.select([self.fd], [], [], wait_s)[0]:
                        self.ended = "silence"
                        break
                    piece = os.read(self.fd, 65536)
                else:
                    self.sock.settimeout(wait_s)
                    piece = self.sock.recv(65536)
                if not piece:
                    self.lost = True
                    self.ended = "closed"
                    break
                pieces.append(piece)
        except (TimeoutError, socket.timeout):
            self.ended = "silence"
        except OSError as e:
            self.lost = True
            self.ended = repr(e)
        self.ended += f" after {time.monotonic() - began:.3f} s"
        return pieces

    def close(self) -> None:
        if self.transport == "pty":
            os.close(self.fd)
        else:
            self.sock.close()


def run_with_faults(cli_exe: str, rec: Path, transport: str, options: list[str], session, timeout_ms: int = 8000) -> tuple[int, dict]:
    """Serve `rec` with fault options, run `session(client)`, and return the server's exit code and final line."""
    where = ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", str(timeout_ms), "serve", str(rec), *where, *options],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        client = FaultClient(parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0])
        try:
            session(client)
        finally:
            client.close()
        rest, _ = proc.communicate(timeout=timeout_ms / 1000 + 5)
        return proc.returncode, parse_ndjson_lines(rest, expected_count=1)[0]
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_serve_faults(cli_exe: str, tmp: Path, transport: str) -> int:
    rec = tmp / f"faults-{transport}.jsonl"
    write_verified_pairs_recording(rec, FAULT_PAIRS)
    replies = [rx for _, rx in FAULT_PAIRS]
    checked: set[str] = set()

    def run(options: list[str], session, *, complete: bool, served: int, shown: list[str], timeout_ms: int = 8000) -> dict:
        rc, done = run_with_faults(cli_exe, rec, transport, options, session, timeout_ms)
        assert rc == 0 and done["ok"] is True and done["event"] == "done", (transport, options, rc, done)
        assert done["complete"] is complete and done["exchanges_served"] == served, (transport, options, done)
        assert [a["rule_id"] for a in done["fault_activations"]] == shown, (transport, options, done)
        checked.update(shown)
        return done

    def expect(client: FaultClient, wanted: list[bytes]) -> None:
        for (request, _), reply in zip(FAULT_PAIRS, wanted):
            got = b"".join(client.ask(request, max(1, len(reply))))
            assert got == reply, (transport, request, got, reply)
        assert not client.lost

    # Replies with other content.
    corrupted = [b"@" + r[1:] for r in replies]
    run(["--fault", "byte_corruption"], lambda c: expect(c, corrupted), complete=True, served=3, shown=["byte_corruption"] * 3)
    malformed = [b"MALFORMED_FRAME:BAD_CRC\r\n", *replies[1:]]
    run(["--fault", "malformed_frame", "--max-activations", "1"], lambda c: expect(c, malformed),
        complete=True, served=3, shown=["malformed_frame"])

    def truncated(c: FaultClient) -> None:
        assert b"".join(c.ask(FAULT_PAIRS[0][0], len(replies[0]))) == b"ANSW", transport
        assert b"".join(c.ask(FAULT_PAIRS[1][0], len(replies[1]))) == replies[1], transport
        assert b"".join(c.ask(FAULT_PAIRS[2][0], len(replies[2]))) == replies[2], transport

    run(["--fault", "truncated_reply", "--limit-bytes", "4", "--max-activations", "1"], truncated,
        complete=True, served=3, shown=["truncated_reply"])

    # A late reply, together with a second fault.
    def late(c: FaultClient) -> None:
        for (request, _), reply in zip(FAULT_PAIRS, corrupted):
            t0 = time.monotonic()
            assert b"".join(c.ask(request, len(reply), wait_s=5.0)) == reply
            assert lasted_at_least(t0, time.monotonic(), 0.3), transport

    run(["--fault", "delayed_completion", "--fault", "byte_corruption", "--delay-ms", "300"], late,
        complete=True, served=3, shown=["delayed_completion", "byte_corruption"] * 3)

    # Silence: the connection stays open, and no later request is answered either.
    def silent(c: FaultClient) -> None:
        assert c.ask(FAULT_PAIRS[0][0], 1) == [] and not c.lost, transport
        assert c.ask(FAULT_PAIRS[1][0], 1) == [] and not c.lost, transport

    run(["--fault", "accept_never_reply"], silent, complete=False, served=0, shown=["accept_never_reply"], timeout_ms=2500)

    if transport == "udp":
        # A lost reply comes when the client asks again.
        def lost_once(c: FaultClient) -> None:
            assert c.ask(FAULT_PAIRS[0][0], 1) == []
            expect(c, replies)

        done = run(["--fault", "packet_loss", "--max-activations", "1"], lost_once, complete=True, served=3, shown=["packet_loss"])
        assert done["repeated_requests_answered"] == 1, done

        # A client that does not ask again never gets that reply, and it does not count as answered.
        def gives_up(c: FaultClient) -> None:
            assert c.ask(FAULT_PAIRS[0][0], 1) == []
            assert b"".join(c.ask(FAULT_PAIRS[1][0], len(replies[1]))) == replies[1]
            assert b"".join(c.ask(FAULT_PAIRS[2][0], len(replies[2]))) == replies[2]

        done = run(["--fault", "packet_loss", "--max-activations", "1"], gives_up, complete=False, served=2, shown=["packet_loss"])
        assert done["repeated_requests_answered"] == 0, done

        # The last reply can be lost too. The client may wait longer than a second before it asks again.
        last = tmp / "faults-udp-last.jsonl"
        write_verified_pairs_recording(last, FAULT_PAIRS[:1])

        def last_lost_once(c: FaultClient) -> None:
            assert c.ask(FAULT_PAIRS[0][0], 1, wait_s=2.0) == []
            assert b"".join(c.ask(FAULT_PAIRS[0][0], len(replies[0]))) == replies[0]

        rc, done = run_with_faults(cli_exe, last, "udp", ["--fault", "packet_loss", "--max-activations", "1"], last_lost_once)
        assert rc == 0 and done["complete"] is True and done["exchanges_served"] == 1, (rc, done)
        assert done["repeated_requests_answered"] == 1, done
        refused = "partial_read"
    else:
        def pieces(c: FaultClient) -> None:
            got = c.ask(FAULT_PAIRS[0][0], len(replies[0]), wait_s=5.0)
            assert b"".join(got) == replies[0] and len(got) >= 2, (transport, got)
            assert b"".join(c.ask(FAULT_PAIRS[1][0], len(replies[1]))) == replies[1]
            assert b"".join(c.ask(FAULT_PAIRS[2][0], len(replies[2]))) == replies[2]

        # 1-byte pieces over 23 bytes span ~110 ms, well above a single 25 ms scheduler preemption.
        run(["--fault", "partial_read", "--limit-bytes", "1", "--max-activations", "1"], pieces,
            complete=True, served=3, shown=["partial_read"])

        def removed(c: FaultClient) -> None:
            assert c.ask(FAULT_PAIRS[0][0], 1, wait_s=5.0) == [] and c.lost, transport

        run(["--fault", "surprise_removal"], removed, complete=False, served=0, shown=["surprise_removal"])

        # A request that is not in the recording is an error, also after a fault.
        def unknown(c: FaultClient) -> None:
            c.ask(FAULT_PAIRS[0][0], len(replies[0]))
            c.ask(b"RESET\r\n", 1)

        rc, err = run_with_faults(cli_exe, rec, transport, ["--fault", "byte_corruption"], unknown)
        assert rc == 3 and err["mismatch_exchange"] == 2, (transport, rc, err)
        assert [a["rule_id"] for a in err["fault_activations"]] == ["byte_corruption"], err
        refused = "packet_loss"

    where = ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]
    for name, code in ((refused, 4), ("usb_stall", 4), ("no_such_fault", 2)):
        r = subprocess.run([cli_exe, "--json", "serve", str(rec), *where, "--fault", name], text=True, capture_output=True, timeout=10)
        assert r.returncode == code, (transport, name, r.returncode, r.stdout)
        err = parse_ndjson_lines(r.stdout, expected_count=1)[0]
        assert err["ok"] is False and name in err["error"] and "byte_corruption" in err["error"], err
    return len(checked)


def check_what_a_closed_terminal_keeps() -> None:
    """The README says when `serve --pty` cannot see a last request: macOS drops it if a port opened with O_NONBLOCK is closed."""
    for flag, kept in ((0, True), (os.O_NONBLOCK, sys.platform != "darwin")):
        master, slave = os.openpty()
        _configure_raw_pty(slave)
        got = []

        def read_later() -> None:
            time.sleep(0.2)
            try:
                got.append(os.read(master, 100))
            except OSError:  # Linux reports a closed port so
                got.append(b"")

        port = os.open(os.ttyname(slave), os.O_RDWR | os.O_NOCTTY | flag)
        os.close(slave)
        reader = threading.Thread(target=read_later)
        reader.start()
        os.write(port, b"LAST\r\n")
        os.close(port)
        reader.join()
        os.close(master)
        assert got == [b"LAST\r\n" if kept else b""], (flag, got)


def test_extra_request(cli_exe: str, tmp: Path, transport: str) -> None:
    """A program that sends one command too many fails, also if it has every reply by then."""
    rec = tmp / f"extra-{transport}.jsonl"
    write_verified_pairs_recording(rec, FAULT_PAIRS)
    *first, (last_request, last_reply) = FAULT_PAIRS
    extra = b"ONE MORE\r\n"
    took = 0.0  # from the last request until the extra one was sent

    def ask_all(client: FaultClient, more: bytes, together: bool) -> None:
        nonlocal took
        for request, reply in first:
            assert b"".join(client.ask(request, len(reply), wait_s=5.0)) == reply, transport
        began = time.monotonic()
        got = b"".join(client.ask(last_request + (more if together else b""), len(last_reply), wait_s=5.0))
        assert got == last_reply, (transport, got)
        if more and not together:
            os.write(client.fd, more) if transport == "pty" else client.sock.send(more)
        took = time.monotonic() - began
        if transport == "pty":
            import termios

            termios.tcdrain(client.fd)  # see check_what_a_closed_terminal_keeps

    def serve(more: bytes, *options: str, together: bool = False) -> tuple[int, dict]:
        # After its last reply, the device listens for 150 ms over TCP and for a second over UDP.
        for _ in range(10):
            result = run_with_faults(cli_exe, rec, transport, list(options), lambda client: ask_all(client, more, together))
            if together or took < 0.15:
                return result
        raise AssertionError(f"this machine is too slow: {took} s for one exchange")

    def check_failed(result: tuple[int, dict], sent: bytes) -> None:
        rc, err = result
        assert rc == 3 and err["ok"] is False and err.get("extra_request") is True, (transport, sent, rc, err)
        assert (err["mismatch_exchange"], err["mismatch_byte_offset"]) == (len(FAULT_PAIRS) + 1, 0), (transport, err)
        assert (err["expected_hex"], err["actual_hex"]) == ("", sent.hex()), (transport, err)

    check_failed(serve(extra), extra)
    if transport == "udp":
        # The last request once more: the client may not have got the reply.
        rc, done = serve(last_request)
        assert rc == 0 and done["ok"] is True and done["repeated_requests_answered"] == 1, (rc, done)
    else:
        check_failed(serve(extra, together=True), extra)
        check_failed(serve(last_request), last_request)
    # Not after a fault: the client may try again, or give up in its own way. A fault that was not shown changes nothing.
    rc, done = serve(extra, "--fault", "delayed_completion", "--delay-ms", "10", "--max-activations", "1")
    assert rc == 0 and len(done["fault_activations"]) == 1, (transport, rc, done)
    check_failed(serve(extra, "--fault", "byte_corruption", "--probability-ppm", "0"), extra)

    if transport != "pty":  # there, with --loop, it is the first request of the next client
        with LoopServer(cli_exe, rec, transport, "--count", "2") as server:
            for more in (extra, b""):
                client = FaultClient(server.ready)
                ask_all(client, more, together=transport == "tcp")
                client.close()
            rc, lines, summary = server.finish()
            assert rc == 3 and summary["clients_complete"] == 1, (transport, rc, summary)
            assert [(l["ok"], l.get("extra_request", False)) for l in lines] == [(False, True), (True, False)], (transport, lines)


LOOP_CLIENTS = 20
SHORT_CLIENTS = 300


class LoopServer:
    """`pl-cli serve --loop` with the lines it prints: one for each client, then a summary."""

    def __init__(self, cli_exe: str, rec: Path, transport: str, *options: str, timeout_ms: int = 5000, env: dict | None = None) -> None:
        where = ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]
        self.proc = subprocess.Popen(
            [cli_exe, "--json", "--timeout", str(timeout_ms), "serve", str(rec), *where, "--loop", *options],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        self.ready = self.next_line()
        assert self.ready["event"] == "ready" and self.ready["loop"] is True, self.ready

    def __enter__(self) -> "LoopServer":
        return self

    def __exit__(self, *_exc: object) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        self.proc.wait(timeout=5)

    def next_line(self) -> dict:
        return parse_ndjson_lines(self.proc.stdout.readline(), expected_count=1)[0]

    def press_ctrl_c(self) -> None:
        self.proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)

    def finish(self) -> tuple[int, list[dict], dict]:
        """The exit code, the lines of the clients not read yet, and the summary."""
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        out_chunks: list[str] = []
        err_chunks: list[str] = []

        def _drain(stream, dest: list[str]) -> None:
            if stream is not None:
                dest.append(stream.read())

        t_out = threading.Thread(target=_drain, args=(self.proc.stdout, out_chunks), daemon=True)
        t_err = threading.Thread(target=_drain, args=(self.proc.stderr, err_chunks), daemon=True)
        t_out.start()
        t_err.start()
        self.proc.wait(timeout=15)
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        rest = "".join(out_chunks)
        stderr = "".join(err_chunks)
        assert rest, f"printed nothing more: exit code {self.proc.returncode}, stderr {stderr!r}"
        lines = parse_ndjson_lines(rest)
        assert lines[-1]["event"] == "loop_done", (lines[-1], stderr)
        return self.proc.returncode, lines[:-1], lines[-1]


def test_terminal_clients_at_once(cli_exe: str, tmp: Path) -> None:
    """A terminal client keeps its request when it comes while the device still clears up after the one before it."""
    request, reply = b"ID?\r\n", b"LOOP-DEVICE\r\n"
    rec = tmp / "loop-short.jsonl"
    write_verified_pairs_recording(rec, [(request, reply)])
    with LoopServer(cli_exe, rec, "pty", "--count", str(SHORT_CLIENTS)) as server:
        for n in range(1, SHORT_CLIENTS + 1):  # macOS once lost one request in fifty
            client = FaultClient(server.ready)
            got = b"".join(client.ask(request, len(reply), wait_s=5.0))
            client.close()
            if got != reply:
                time.sleep(0.5)
                server.press_ctrl_c()
                printed = parse_ndjson_lines(server.proc.communicate(timeout=5)[0])
                raise AssertionError(f"client {n} got {got!r}: {client.ended}; the device printed {printed}")
            done = server.next_line()
            assert done["ok"] is True and done["client"] == n, (n, done)
        rc, _, summary = server.finish()
        assert rc == 0 and summary["clients_complete"] == SHORT_CLIENTS, (rc, summary)


def build_late_reports(tmp: Path) -> Path:
    library = tmp / "late_reports.so"
    source = Path(__file__).resolve().parents[1] / "tests" / "late_reports.c"
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-o", str(library), str(source), "-ldl"], check=True, timeout=60)
    return library


def ask_right_after_another(client: FaultClient, pairs: list[tuple[bytes, bytes]], said: bytes) -> tuple[bool, bytes, list[str]]:
    """
    Whether the client gets every reply at the first try, what it got, and how each wait ended. It may get replies to `said`,
    which the one before has sent, ahead of its own: no device can know that a client leaves while it writes to it.
    """
    own, replies_to_said = b"".join(reply for _, reply in pairs), b""
    for request, reply in pairs:
        if not said.startswith(request):
            break
        said, replies_to_said = said[len(request):], replies_to_said + reply
    got, ended = b"", []
    for request, reply in pairs:
        got += b"".join(client.ask(request, len(reply), wait_s=2.0))
        ended.append(client.ended)
    while not got.endswith(own) and (more := b"".join(client.ask(b"", 1, wait_s=2.0))):
        got += more
    return got.endswith(own) and got.removesuffix(own) in replies_to_said, got, ended


def test_terminal_client_right_after_another(cli_exe: str, tmp: Path) -> None:
    """With `--loop`, a client that opens the port in the moment in which another one has left gets its own replies at the first try."""
    import termios

    pairs = [(b"ID?\r\n", b"DEVICE\r\n"), (b"BYE\r\n", b"CLOSED\r\n")]
    # What the one before sends before it leaves, without reading a reply. One that only opens the port is no client.
    before = [b"", b"I", b"ID?\r", b"ID?\r\n", b"WHO?\r\n", b"ID?\r\nID?\r\n", b"ID?\r\nBYE\r\n"]
    rec = tmp / "loop-right-after.jsonl"
    write_verified_pairs_recording(rec, pairs)
    shim = {**os.environ, "LD_PRELOAD": str(build_late_reports(tmp))}
    lossy = [{**shim, "LATE_US": "0", "CHANGE_US": str(us)} for us in (30, 100, 300)]
    wrong = []
    for said in before:
        # The device has read it, or has even answered it, before the next one comes.
        for wait_s, env in ((0.0, None), (0.0005, None), (0.02, None), *((0.0, env) for env in lossy)):
            with LoopServer(cli_exe, rec, "pty", env=env) as server:
                for n in range(20):
                    left = FaultClient(server.ready)
                    if said:
                        os.write(left.fd, said)
                    time.sleep(wait_s)
                    left.close()
                    client = FaultClient(server.ready)
                    # What waits there is not for this client. Linux can still be about to deliver a part of it; a look makes it do so.
                    termios.tcflush(client.fd, termios.TCIFLUSH)
                    select.select([client.fd], [], [], 0)
                    termios.tcflush(client.fd, termios.TCIFLUSH)
                    right, *what = ask_right_after_another(client, pairs, said)
                    client.close()
                    if not right:
                        wrong.append((said, wait_s, env and env["CHANGE_US"], n, *what))
                        break
    # The next one is there before the device has read anything, and says its first word before that, or a while later. The
    # system reports each word when it is said, or later, as on a machine that has stopped the program in the middle of it.
    late = {**shim, "LATE_US": "60000"}
    longest_s = 0.0
    for env, speaks_after_s in ((None, 0.0), (None, 0.08), (None, 0.3), (late, 0.0), (late, 0.08)):
        with LoopServer(cli_exe, rec, "pty", env=env) as server:
            for said in before:
                server.proc.send_signal(signal.SIGSTOP)
                left = FaultClient(server.ready)
                if said:
                    os.write(left.fd, said)
                left.close()
                client = FaultClient(server.ready)
                threading.Timer(0.02, server.proc.send_signal, [signal.SIGCONT]).start()
                time.sleep(speaks_after_s)
                began = time.monotonic()
                got = [b"".join(client.ask(request, len(reply), wait_s=2.0)) for request, reply in pairs]
                longest_s = max(longest_s, time.monotonic() - began if env and speaks_after_s == 0.0 else 0.0)
                client.close()
                if got != [reply for _, reply in pairs]:
                    wrong.append((said, f"speaks after {speaks_after_s} s", "reported late" if env else "", got))
    assert not wrong, wrong
    assert longest_s > 0.05, f"the reports were not late: {longest_s} s"


# A client that goes on for three times the limit, with pauses of a tenth of it.
SLOW_TIMEOUT_MS, SLOW_GAP_S, SLOW_PIECES = 1500, 0.15, 32


def test_late_replies_and_the_limit(cli_exe: str, tmp: Path, transport: str) -> None:
    """With --loop the limit is the client's: what the device takes for its replies does not count. Without, it covers the session."""
    replies = [b"first\r\n", b"second\r\n", b"third\r\n"]
    requests = [b"ONE\r\n", b"TWO\r\n", b"THREE\r\n"]
    # A client that has nothing more to do than to wait: for three datagrams, or for the answers to three requests in a row.
    pairs = [(requests[0], replies)] if transport == "udp" else list(zip(requests, replies))
    rec = tmp / f"late-replies-{transport}.jsonl"
    write_verified_pairs_recording(rec, pairs)
    question, wanted = b"".join(request for request, _ in pairs), b"".join(replies)
    for delay_ms, times in ((400, 3), (1500, 1)):
        case = (transport, delay_ms, times)
        late = ("--fault", "delayed_completion", "--delay-ms", str(delay_ms), "--max-activations", str(times))
        with LoopServer(cli_exe, rec, transport, "--count", "1", *late, timeout_ms=1000) as server:
            client = FaultClient(server.ready)
            began = time.monotonic()
            got = b"".join(client.ask(question, len(wanted), wait_s=3.0))
            ended = time.monotonic()
            client.close()
            rc, lines, _ = server.finish()
        assert got == wanted and lasted_at_least(began, ended, delay_ms * times / 1000), (case, got, ended - began, client.ended, rc, lines)
        assert rc == 0 and lines[0]["complete"] is True and len(lines[0]["fault_activations"]) == times, (case, rc, lines)

    where = ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]
    with subprocess.Popen(
        [cli_exe, "--json", "--timeout", "3000", "serve", str(rec), *where, "--fault", "delayed_completion", "--delay-ms", "1200"],
        stdout=subprocess.PIPE,
        text=True,
    ) as proc:
        client = FaultClient(parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0])
        got = b"".join(client.ask(question, len(wanted), wait_s=3.0))
        client.close()
        done = parse_ndjson_lines(proc.communicate(timeout=10)[0], expected_count=1)[0]
    assert got == b"".join(replies[:2]) and proc.returncode == 1 and done["timed_out"] is True, (transport, got, proc.returncode, done)


def test_request_in_pieces(cli_exe: str, tmp: Path, transport: str) -> None:
    """With `--loop`, `--timeout` limits each pause within a request, not how long the request takes."""
    timeout_ms, gap_s, pieces = SLOW_TIMEOUT_MS, SLOW_GAP_S, SLOW_PIECES
    request, reply = bytes(range(256)) * 2, b"STORED\r\n"
    rec = tmp / f"loop-pieces-{transport}.jsonl"
    write_verified_pairs_recording(rec, [(request, reply), (b"BYE\r\n", b"CLOSED\r\n")])
    size = len(request) // pieces

    def send(client: FaultClient, data: bytes) -> None:
        if transport == "pty":
            assert os.write(client.fd, data) == len(data)
        else:
            client.sock.sendall(data)

    def ask_all(client: FaultClient, first: bytes) -> None:
        assert b"".join(client.ask(first, len(reply), wait_s=5.0)) == reply, transport
        assert b"".join(client.ask(b"BYE\r\n", 8, wait_s=5.0)) == b"CLOSED\r\n", transport

    with LoopServer(cli_exe, rec, transport, "--count", "4", timeout_ms=timeout_ms) as server:
        # A request that takes three times the limit, in pieces with short gaps. The next client is served too.
        steady = FaultClient(server.ready)
        began = time.monotonic()
        for n in range(pieces - 1):
            send(steady, request[n * size:(n + 1) * size])
            time.sleep(gap_s)
        assert lasted_at_least(began, time.monotonic(), 3 * timeout_ms / 1000)
        ask_all(steady, request[(pieces - 1) * size:])
        steady.close()
        quick = FaultClient(server.ready)
        ask_all(quick, request)
        quick.close()
        assert [(l["client"], l["ok"]) for l in (server.next_line(), server.next_line())] == [(1, True), (2, True)], transport
        # A client that stops in the middle of the request is reported once it has been silent for the limit.
        stopped = FaultClient(server.ready)
        for n in range(5):
            time.sleep(gap_s if n else 0)
            send(stopped, request[n * size:(n + 1) * size])
        silent_since = time.monotonic()
        failed = server.next_line()
        silent_s = time.monotonic() - silent_since
        stopped.close()
        assert failed["ok"] is False and failed["timed_out"] is True, (transport, failed)
        assert (failed["mismatch_exchange"], failed["mismatch_byte_offset"]) == (1, 5 * size), (transport, failed)
        assert timeout_ms / 1000 - 0.2 <= silent_s <= timeout_ms / 1000 + 2.0, (transport, silent_s)
        time.sleep(0.2)
        last = FaultClient(server.ready)
        ask_all(last, request)
        last.close()
        rc, lines, summary = server.finish()
        assert rc == 3 and [(l["client"], l["ok"]) for l in lines] == [(4, True)], (transport, rc, lines)
        assert summary["clients_complete"] == 3, (transport, summary)

    # Without --loop the limit is one for the whole session, however steadily the client sends.
    where = ["--pty"] if transport == "pty" else ["--tcp", "127.0.0.1:0"]
    proc = subprocess.Popen([cli_exe, "--json", "--timeout", str(timeout_ms), "serve", str(rec), *where],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        steady = FaultClient(parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0])
        for n in range(pieces):
            if proc.poll() is not None:
                break
            try:
                send(steady, request[n * size:(n + 1) * size])
            except OSError:
                break  # the device has just gone
            time.sleep(gap_s)
        rest, stderr = proc.communicate(timeout=5)
        steady.close()
        ended = parse_ndjson_lines(rest, expected_count=1)[0]
        assert proc.returncode == 3 and ended["timed_out"] is True, (transport, proc.returncode, ended, stderr)
        assert ended["mismatch_exchange"] == 1 and ended["mismatch_byte_offset"] < len(request), (transport, ended)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_terminal_reply_read_slowly(cli_exe: str, tmp: Path) -> None:
    """With `--loop`, a long reply that a terminal client reads slowly arrives whole: a terminal buffers only a few KB of it."""
    long_reply = bytes(range(256)) * 800
    rec = tmp / "loop-slow-pty.jsonl"
    write_verified_pairs_recording(rec, [(b"DUMP", long_reply), (b"BYE", b"ok")])
    with LoopServer(cli_exe, rec, "pty", "--count", "1", timeout_ms=SLOW_TIMEOUT_MS) as server:
        slow = FaultClient(server.ready)
        assert slow.ask(b"DUMP", 0) == []
        began = time.monotonic()
        got = bytearray()
        while len(got) < len(long_reply):
            piece = read_fd_exact(slow.fd, min(len(long_reply) // SLOW_PIECES, len(long_reply) - len(got)))
            if not piece:
                break
            got += piece
            time.sleep(SLOW_GAP_S)
        assert bytes(got) == long_reply, (len(got), len(long_reply))
        assert lasted_at_least(began, time.monotonic(), 3 * SLOW_TIMEOUT_MS / 1000)
        assert b"".join(slow.ask(b"BYE", 2, wait_s=5.0)) == b"ok"
        slow.close()
        rc, lines, summary = server.finish()
        assert rc == 0 and summary["clients_complete"] == 1, (rc, lines, summary)


def test_serve_loop(cli_exe: str, tmp: Path, transport: str) -> None:
    pairs = [
        (b"ID?\r\n", b"LOOP-DEVICE\r\n"),
        (b"RAW\x00\xff\r\n", bytes(range(256)) * 5),
        (b"BYE\r\n", b"CLOSED\r\n"),
    ]
    rec = tmp / f"loop-{transport}.jsonl"
    write_verified_pairs_recording(rec, pairs)

    def session(server: LoopServer, count: int = len(pairs), first_wait_s: float = 5.0, tries: int = 1) -> None:
        """One client: it asks the first `count` requests of the recording, checks every reply, and leaves."""
        client = FaultClient(server.ready)
        try:
            for idx, (request, reply) in enumerate(pairs[:count]):
                got = b""
                for _ in range(tries if idx == 0 else 1):
                    got = b"".join(client.ask(request, len(reply), wait_s=first_wait_s if idx == 0 else 5.0))
                    if got:
                        break
                assert got == reply, (transport, idx + 1, got, reply)
        finally:
            client.close()

    # Over UDP nothing tells that a client has left, and on macOS nothing that a terminal's port was closed in between.
    tries_after_another = 10 if transport == "udp" or (transport == "pty" and sys.platform == "darwin") else 1

    # One client after another, without a pause between them. Nobody reads what the server prints meanwhile, and
    # twenty results are more than a pipe holds on Windows: the device must go on answering all the same.
    with LoopServer(cli_exe, rec, transport, "--count", str(LOOP_CLIENTS)) as server:
        for _ in range(LOOP_CLIENTS):
            session(server)
        rc, lines, summary = server.finish()
        assert rc == 0 and summary["ok"] is True, (transport, rc, summary)
        assert summary["clients"] == summary["clients_complete"] == LOOP_CLIENTS, (transport, summary)
        assert [(l["client"], l["event"], l["exchanges_served"]) for l in lines] == [
            (n, "done", len(pairs)) for n in range(1, LOOP_CLIENTS + 1)
        ], (transport, lines)

    # It also ends when nobody reads what it prints.
    with LoopServer(cli_exe, rec, transport, "--count", str(LOOP_CLIENTS)) as server:
        for _ in range(LOOP_CLIENTS):
            session(server)
        assert server.proc.wait(timeout=15) == 0, transport

    # The device waits for its next client longer than a client may be silent. Ctrl+C ends it.
    with LoopServer(cli_exe, rec, transport, timeout_ms=400) as server:
        for n in (1, 2):
            time.sleep(1.0)
            session(server)
            assert server.next_line()["client"] == n
        server.press_ctrl_c()
        rc, lines, summary = server.finish()
        assert rc == 0 and lines == [] and summary["clients"] == summary["clients_complete"] == 2, (transport, rc, lines, summary)

    # A client with an unknown request and one that leaves too early are reported. The next one gets every reply.
    with LoopServer(cli_exe, rec, transport, "--count", "3", timeout_ms=1500) as server:
        wrong = FaultClient(server.ready)
        assert b"".join(wrong.ask(pairs[0][0], len(pairs[0][1]))) == pairs[0][1]
        assert wrong.ask(b"WHO\r\n", 1, wait_s=0.3) == [], transport
        failed = server.next_line()
        wrong.close()
        assert failed["ok"] is False and failed["client"] == 1 and failed["mismatch_exchange"] == 2, (transport, failed)
        session(server, count=1)
        # Over UDP a client gives way once it has been quiet for a second.
        session(server, first_wait_s=0.3 if transport == "udp" else 5.0, tries=tries_after_another)
        rc, lines, summary = server.finish()
        assert rc == 3 and summary["ok"] is False, (transport, rc, summary)
        assert [(l["client"], l["ok"]) for l in lines] == [(2, False), (3, True)], (transport, lines)
        assert lines[0]["mismatch_exchange"] == 2, (transport, lines)
        assert summary["clients"] == 3 and summary["clients_complete"] == 1, (transport, summary)

    # A fault shown once: the client that meets it gives up, the next one finds a device that answers.
    fault = "surprise_removal" if transport == "tcp" else "accept_never_reply"
    with LoopServer(cli_exe, rec, transport, "--count", "2", "--fault", fault, "--max-activations", "1", timeout_ms=1500) as server:
        unlucky = FaultClient(server.ready)
        assert unlucky.ask(pairs[0][0], 1, wait_s=5.0 if transport == "tcp" else 0.3) == [], transport
        assert unlucky.lost is (transport == "tcp"), transport
        unlucky.close()
        session(server, first_wait_s=0.3 if transport == "udp" else 5.0, tries=tries_after_another)
        rc, lines, summary = server.finish()
        assert rc == 0 and summary["faults_shown"] == 1, (transport, rc, summary)
        assert [(l["client"], l["complete"], len(l["fault_activations"])) for l in lines] == [(1, False, 1), (2, True, 0)], (transport, lines)

    # The reader of the results leaves: the device goes on answering and ends as told.
    with LoopServer(cli_exe, rec, transport, "--count", "3") as server:
        server.proc.stdout.close()
        server.proc.stdout = None
        for _ in range(3):
            session(server)
        assert server.proc.wait(timeout=15) == 0, transport

    if transport != "udp":
        # A client that stops reading in the middle of a long reply, and one that leaves there. Both have sent their
        # next request already; it is not the first one of the client after them.
        long_reply = b"x" * (6 * 1024 * 1024 if transport == "tcp" else 200_000)
        long_rec = tmp / f"loop-long-{transport}.jsonl"
        write_verified_pairs_recording(long_rec, [(b"DUMP", long_reply), (b"BYE", b"ok")])
        for leaves in (False, True):
            with LoopServer(cli_exe, long_rec, transport, "--count", "2", timeout_ms=2000) as server:
                stuck = FaultClient(server.ready)
                if transport == "tcp":
                    stuck.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    stuck.sock.sendall(b"DUMPBYE")
                else:
                    os.write(stuck.fd, b"DUMPBYE")
                if leaves:
                    time.sleep(0.3)
                    stuck.close()
                failed = server.next_line()
                assert failed["ok"] is False and failed.get("timed_out", False) is not leaves, (transport, leaves, failed)
                if not leaves:
                    stuck.close()
                    time.sleep(0.2)
                client = FaultClient(server.ready)
                assert b"".join(client.ask(b"DUMP", len(long_reply), wait_s=1.5)) == long_reply, (transport, leaves)
                assert b"".join(client.ask(b"BYE", 2)) == b"ok", (transport, leaves)
                client.close()
                rc, lines, summary = server.finish()
                assert rc == 1 and [(l["client"], l["ok"]) for l in lines] == [(2, True)], (transport, leaves, rc, lines, summary)

    if transport == "tcp":
        # A client that connects and says nothing holds the next one up for no longer than its time.
        with LoopServer(cli_exe, rec, transport, "--count", "2", timeout_ms=600) as server:
            silent = FaultClient(server.ready)
            session(server)
            silent.close()
            rc, lines, summary = server.finish()
            assert rc == 3 and [(l["client"], l["ok"], l.get("timed_out", False)) for l in lines] == [
                (1, False, True), (2, True, False)
            ], (rc, lines, summary)
        # Results that nobody reads do not pile up without limit. Each of these has 100 KB of hexadecimal text.
        big = tmp / "loop-big.jsonl"
        write_verified_pairs_recording(big, [(b"X" * 50_000, b"ok")])
        with LoopServer(cli_exe, big, transport, "--count", "30") as server:
            for _ in range(30):
                client = FaultClient(server.ready)
                assert client.ask(b"?", 1) == []
                client.close()
            rc, lines, summary = server.finish()
            assert rc == 3 and summary["clients"] == 30 and 0 < len(lines) < 30, (rc, len(lines), summary)
            assert [l["client"] for l in lines] == list(range(1, len(lines) + 1)), "the first results are kept"
            assert len(lines) + summary["results_dropped"] == 30, (len(lines), summary)
    if transport == "udp":
        # A client that waits for a late reply is not quiet: it keeps its place, although another one has asked.
        with LoopServer(cli_exe, rec, transport, "--count", "2", "--fault", "delayed_completion", "--delay-ms", "1300", "--max-activations", "1") as server:
            patient, hasty = FaultClient(server.ready), FaultClient(server.ready)
            patient.sock.send(pairs[0][0])
            time.sleep(0.3)
            assert hasty.ask(pairs[0][0], 1, wait_s=0.1) == []
            hasty.close()
            patient.sock.settimeout(5)
            assert patient.sock.recv(65536) == pairs[0][1]
            for request, reply in pairs[1:]:
                assert b"".join(patient.ask(request, len(reply), wait_s=5.0)) == reply
            patient.close()
            session(server, first_wait_s=0.3, tries=10)
            rc, lines, summary = server.finish()
            assert rc == 0 and [(l["client"], l["complete"]) for l in lines] == [(1, True), (2, True)], (rc, lines, summary)
        # A client that starts again on the same port gets the recording from the start.
        with LoopServer(cli_exe, rec, transport, "--count", "2") as server:
            client = FaultClient(server.ready)
            for request, reply in (pairs[0], pairs[1], *pairs):
                assert b"".join(client.ask(request, len(reply), wait_s=5.0)) == reply
            client.close()
            rc, lines, summary = server.finish()
            assert rc == 3 and [l["ok"] for l in lines] == [False, True], (rc, lines)
            assert lines[0]["mismatch_exchange"] == 3 and summary["clients_complete"] == 1, (lines, summary)
    if transport == "pty":
        # A port that is removed does not come back under the same name.
        r = subprocess.run([cli_exe, "--json", "serve", str(rec), "--pty", "--loop", "--fault", "surprise_removal"],
                           text=True, capture_output=True, timeout=10)
        assert r.returncode == 4 and "--loop" in parse_ndjson_lines(r.stdout, expected_count=1)[0]["error"], (r.returncode, r.stdout)
        # A reply that comes after its client has left is not the first thing the next client reads.
        late = ("--fault", "delayed_completion", "--delay-ms", "500", "--max-activations", "1")
        with LoopServer(cli_exe, rec, transport, "--count", "2", *late) as server:
            hasty = FaultClient(server.ready)
            assert hasty.ask(pairs[0][0], 1, wait_s=0.1) == []
            hasty.close()
            assert server.next_line()["client"] == 1
            time.sleep(0.2)
            session(server)
            rc, lines, summary = server.finish()
            assert rc == 0 and lines[0]["complete"] is True, (rc, lines, summary)
        # Neither is it if the next client opens the port while the reply is still held back.
        with LoopServer(cli_exe, rec, transport, "--count", "2", *late) as server:
            hasty = FaultClient(server.ready)
            assert b"".join(hasty.ask(pairs[0][0], 1, wait_s=0.1)) == b""
            hasty.close()
            time.sleep(0.1)
            session(server)
            rc, lines, summary = server.finish()
            assert rc == 0 and [(l["client"], l["complete"]) for l in lines] == [(1, False), (2, True)], (rc, lines, summary)
        # Requests that a client leaves behind without an answer are not the first ones of the next client: when it
        # leaves during a held-back reply, when it sent something unknown, and when it did not read a long reply.
        with LoopServer(cli_exe, rec, transport, "--count", "2", *late) as server:
            hasty = FaultClient(server.ready)
            assert hasty.ask(pairs[0][0] + pairs[1][0], 1, wait_s=0.1) == []
            hasty.close()
            assert server.next_line()["complete"] is False
            session(server)
            rc, lines, summary = server.finish()
            assert rc == 0 and [(l["client"], l["complete"]) for l in lines] == [(2, True)], (rc, lines, summary)
        with LoopServer(cli_exe, rec, transport, "--count", "2") as server:
            wrong = FaultClient(server.ready)
            assert wrong.ask(b"WHO?" * 250, 1, wait_s=0.3) == []
            wrong.close()
            failed = server.next_line()
            assert failed["mismatch_exchange"] == 1 and len(failed["actual_hex"]) == 512, failed
            session(server)
            rc, lines, summary = server.finish()
            assert rc == 3 and [(l["client"], l["ok"]) for l in lines] == [(2, True)], (rc, lines, summary)


def test_computer_stands_still(cli_exe: str, tmp: Path) -> None:
    """The device waits two seconds for whoever reads its results. A computer that stands still does not take them away."""
    rec = tmp / "loop-still.jsonl"
    write_verified_pairs_recording(rec, [(b"X" * 50_000, b"ok")])  # five results are more than a pipe holds
    with LoopServer(cli_exe, rec, "tcp", "--count", "5") as server:
        for _ in range(5):
            client = FaultClient(server.ready)
            assert client.ask(b"?", 1) == []
            client.close()
        time.sleep(0.3)
        assert server.proc.poll() is None
        server.proc.send_signal(signal.SIGSTOP)
        time.sleep(2.5)
        server.proc.send_signal(signal.SIGCONT)
        rc, lines, summary = server.finish()
        assert rc == 3 and len(lines) == summary["clients"] == 5, (rc, len(lines), summary)


def test_two_signals(cli_exe: str, tmp: Path) -> None:
    """Ctrl+C and SIGTERM together end the device as one of them does. The same one twice ends it at once."""
    rec = tmp / "loop-signals.jsonl"
    write_verified_pairs_recording(rec, [(b"X" * 50_000, b"ok")])  # five results are more than a pipe holds
    for second in (signal.SIGTERM, signal.SIGINT):
        with LoopServer(cli_exe, rec, "tcp") as server:
            for _ in range(5):
                client = FaultClient(server.ready)
                assert client.ask(b"?", 1) == []
                client.close()
            time.sleep(0.3)
            server.proc.send_signal(signal.SIGINT)
            time.sleep(0.3)
            assert server.proc.poll() is None  # waits for whoever reads its results
            server.proc.send_signal(second)
            if second == signal.SIGINT:
                assert server.proc.wait(timeout=15) == -signal.SIGINT
            else:
                rc, lines, summary = server.finish()
                assert rc == 3 and len(lines) == summary["clients"] == 5, (rc, len(lines), summary)


def test_until_stdin_ends(cli_exe: str, tmp: Path, transport: str) -> None:
    """The device ends with the test that has started it, however that one ends."""
    request, reply = b"ID?\r\n", b"LOOP-DEVICE\r\n"
    rec = tmp / f"stdin-{transport}.jsonl"
    write_verified_pairs_recording(rec, [(request, reply), (b"NEXT\r\n", b"DONE\r\n")])

    with LoopServer(cli_exe, rec, transport, "--until-stdin-ends") as server:
        server.proc.stdin.write("only the end of it counts\n")
        server.proc.stdin.flush()
        time.sleep(0.3)
        assert server.proc.poll() is None
        rc, lines, summary = server.finish()  # closes it
        assert rc == 0 and lines == [] and summary["clients"] == 0, (rc, lines, summary)

    with LoopServer(cli_exe, rec, transport, "--until-stdin-ends") as server:
        client = FaultClient(server.ready)
        assert b"".join(client.ask(request, len(reply), wait_s=5.0)) == reply
        rc, lines, summary = server.finish()
        client.close()
        assert rc == 3 and [l["mismatch_exchange"] for l in lines] == [2], (rc, lines, summary)
        assert "stopped" in lines[0]["error"] and lines[0]["actual_hex"] == "", lines

    with LoopServer(cli_exe, rec, transport) as server:  # a device in the background has no input
        server.proc.stdin.close()
        time.sleep(0.3)
        assert server.proc.poll() is None
        server.proc.stdin = None

    r = subprocess.run([cli_exe, "--json", "serve", str(rec), "--tcp", "127.0.0.1:0", "--until-stdin-ends"],
                       stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=10)
    assert r.returncode == 2 and "--loop" in parse_ndjson_lines(r.stdout, expected_count=1)[0]["error"], (r.returncode, r.stdout)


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
        nonsim_udp_rec, nonsim_udp_pairs = record_from_nonsim_udp_server(cli_exe, tmp)

        test_missing_args_ndjson(cli_exe)
        test_tampered_refused_before_port_opens(cli_exe, rec_path, tmp)
        test_refuses_non_loopback_bind(cli_exe, rec_path)
        test_tcp_happy_path(cli_exe, rec_path, pairs)
        test_tcp_happy_path(cli_exe, nonsim_rec, nonsim_pairs)
        test_tcp_unexpected_request_exchange2(cli_exe, rec_path, pairs)
        test_tcp_stalled_client_timeout(cli_exe, tmp)
        test_udp_happy_and_replay(cli_exe, nonsim_udp_rec, nonsim_udp_pairs)
        test_udp_boundaries_and_second_sender(cli_exe, tmp)
        test_udp_boundary_mismatch(cli_exe, tmp)
        test_udp_arg_and_tamper_guards(cli_exe, nonsim_udp_rec, tmp)
        if os.name == "posix":
            check_what_a_closed_terminal_keeps()
            test_computer_stands_still(cli_exe, tmp)
            test_two_signals(cli_exe, tmp)
        fault_transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
        faults_ok = " ".join(f"{t}_faults={test_serve_faults(cli_exe, tmp, t)}" for t in fault_transports)
        for transport in fault_transports:
            test_extra_request(cli_exe, tmp, transport)
            test_serve_loop(cli_exe, tmp, transport)
            test_late_replies_and_the_limit(cli_exe, tmp, transport)
            test_until_stdin_ends(cli_exe, tmp, transport)
            if transport != "udp":
                test_request_in_pieces(cli_exe, tmp, transport)
        faults_ok += f" loop_clients={LOOP_CLIENTS} loop_transports={','.join(fault_transports)}"
        if os.name == "posix":
            test_terminal_clients_at_once(cli_exe, tmp)
            test_terminal_reply_read_slowly(cli_exe, tmp)
            if sys.platform == "linux":
                test_terminal_client_right_after_another(cli_exe, tmp)
            test_pty_happy_and_slow_final_reply(cli_exe, rec_path, pairs, final_delay_s=0.0)
            test_pty_happy_and_slow_final_reply(cli_exe, nonsim_rec, nonsim_pairs, final_delay_s=2.1)
            test_pty_stalled_client_timeout(cli_exe, tmp)
            print(
                f"CLI_SERVE_OK tcp_exchanges={len(pairs)} nonsim_exchanges={len(nonsim_pairs)} "
                f"udp_nonsim_exchanges={len(nonsim_udp_pairs)} udp_boundaries_ok=true udp_second_sender_ignored=true udp_stray_first_ignored=true udp_repeat_answered=true "
                f"pty_exchanges={len(pairs)} pty_slow_reply_ok=true stalled_timeout_ok=true "
                f"ndjson_ok=true tampered_refused=true mismatch_exchange=2 {faults_ok}"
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
                f"udp_nonsim_exchanges={len(nonsim_udp_pairs)} udp_boundaries_ok=true udp_second_sender_ignored=true udp_stray_first_ignored=true udp_repeat_answered=true "
                "pty_unsupported_exit4=true stalled_timeout_ok=true "
                f"ndjson_ok=true tampered_refused=true mismatch_exchange=2 {faults_ok}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
