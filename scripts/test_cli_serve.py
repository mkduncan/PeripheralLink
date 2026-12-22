#!/usr/bin/env python3
"""
Independent Python client verification for `pl-cli serve <recording>`.

Verifies:
1. Records a deterministic 6-exchange session via `pl-cli record`.
2. Serves it over loopback TCP (`--tcp 127.0.0.1:0`), connects with Python's
   stdlib `socket` client, sends each recorded Tx payload, and asserts every
   recorded Rx reply matches byte-for-byte.
3. On POSIX (Linux/macOS), serves the same recording over `--pty`, opens the
   slave PTY in raw mode, and asserts every recorded Rx reply matches
   byte-for-byte.
4. Sends an unexpected request at exchange 2 and asserts `pl-cli serve` exits
   with code `3` and reports `mismatch_exchange == 2` (1-based).
5. Refuses a tampered recording (flipped nibble) with exit code `3` BEFORE
   opening any TCP port (checked by confirming no `ready` event and an unbound
   probe port stays refused).
6. Refuses non-loopback / non-RFC5737 bind addresses (e.g. `0.0.0.0:0` and
   `8.8.8.8:9100`) with exit code `2`.
"""
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def load_pairs(rec_path: Path):
    lines = rec_path.read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines[1:-1]]
    pairs = []
    for i in range(0, len(entries), 2):
        assert entries[i]["direction"] == 0
        assert entries[i + 1]["direction"] == 1
        pairs.append((bytes.fromhex(entries[i]["payload_hex"]), bytes.fromhex(entries[i + 1]["payload_hex"])))
    return pairs


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def test_tcp_happy_path(cli_exe: str, rec_path: Path, pairs) -> None:
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(rec_path), "--tcp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        assert ready_line, f"serve did not emit ready line; stderr={proc.stderr.read()}"
        ready = json.loads(ready_line)
        assert ready["ok"] is True and ready["event"] == "ready" and ready["transport"] == "tcp"
        port = int(ready["port"])
        assert port > 0
        assert ready["exchanges"] == len(pairs)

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
        done = json.loads(rest.strip())
        assert done["ok"] is True and done["event"] == "done"
        assert done["exchanges_served"] == len(pairs)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_tcp_unexpected_request_exchange2(cli_exe: str, rec_path: Path, pairs) -> None:
    assert len(pairs) >= 2
    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "5000", "serve", str(rec_path), "--tcp", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = json.loads(proc.stdout.readline())
        port = int(ready["port"])
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
            s.settimeout(5.0)
            # Exchange 1 matches
            tx1, rx1 = pairs[0]
            s.sendall(tx1)
            assert recv_exact(s, len(rx1)) == rx1
            # Exchange 2 sends wrong bytes
            bad = bytearray(pairs[1][0])
            bad[0] = ord("X") if bad[0] != ord("X") else ord("Y")
            s.sendall(bytes(bad))

        rest, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 3, f"expected exit 3 on unexpected request, got {proc.returncode} out={rest!r} err={stderr!r}"
        err = json.loads(rest.strip())
        assert err["ok"] is False
        assert err["mismatch_exchange"] == 2, f"expected 1-based mismatch_exchange=2, got {err}"
        assert "exchange 2" in err["error"], err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_tampered_refused_before_port_opens(cli_exe: str, rec_path: Path, tmp: Path) -> None:
    # Reserve an ephemeral port, close it so nothing listens there.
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
    assert "ready" not in res.stdout, f"server must not emit ready before validating: {res.stdout}"
    obj = json.loads(res.stdout)
    assert obj["ok"] is False and obj.get("tampered") is True

    # Confirm the port was never left open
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
        assert json.loads(res.stdout)["ok"] is False


def test_pty_happy_path(cli_exe: str, rec_path: Path, pairs) -> None:
    import termios

    proc = subprocess.Popen(
        [cli_exe, "--json", "--timeout", "10000", "serve", str(rec_path), "--pty"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline()
        assert ready_line, f"serve --pty did not emit ready line; stderr={proc.stderr.read()}"
        ready = json.loads(ready_line)
        assert ready["ok"] is True and ready["event"] == "ready" and ready["transport"] == "pty"
        pty_path = ready["pty_path"]
        assert os.path.exists(pty_path), f"PTY path missing: {pty_path}"

        fd = os.open(pty_path, os.O_RDWR | os.O_NOCTTY)
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0  # iflag
            attrs[1] = 0  # oflag
            attrs[2] = (attrs[2] & ~termios.CSIZE) | termios.CS8 | termios.CLOCAL | termios.CREAD
            attrs[3] = 0  # lflag
            attrs[6][termios.VMIN] = 1
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)

            for idx, (tx, exp_rx) in enumerate(pairs, start=1):
                mv = memoryview(tx)
                sent = 0
                while sent < len(tx):
                    sent += os.write(fd, mv[sent:])
                got = bytearray()
                deadline = time.monotonic() + 5.0
                while len(got) < len(exp_rx):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    r, _, _ = select.select([fd], [], [], rem)
                    if not r:
                        break
                    chunk = os.read(fd, len(exp_rx) - len(got))
                    if not chunk:
                        break
                    got.extend(chunk)
                assert bytes(got) == exp_rx, (
                    f"PTY byte mismatch at exchange {idx}: expected={exp_rx!r} got={bytes(got)!r}"
                )
        finally:
            os.close(fd)

        rest, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"serve pty failed rc={proc.returncode} out={rest!r} err={stderr!r}"
        done = json.loads(rest.strip())
        assert done["ok"] is True and done["event"] == "done"
        assert done["exchanges_served"] == len(pairs)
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

        test_tampered_refused_before_port_opens(cli_exe, rec_path, tmp)
        test_refuses_non_loopback_bind(cli_exe, rec_path)
        test_tcp_happy_path(cli_exe, rec_path, pairs)
        test_tcp_unexpected_request_exchange2(cli_exe, rec_path, pairs)
        if os.name == "posix":
            test_pty_happy_path(cli_exe, rec_path, pairs)
            print(f"CLI_SERVE_OK tcp_exchanges={len(pairs)} pty_exchanges={len(pairs)} tampered_refused=true mismatch_exchange=2")
        else:
            # Confirm Windows clearly reports exit 4 for --pty.
            pr = subprocess.run(
                [cli_exe, "--json", "serve", str(rec_path), "--pty"],
                text=True,
                capture_output=True,
                timeout=10,
            )
            assert pr.returncode == 4, f"expected exit 4 for --pty on Windows, got {pr.returncode}: {pr.stdout}"
            print(f"CLI_SERVE_OK tcp_exchanges={len(pairs)} pty_unsupported_exit4=true tampered_refused=true mismatch_exchange=2")
    return 0


if __name__ == "__main__":
    sys.exit(main())
