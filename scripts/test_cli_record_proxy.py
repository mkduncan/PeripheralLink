#!/usr/bin/env python3
"""
Verify `pl-cli record <recording> <device> --proxy`, which stands between a
program and its device and records what they say. The program and the device
here are plain Python sockets and terminals; neither knows of the proxy.

1. 1,000 binary requests and replies of many sizes pass unchanged over TCP,
   UDP, and (POSIX) PTY to a serial device. Both sides count and hash what they
   sent and got. The recording holds the same bytes, `serve` then answers the
   same program from it, and `replay` finds the same device.
2. A device that speaks first, answers one request twice, and another one not
   at all is recorded and served the same way.
3. Megabytes in both directions at once pass without a standstill.
4. Ctrl+C saves the recording. Credentials are redacted with a warning, and
   kept with `--keep-credentials`.
5. Wrong options, and a session without traffic, fail and leave no file.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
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

from test_cli_serve import _configure_raw_pty, parse_ndjson_lines

REQUESTS = 1000


def frame(body: bytes) -> bytes:
    return struct.pack(">H", len(body)) + body


def answer(request: bytes) -> bytes:
    """The device's reply: its length and content follow from the request."""
    size = 1 + int.from_bytes(hashlib.sha256(request).digest()[:4], "big") % 3000
    return frame(hashlib.shake_128(request).digest(size))


def make_requests(count: int) -> list[bytes]:
    rng = random.Random(0x504C)
    return [frame(struct.pack(">I", n) + rng.randbytes(rng.randrange(0, 1500))) for n in range(count)]


class Channel:
    """One side's end of a stream: a TCP socket or an open terminal."""

    def __init__(self, sock: socket.socket | None = None, fd: int = -1) -> None:
        self.sock, self.fd = sock, fd

    def send(self, data: bytes) -> None:
        if self.sock:
            self.sock.sendall(data)
            return
        while data:
            data = data[os.write(self.fd, data) :]

    def recv(self, size: int, wait_s: float = 20.0) -> bytes:
        """What came, or b"" at the end."""
        if not select.select([self.sock or self.fd], [], [], wait_s)[0]:
            raise TimeoutError("nothing came")
        try:
            return self.sock.recv(size) if self.sock else os.read(self.fd, size)
        except OSError:
            return b""

    def recv_exact(self, size: int, wait_s: float = 20.0) -> bytes:
        got = b""
        while len(got) < size:
            piece = self.recv(size - len(got), wait_s)
            if not piece:
                return got
            got += piece
        return got

    def recv_frame(self, wait_s: float = 20.0) -> bytes:
        head = self.recv_exact(2, wait_s)
        return head + self.recv_exact(struct.unpack(">H", head)[0], wait_s) if len(head) == 2 else head

    def close(self) -> None:
        if self.sock:
            self.sock.close()
        else:
            os.close(self.fd)


class Device:
    """Answers framed requests until it is closed. `session` replaces that for one stream connection."""

    def __init__(self, transport: str, session=None) -> None:
        self.received, self.sent, self.requests = hashlib.sha256(), hashlib.sha256(), 0
        self.session = session or self.answer_all
        self.slave = -1
        if transport == "pty":
            master, self.slave = os.openpty()
            _configure_raw_pty(self.slave)
            self.uri = f"serial:{os.ttyname(self.slave)}@115200,8N1,none"
            self.channel, run = Channel(fd=master), self.run_terminal
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM)
            self.sock.bind(("127.0.0.1", 0))
            self.uri = f"{transport}:127.0.0.1:{self.sock.getsockname()[1]}"
            if transport == "tcp":
                self.sock.listen(1)
            run = self.run_udp if transport == "udp" else self.run_tcp
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def note(self, request: bytes, reply: bytes) -> bytes:
        self.received.update(request)
        self.sent.update(reply)
        self.requests += 1
        return reply

    def answer_all(self, channel: Channel) -> None:
        while len(request := channel.recv_frame(wait_s=600.0)) > 2:
            channel.send(self.note(request, answer(request)))

    def run_tcp(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                self.session(Channel(conn))
            except OSError:
                pass
            conn.close()

    def run_udp(self) -> None:
        while True:
            try:
                request, peer = self.sock.recvfrom(65536)
                self.sock.sendto(self.note(request, answer(request)), peer)
            except ConnectionResetError:
                continue
            except OSError:
                return

    def run_terminal(self) -> None:
        try:
            self.session(self.channel)
        except (OSError, ValueError):
            pass

    def close(self) -> None:
        if self.slave >= 0:
            os.close(self.slave)
        else:
            self.sock.close()


def open_channel(ready: dict) -> Channel:
    """The program opens its device: only the address differs from the real one."""
    if ready["transport"] == "pty":
        fd = os.open(ready["pty_path"], os.O_RDWR | os.O_NOCTTY)
        _configure_raw_pty(fd)
        return Channel(fd=fd)
    sock = socket.create_connection((ready["host"], ready["port"]), timeout=20)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return Channel(sock)


def run_program(ready: dict, requests: list[bytes]) -> list[bytes]:
    """The program: asks every request, each after the reply to the one before."""
    replies = []
    if ready["transport"] == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(20)
            for request in requests:
                sock.sendto(request, (ready["host"], ready["port"]))
                replies.append(sock.recvfrom(65536)[0])
        return replies
    channel = open_channel(ready)
    try:
        for request in requests:
            channel.send(request)
            replies.append(channel.recv_frame())
    finally:
        channel.close()
    return replies


class Cli:
    """A `pl-cli` command that opens a port: it prints a ready line, and a last line at the end."""

    def __init__(self, cli_exe: str, *args: str) -> None:
        self.proc = subprocess.Popen(
            [cli_exe, "--json", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        self.ready = parse_ndjson_lines(self.proc.stdout.readline(), expected_count=1)[0]
        assert self.ready.get("event") == "ready", self.ready

    def __enter__(self) -> "Cli":
        return self

    def __exit__(self, *_exc: object) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.communicate()

    def press_ctrl_c(self) -> None:
        self.proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)

    def finish(self) -> tuple[int, dict]:
        stdout, _ = self.proc.communicate(timeout=30)
        return self.proc.returncode, parse_ndjson_lines(stdout, expected_count=1)[0]


def port_args(transport: str) -> list[str]:
    return ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]


def recorded(rec: Path) -> list[tuple[int, bytes]]:
    entries = [json.loads(line) for line in rec.read_text(encoding="utf-8").splitlines()[1:-1]]
    stamps = [e["timestamp_ns"] for e in entries]
    assert all(stamps) and [e["seq"] for e in entries] == list(range(1, len(entries) + 1)), entries[:2]
    return [(e["direction"], bytes.fromhex(e["payload_hex"])) for e in entries]


def test_unchanged_and_served(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = tmp / f"proxy-{transport}.jsonl"
    requests = make_requests(REQUESTS)
    replies = [answer(r) for r in requests]
    device = Device(transport)
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
            assert run_program(proxy.ready, requests) == replies, transport
            if transport == "udp":  # nothing tells that a UDP program is done
                proxy.press_ctrl_c()
            rc, done = proxy.finish()
        assert rc == 0 and done["ok"] is True, (transport, rc, done)
        assert done["ended_by"] == ("ctrl_c" if transport == "udp" else "program"), (transport, done)
        assert device.requests == REQUESTS, (transport, device.requests)
        assert device.received.digest() == hashlib.sha256(b"".join(requests)).digest(), transport
        assert device.sent.digest() == hashlib.sha256(b"".join(replies)).digest(), transport
        assert done["requests"] == REQUESTS and done["entries"] == 2 * REQUESTS, (transport, done)
        assert done["tx_bytes"] == sum(map(len, requests)) and done["rx_bytes"] == sum(map(len, replies)), (transport, done)
        assert recorded(rec) == [e for pair in zip(requests, replies) for e in ((0, pair[0]), (1, pair[1]))], transport

        # Without the device: the recording answers the same program.
        with Cli(cli_exe, "--timeout", "60000", "serve", str(rec), *port_args(transport)) as served:
            assert run_program(served.ready, requests) == replies, transport
            rc, done = served.finish()
        assert rc == 0 and done["exchanges_served"] == REQUESTS, (transport, rc, done)

        r = subprocess.run([cli_exe, "--json", "replay", str(rec)], text=True, capture_output=True, timeout=120)
        j = json.loads(r.stdout)
        assert r.returncode == 0 and j["byte_exact"] is True and j["exchanges_replayed"] == REQUESTS, (transport, j)
    finally:
        device.close()


def test_free_conversation(cli_exe: str, tmp: Path) -> None:
    """The device greets, answers in two parts with a pause, and leaves one request without a reply."""
    rec = tmp / "free.jsonl"
    log = [(1, b"READY\n\x00v1"), (0, b"STATUS"), (1, b"line 1\nline 2"), (0, b"SILENT" + b"NEXT"), (1, b"ok")]

    def session(channel: Channel) -> None:
        channel.send(log[0][1])
        assert channel.recv_exact(6) == b"STATUS"
        channel.send(b"line 1\n")
        time.sleep(0.2)
        channel.send(b"line 2")
        assert channel.recv_exact(6) == b"SILENT"
        assert channel.recv_exact(4) == b"NEXT"
        channel.send(b"ok")
        channel.recv(1)

    def program(ready: dict) -> None:
        channel = open_channel(ready)
        assert channel.recv_exact(len(log[0][1])) == log[0][1]
        channel.send(b"STATUS")
        assert channel.recv_exact(len(log[2][1])) == log[2][1]
        channel.send(b"SILENT")
        time.sleep(0.1)
        channel.send(b"NEXT")
        assert channel.recv_exact(2) == b"ok"
        channel.close()

    device = Device("tcp", session)
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            program(proxy.ready)
            rc, done = proxy.finish()
        assert rc == 0 and recorded(rec) == log, (rc, done, recorded(rec))
        r = subprocess.run([cli_exe, "--json", "replay", str(rec)], text=True, capture_output=True, timeout=30)
        assert r.returncode == 0 and json.loads(r.stdout)["exchanges_replayed"] == 3, r.stdout
    finally:
        device.close()
    for transport in ["tcp", *(["pty"] if os.name == "posix" else [])]:
        with Cli(cli_exe, "serve", str(rec), *port_args(transport)) as served:
            program(served.ready)
            rc, done = served.finish()
        assert rc == 0 and done["exchanges_served"] == 3, (transport, rc, done)
    r = subprocess.run([cli_exe, "--json", "serve", str(rec), "--udp", "127.0.0.1:0"], text=True, capture_output=True, timeout=10)
    assert r.returncode == 3 and "client has to speak first" in json.loads(r.stdout)["error"], (r.returncode, r.stdout)


def test_udp_replies(cli_exe: str, tmp: Path) -> None:
    """Over UDP every datagram stays whole: two replies to one request, and none to another."""
    rec = tmp / "udp-replies.jsonl"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
        device.bind(("127.0.0.1", 0))

        def run() -> None:
            for replies in ([b"one", b"two"], [], [b"end"]):
                _, peer = device.recvfrom(65536)
                for reply in replies:
                    device.sendto(reply, peer)

        def program(ready: dict) -> None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(10)
                sock.connect((ready["host"], ready["port"]))
                sock.send(b"LIST")
                assert [sock.recv(100), sock.recv(100)] == [b"one", b"two"]
                sock.send(b"NOTE")
                sock.send(b"BYE")
                assert sock.recv(100) == b"end"

        threading.Thread(target=run, daemon=True).start()
        uri = f"udp:127.0.0.1:{device.getsockname()[1]}"
        with Cli(cli_exe, "record", str(rec), uri, "--proxy", "--udp", "127.0.0.1:0", "--idle-timeout-ms", "1500") as proxy:
            program(proxy.ready)
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "idle", (rc, done)
        assert sorted(recorded(rec)) == sorted([(0, b"LIST"), (1, b"one"), (1, b"two"), (0, b"NOTE"), (0, b"BYE"), (1, b"end")])
        with Cli(cli_exe, "serve", str(rec), "--udp", "127.0.0.1:0") as served:
            program(served.ready)
            rc, done = served.finish()
        assert rc == 0 and done["exchanges_served"] == 3, (rc, done)


def test_both_directions_at_once(cli_exe: str, tmp: Path) -> None:
    """An echo device and a program that reads and writes at the same time: more data than any socket buffer holds."""
    rec = tmp / "bulk.jsonl"
    data = random.Random(1).randbytes(8 * 1024 * 1024)

    def echo(channel: Channel) -> None:
        while piece := channel.recv(65536):
            channel.send(piece)

    device = Device("tcp", echo)
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            writer = threading.Thread(target=channel.send, args=(data,), daemon=True)
            writer.start()
            time.sleep(0.5)  # until both directions are full
            assert channel.recv_exact(len(data)) == data
            writer.join(timeout=20)
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["tx_bytes"] == done["rx_bytes"] == len(data), (rc, done)
        for direction in (0, 1):
            assert b"".join(p for d, p in recorded(rec) if d == direction) == data, direction
    finally:
        device.close()


def test_side_that_stops_reading(cli_exe: str, tmp: Path) -> None:
    """--idle-timeout-ms also ends a recording in which one side stays connected and no longer reads."""
    data = bytes(32 * 1024 * 1024)  # more than all socket buffers on the way hold

    def push(channel: Channel) -> None:
        try:
            channel.send(data)
        except OSError:
            pass  # the recording has ended

    for silent in ("device", "program"):
        rec = tmp / f"stalled-{silent}.jsonl"
        over = threading.Event()
        device = Device("tcp", push if silent == "program" else lambda _channel: over.wait(60))
        try:
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0", "--idle-timeout-ms", "1000") as proxy:
                channel = open_channel(proxy.ready)
                if silent == "device":
                    threading.Thread(target=push, args=(channel,), daemon=True).start()
                rc, done = proxy.finish()
            assert rc == 1 and done["ended_by"] == "idle", (silent, rc, done)
            assert done["error"].startswith(f"The {silent} stopped reading"), (silent, done)
            assert 0 < done["tx_bytes"] + done["rx_bytes"] < len(data) and rec.exists(), (silent, done)
        finally:
            over.set()
            channel.close()
            device.close()


def test_ctrl_c_and_credentials(cli_exe: str, tmp: Path) -> None:
    login = frame(b"password=example")
    for keep in (False, True):
        rec = tmp / f"login-{keep}.jsonl"
        device = Device("tcp")
        try:
            options = ["--keep-credentials"] if keep else []
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0", *options) as proxy:
                channel = open_channel(proxy.ready)
                channel.send(login)
                assert channel.recv_frame() == answer(login)
                proxy.press_ctrl_c()
                rc, done = proxy.finish()
                channel.close()
        finally:
            device.close()
        assert rc == 0 and done["ended_by"] == "ctrl_c" and done["entries"] == 2, (rc, done)
        assert done["redacted_entries"] == (0 if keep else 1) and ("warning" in done) is not keep, done
        assert (recorded(rec)[0][1] == login) is keep, keep


def test_refusals(cli_exe: str, tmp: Path) -> None:
    device = Device("tcp")
    try:
        cases = [
            (2, "--proxy (--tcp", [device.uri, "--tcp", "127.0.0.1:0"]),  # would otherwise send its own commands
            (2, "--proxy (--tcp", [device.uri, "--proxy"]),
            (2, "--proxy (--tcp", ["--proxy", "--tcp", "127.0.0.1:0"]),
            (2, "Refusing to bind", [device.uri, "--proxy", "--tcp", "0.0.0.0:0"]),
            (2, "stream of bytes", [device.uri, "--proxy", "--udp", "127.0.0.1:0"]),
            (2, "takes datagrams", ["udp:127.0.0.1:9", "--proxy", "--tcp", "127.0.0.1:0"]),
        ]
        if os.name == "nt":
            cases.append((4, "POSIX", [device.uri, "--proxy", "--pty"]))
        for expected_rc, text, args in cases:
            rec = tmp / "refused.jsonl"
            r = subprocess.run([cli_exe, "--json", "record", str(rec), *args], text=True, capture_output=True, timeout=10)
            assert r.returncode == expected_rc and text in json.loads(r.stdout)["error"], (args, r.returncode, r.stdout)
            assert not rec.exists(), args
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0", "--idle-timeout-ms", "300") as proxy:
            rc, done = proxy.finish()
        assert rc == 1 and done["ok"] is False and not rec.exists(), (rc, done)
        assert device.requests == 0, "a refused command spoke to the device"
    finally:
        device.close()


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_cli_record_proxy.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    cli_exe = sys.argv[1]
    transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
    with tempfile.TemporaryDirectory(prefix="pl_proxy_") as td:
        tmp = Path(td)
        for transport in transports:
            test_unchanged_and_served(cli_exe, tmp, transport)
        test_free_conversation(cli_exe, tmp)
        test_udp_replies(cli_exe, tmp)
        test_both_directions_at_once(cli_exe, tmp)
        test_side_that_stops_reading(cli_exe, tmp)
        test_ctrl_c_and_credentials(cli_exe, tmp)
        test_refusals(cli_exe, tmp)
    print(f"CLI_RECORD_PROXY_OK transports={','.join(transports)} requests={REQUESTS} unchanged=true served_same_program=true replayed=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
