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
6. A side that leaves, stops reading, or answers late: what it sent before
   still arrives, and what the other side did not get is reported.
7. The device is told that the program has only finished sending, once it has
   all that was sent before.
8. Every state of the program with every state of the device: who ends the
   recording and when, and what it then holds.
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

if os.name == "posix":
    import fcntl
    import termios

from clock_limits import lasted_at_least
from test_cli_serve import LoopServer, _configure_raw_pty, parse_ndjson_lines, write_verified_pairs_recording

REQUESTS = 1000
# A terminal in its default mode changes these, takes them out, or acts upon them.
CONTROL = bytes([0x0D, 0x0A, 0x03, 0x04, 0x11, 0x13, 0x7F])
# For a side that does not read. Otherwise Windows Server takes data for it for up to 3.3 seconds, 2 MB of it after 1.6.
SMALL_BUFFER = 65536
# Loopback announces segments of 64 KB, and Linux then sends up to 2.6 MB ahead to a side that does not read. With segments
# as on a network it is less than 0.1 MB.
SEGMENT = 1400
# Beside a time limit: for 10 MB and more to arrive and to be saved. A busy Windows Server 2022 has needed 5.1.
SAVES_S = 20


def hold_little(sock: socket.socket) -> None:
    """As little as possible shall wait in the system for a side that does not read. To be called before it connects."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_BUFFER)
    if sys.platform == "linux" and sock.type == socket.SOCK_STREAM:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, SEGMENT)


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

    def __init__(self, transport: str, session=None, small_buffer: bool = False) -> None:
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
            if small_buffer:
                hold_little(self.sock)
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


def open_channel(ready: dict, small_buffers: bool = False) -> Channel:
    """The program opens its device: only the address differs from the real one."""
    if ready["transport"] == "pty":
        fd = os.open(ready["pty_path"], os.O_RDWR | os.O_NOCTTY)
        _configure_raw_pty(fd)
        return Channel(fd=fd)
    sock = socket.socket()
    if small_buffers:
        hold_little(sock)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SMALL_BUFFER)
    sock.settimeout(20)
    sock.connect((ready["host"], ready["port"]))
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

    def finish(self, wait_s: float = 30) -> tuple[int, dict]:
        stdout, _ = self.proc.communicate(timeout=wait_s)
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
    if os.name == "posix":
        r = subprocess.run([cli_exe, "--json", "serve", str(rec), "--pty", "--loop"], text=True, capture_output=True, timeout=10)
        assert r.returncode == 4 and "nothing tells when the next client is there" in json.loads(r.stdout)["error"], (r.returncode, r.stdout)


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


def send_until_closed(channel: Channel, data: bytes) -> None:
    try:
        channel.send(data)
    except OSError:
        pass  # the recording has ended


def test_side_that_stops_reading(cli_exe: str, tmp: Path) -> None:
    """--idle-timeout-ms also ends a recording in which one side stays connected and no longer reads."""
    data = bytes(32 * 1024 * 1024)  # more than all socket buffers on the way hold

    def push(channel: Channel) -> None:
        send_until_closed(channel, data)

    # The same with Ctrl+C: the recording holds more than the device got, so it is no success.
    over = threading.Event()
    device = Device("tcp", lambda _channel: over.wait(60), small_buffer=True)
    try:
        with Cli(cli_exe, "record", str(tmp / "stopped.jsonl"), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            threading.Thread(target=push, args=(channel,), daemon=True).start()
            time.sleep(1.5)
            proxy.press_ctrl_c()
            rc, done = proxy.finish()
        assert rc == 1 and done["ended_by"] == "ctrl_c" and "did not reach the device" in done["error"], (rc, done)
    finally:
        over.set()
        channel.close()
        device.close()

    for silent in ("device", "program"):
        rec = tmp / f"stalled-{silent}.jsonl"
        over = threading.Event()
        device = Device("tcp", push if silent == "program" else lambda _channel: over.wait(60), small_buffer=silent == "device")
        try:
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0", "--idle-timeout-ms", "1000") as proxy:
                channel = open_channel(proxy.ready, small_buffers=silent == "program")
                if silent == "device":
                    threading.Thread(target=push, args=(channel,), daemon=True).start()
                rc, done = proxy.finish()
            assert rc == 1 and done["ended_by"] == "idle", (silent, rc, done)
            assert done["error"].startswith(f"The {silent} did not read"), (silent, done)
            assert 0 < done["tx_bytes"] + done["rx_bytes"] < len(data) and rec.exists(), (silent, done)
        finally:
            over.set()
            channel.close()
            device.close()


def test_program_leaves_a_device_that_does_not_read(cli_exe: str, tmp: Path) -> None:
    """The device takes nothing and more waits for it than is kept back: that the program leaves is noticed all the same."""
    rec = tmp / "abandoned.jsonl"
    data = random.Random(6).randbytes(32 * 1024 * 1024)  # more than all socket buffers on the way hold
    over = threading.Event()
    device = Device("tcp", lambda _channel: over.wait(60), small_buffer=True)
    try:
        with Cli(cli_exe, "--timeout", "1500", "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.sock.settimeout(0.5)
            sent = 0
            try:
                while sent < len(data):
                    sent += channel.sock.send(data[sent : sent + 65536])
            except TimeoutError:
                pass  # nothing more is taken from the program
            left = time.monotonic()
            channel.close()
            rc, done = proxy.finish()
            took = time.monotonic() - left
        assert rc == 1 and done["ended_by"] == "program" and took < 2 * 1.5 + SAVES_S, (rc, done, took)
        assert done["error"].startswith("The device did not read the program's data for 1500 ms (--timeout)"), done
        assert b"".join(p for _, p in recorded(rec)) == data[:sent] and done["tx_bytes"] == sent > 256 * 1024, (sent, done)
        with Cli(cli_exe, "serve", str(rec), "--tcp", "127.0.0.1:0") as served:  # verifies the recording before it opens the port
            assert served.ready["exchanges"] == 1, served.ready
    finally:
        over.set()
        device.close()


def test_idle_timeout_longer_than_timeout(cli_exe: str, tmp: Path) -> None:
    """A device that no longer reads, and a program that stays and goes on sending: that is no traffic for --idle-timeout-ms."""
    over = threading.Event()
    device = Device("tcp", lambda _channel: over.wait(60), small_buffer=True)
    try:
        with Cli(cli_exe, "--timeout", "500", "record", str(tmp / "idle.jsonl"), device.uri, "--proxy", "--tcp", "127.0.0.1:0",
                 "--idle-timeout-ms", "2500") as proxy:
            channel = open_channel(proxy.ready)
            began = time.monotonic()
            threading.Thread(target=send_until_closed, args=(channel, bytes(48 * 1024 * 1024)), daemon=True).start()
            rc, done = proxy.finish()
            ended = time.monotonic()
        assert rc == 1 and done["ended_by"] == "idle", (rc, done)
        assert lasted_at_least(began, ended, 2.5) and ended - began < 2.5 + SAVES_S, (ended - began, done)
        assert done["error"].startswith("The device did not read the program's data for 2500 ms (--idle-timeout-ms)"), done
    finally:
        over.set()
        channel.close()
        device.close()


def test_device_pauses(cli_exe: str, tmp: Path) -> None:
    """A printer without paper: it stops reading for longer than --timeout while the program goes on sending, and then takes all."""
    rec = tmp / "paused.jsonl"
    data = random.Random(7).randbytes(16 * 1024 * 1024)
    got = bytearray()

    def pause(channel: Channel) -> None:
        got.extend(channel.recv(1024))
        time.sleep(3.0)
        while len(got) < len(data) and (piece := channel.recv(65536)):
            got.extend(piece)
        channel.send(b"printed")
        channel.recv(1)  # until the program has left

    device = Device("tcp", pause)
    try:
        with Cli(cli_exe, "--timeout", "1000", "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.send(data)
            assert channel.recv_exact(7) == b"printed"
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "program" and "warning" not in done, (rc, done)
        assert bytes(got) == data and done["tx_bytes"] == len(data), (len(got), done)
        assert recorded(rec) == [(0, data), (1, b"printed")], done
    finally:
        device.close()


def wait_until_sent(sock: socket.socket) -> bool:
    """Waits until the system has handed over all that was sent. False where nothing tells (Windows)."""
    if sys.platform == "win32":
        return False
    until = time.monotonic() + 20
    while time.monotonic() < until:
        if sys.platform == "darwin":
            left = sock.getsockopt(socket.SOL_SOCKET, 0x1024)  # SO_NWRITE
        else:
            left = struct.unpack("i", fcntl.ioctl(sock, termios.TIOCOUTQ, bytes(4)))[0]
        if left == 0:
            return True
        time.sleep(0.005)
    raise TimeoutError("the program's data was not taken")


def test_program_sends_and_leaves(cli_exe: str, tmp: Path, transport: str) -> None:
    """Like a firmware upload: a slow device answers every block, and the program closes after its last byte without reading."""
    rec = tmp / f"upload-{transport}.jsonl"
    data = random.Random(2).randbytes(1024 * 1024)
    got = bytearray()
    answers = []

    def slow(channel: Channel) -> None:
        while block := channel.recv(16384):
            got.extend(block)
            answers.append(b"block %d\n" % len(answers))
            channel.send(answers[-1])
            time.sleep(0.005)

    device = Device("tcp", slow)
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
            channel = open_channel(proxy.ready)
            channel.send(data)
            all_taken = transport == "pty" or wait_until_sent(channel.sock)
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "program", (rc, done)
        sent = b"".join(p for d, p in recorded(rec) if d == 0)
        assert hashlib.sha256(sent).digest() == hashlib.sha256(got).digest(), (len(sent), len(got))
        assert data.startswith(sent) and (len(sent) == len(data) or not all_taken), (len(sent), len(data))
        replies = b"".join(p for d, p in recorded(rec) if d == 1)
        assert replies == b"".join(answers), (len(answers), replies[-20:])  # also those after the program has left
        assert ("may be missing" in done.get("warning", "")) is (transport == "tcp"), done
    finally:
        device.close()


def test_device_that_talks_by_itself(cli_exe: str, tmp: Path, transport: str, half_close: bool = False) -> None:
    """A GPS receiver or a scale never falls silent. The recording ends all the same after the program has left."""
    rec = tmp / f"talker-{transport}-{half_close}.jsonl"
    said = []

    def talk(channel: Channel) -> None:
        listens = True
        while True:
            if listens and select.select([channel.sock], [], [], 0.05)[0]:
                if not (request := channel.recv(100)):
                    listens = False  # nothing more comes, and it talks on all the same
                    continue
                said.append(b"got " + request)
            else:
                if not listens:
                    time.sleep(0.05)
                said.append(b"%06d kg\r\n" % len(said))
            channel.send(said[-1])

    device = Device("tcp", talk)
    try:
        with Cli(cli_exe, "--timeout", "1500", "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
            channel = open_channel(proxy.ready)
            channel.send(b"UNIT?\r\n")
            seen = b""
            while b"got UNIT?\r\n" not in seen or not seen.endswith(b"kg\r\n"):
                seen += channel.recv(100)
            left = time.monotonic()
            if half_close:
                channel.sock.shutdown(socket.SHUT_WR)
                while more := channel.recv(100):
                    seen += more
                    assert time.monotonic() - left < 20, "the recording goes on"
            else:
                channel.close()
            rc, done = proxy.finish()
            took = time.monotonic() - left
        assert rc == 0 and done["ended_by"] == "program" and took < 1.5 + 3, (rc, done, took)
        assert "still sending" in done["warning"], done
        entries = recorded(rec)
        assert [p for d, p in entries if d == 0] == [b"UNIT?\r\n"], entries[:5]
        replies = b"".join(p for d, p in entries if d == 1)
        assert replies.startswith(seen) and b"".join(said).startswith(replies), (len(seen), len(replies), len(said))
        if half_close:
            channel.close()
            assert seen == replies, (len(seen), len(replies))  # it was still listening
    finally:
        device.close()


def test_device_that_talks_and_does_not_read(cli_exe: str, tmp: Path) -> None:
    """The program gives up on a device that takes nothing more. What the device goes on saying does not keep the recording open."""
    rec = tmp / "deaf-talker.jsonl"

    def talk(channel: Channel) -> None:
        while True:
            channel.send(b"1.250 kg\r\n")
            time.sleep(0.05)

    device = Device("tcp", talk, small_buffer=True)
    try:
        with Cli(cli_exe, "--timeout", "1500", "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.sock.settimeout(3)
            send_until_closed(channel, bytes(32 * 1024 * 1024))  # more than all socket buffers on the way hold
            time.sleep(1.5)  # Windows takes all of it from the program at once, long before the device is stuck
            left = time.monotonic()
            channel.close()
            rc, done = proxy.finish()
            took = time.monotonic() - left
        assert rc == 1 and done["ended_by"] == "program" and took < 1.5 + SAVES_S, (rc, done, took)
        assert done["error"].startswith("The device did not read the program's data for 1500 ms"), done
    finally:
        device.close()


def test_slow_device_is_not_cut_off(cli_exe: str, tmp: Path) -> None:
    """The system has taken the program's last bytes at once. The device needs longer than a second to work through them."""
    rec = tmp / "slow.jsonl"
    data = random.Random(4).randbytes(24 * 8192)
    got = bytearray()

    def slow(channel: Channel) -> None:
        while block := channel.recv(8192):
            time.sleep(0.1)
            got.extend(block)
            channel.send(b"ok")

    device = Device("tcp", slow)
    try:
        with Cli(cli_exe, "--timeout", "8000", "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.send(data)
            channel.sock.shutdown(socket.SHUT_WR)
            replies = b""
            while more := channel.recv(100):
                replies += more
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "program" and "warning" not in done, (rc, done)
        assert bytes(got) == data and len(replies) >= 2 * 24, (len(got), len(replies))
        assert b"".join(p for d, p in recorded(rec) if d == 1) == replies, (rc, done)
    finally:
        device.close()


def test_device_leaves(cli_exe: str, tmp: Path) -> None:
    """What the device sent before it left reaches the program. What the device did not take is reported."""
    # The device sends much and closes. The program reads it later.
    rec = tmp / "device-leaves.jsonl"
    data = random.Random(3).randbytes(3 * 1024 * 1024)
    device = Device("tcp", lambda channel: channel.send(data))
    try:
        with Cli(cli_exe, "--timeout", "8000", "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            time.sleep(0.5)
            assert channel.recv_exact(len(data)) == data and channel.recv(1) == b""
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "device" and done["rx_bytes"] == len(data), (rc, done)
    finally:
        device.close()

    # The device answers and closes while the program is still sending.
    def refuse(channel: Channel) -> None:
        channel.recv_exact(65536)
        channel.send(b"full")

    rec = tmp / "device-refuses.jsonl"
    device = Device("tcp", refuse)
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            push = threading.Thread(target=send_until_closed, args=(channel, bytes(32 * 1024 * 1024)), daemon=True)
            push.start()
            rc, done = proxy.finish()
            push.join(timeout=20)
            channel.close()
        assert rc == 1 and done["ended_by"] == "device" and "did not reach the device" in done["error"], (rc, done)
        if os.name == "posix":  # on Windows a reset also takes the answer with it
            assert [p for d, p in recorded(rec) if d == 1] == [b"full"], recorded(rec)[-1][1][:20]
    finally:
        device.close()

    # A serial device is unplugged.
    if os.name == "posix":
        def answer_once(channel: Channel) -> None:
            channel.send(answer(channel.recv_frame()))
            time.sleep(0.3)
            channel.close()

        rec = tmp / "unplugged.jsonl"
        request = frame(b"hello")
        device = Device("pty", answer_once)
        try:
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
                channel = open_channel(proxy.ready)
                channel.send(request)
                assert channel.recv_frame() == answer(request)
                rc, done = proxy.finish()
                channel.close()
            assert done["ended_by"] == "device" and recorded(rec) == [(0, request), (1, answer(request))], (rc, done)
        finally:
            device.close()


def test_late_answer(cli_exe: str, tmp: Path) -> None:
    """The program says that it is done sending. The answer to its last request still reaches it."""
    rec = tmp / "late.jsonl"

    def late(channel: Channel) -> None:
        assert channel.recv_exact(6) == b"STATUS"
        time.sleep(1.5)  # longer than the pause that ends a finished session
        channel.send(b"ready")

    device = Device("tcp", late)
    try:
        with Cli(cli_exe, "--timeout", "8000", "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.send(b"STATUS")
            channel.sock.shutdown(socket.SHUT_WR)
            assert channel.recv_exact(5) == b"ready"
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and recorded(rec) == [(0, b"STATUS"), (1, b"ready")], (rc, done)
    finally:
        device.close()


def test_answer_after_the_last_byte(cli_exe: str, tmp: Path, transport: str) -> None:
    """A device that answers only when it is told that nothing more comes. It is told so after all that came before."""
    rec = tmp / f"told-{transport}.jsonl"
    data = random.Random(9).randbytes(3 * 1024 * 1024 if transport == "tcp" else 256 * 1024)

    def digest(channel: Channel) -> None:
        got = hashlib.sha256()
        while block := channel.recv(65536):
            got.update(block)
        channel.send(got.digest())

    device = Device("tcp", digest)
    try:
        with Cli(cli_exe, "--timeout", "4000", "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
            channel = open_channel(proxy.ready)
            channel.send(data)
            reply = hashlib.sha256(data).digest()
            if transport == "tcp":
                channel.sock.shutdown(socket.SHUT_WR)
                got = channel.recv_exact(32)
                assert got == reply, f"the device answered {got.hex()!r}"
                assert channel.recv(1) == b""
            channel.close()  # a terminal has no half-close, so its program does not see the answer; the recording holds it
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "program" and "warning" not in done, (rc, done)
        assert recorded(rec) == [(0, data), (1, reply)], done
    finally:
        device.close()


def test_reply_with_a_pause(cli_exe: str, tmp: Path, transport: str, ctrl_c: bool = False) -> None:
    """The program has asked its last question. The device pauses in the middle of its answer: the recording holds all of it."""
    rec = tmp / f"pause-{transport}-{ctrl_c}.jsonl"
    all_said, over = threading.Event(), threading.Event()

    def pausing(channel: Channel) -> None:
        assert channel.recv_exact(6) == b"REPORT"
        channel.send(b"first")
        time.sleep(1.5)
        channel.send(b"last")
        all_said.set()
        over.wait(60)  # it does not close, so only its silence tells that this was all

    device = Device("tcp", pausing)
    try:
        # After 2.2 seconds the last word is less than a second old. It was the last one all the same.
        with Cli(cli_exe, "--timeout", "20000" if ctrl_c else "2200", "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
            channel = open_channel(proxy.ready)
            channel.send(b"REPORT")
            if transport == "tcp":
                channel.sock.shutdown(socket.SHUT_WR)
            else:
                channel.close()
            if ctrl_c:
                assert all_said.wait(20)
                time.sleep(1.0)
                proxy.press_ctrl_c()
            began = time.monotonic()
            got = channel.recv_exact(100) if transport == "tcp" else b"firstlast"
            rc, done = proxy.finish()
            took = time.monotonic() - began
            if transport == "tcp":
                channel.close()
        assert got == b"firstlast" and recorded(rec) == [(0, b"REPORT"), (1, b"firstlast")], (transport, got, recorded(rec), rc, done)
        assert rc == 0 and "warning" not in done and took < (5 if ctrl_c else 10), (transport, rc, done, took)
        assert done["ended_by"] == ("ctrl_c" if ctrl_c else "program"), (transport, done)
    finally:
        over.set()
        device.close()


def test_program_speaks_after_its_device_has_left(cli_exe: str, tmp: Path, transport: str) -> None:
    """Nobody takes what the program sends then, and the recording does not hold it. The result says so."""
    rec = tmp / f"too-late-{transport}.jsonl"

    def answer_and_leave(channel: Channel) -> None:
        channel.send(answer(channel.recv_frame()))

    device = Device("tcp", answer_and_leave)
    request = frame(b"hello")
    try:
        with Cli(cli_exe, "--timeout", "5000", "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
            channel = open_channel(proxy.ready)
            channel.send(request)
            assert channel.recv_frame() == answer(request)
            time.sleep(1.5)
            channel.send(b"anyone?")
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "device", (transport, rc, done)
        assert recorded(rec) == [(0, request), (1, answer(request))], (transport, recorded(rec))
        assert "sent 7 more bytes" in done.get("warning", ""), (transport, done)
    finally:
        device.close()


class End(NamedTuple):
    """How a recording ends: by whom, with which exit code, how long after the program's last step, and what the result says."""

    by: str
    rc: int = 0
    after: float = 0.0
    says: str = ""


STUCK, IDLE = 2.5, 5.5  # --timeout and --idle-timeout-ms
STUCK_MS, IDLE_MS = int(STUCK * 1000), int(IDLE * 1000)
NOBODY = End("ctrl_c")
NOBODY_LOST = End("ctrl_c", 1, 0, "bytes or more that the program sent did not reach the device")
CLOSED = End("device")
UNREAD = End("device", 1, STUCK, f"The program did not read the device's data for {STUCK_MS} ms (--timeout)")
LEFT = End("program", 0, STUCK)
LEFT_FIRST = End("program")
TALKS_ON = End("program", 0, STUCK, "The device was still sending when the recording ended")
ABANDONED = End("program", 1, STUCK, f"The device did not read the program's data for {STUCK_MS} ms (--timeout)")
QUIET = End("idle", 0, IDLE)
DEAF_DEVICE = End("idle", 1, IDLE, f"The device did not read the program's data for {IDLE_MS} ms (--idle-timeout-ms)")
DEAF_PROGRAM = End("idle", 1, IDLE, f"The program did not read the device's data for {IDLE_MS} ms (--idle-timeout-ms)")

# What the program does after its request, what the device does, and how that ends without and with --idle-timeout-ms.
# As long as both are there, only --idle-timeout-ms or Ctrl+C ends a recording. Whatever ends it, the recording holds all
# that the device has sent until then. It is no success if the device did not get all that the program has sent.
SESSIONS = {
    ("reads", "is silent"): (NOBODY, QUIET),
    ("reads", "talks"): (NOBODY, NOBODY),
    ("reads", "does not read"): (NOBODY_LOST, DEAF_DEVICE),
    ("reads", "answers and closes"): (CLOSED, CLOSED),
    ("reads", "sends much and closes"): (CLOSED, CLOSED),
    ("does not read", "is silent"): (NOBODY, QUIET),
    ("does not read", "talks"): (NOBODY, DEAF_PROGRAM),
    ("does not read", "does not read"): (NOBODY_LOST, DEAF_DEVICE),
    ("does not read", "answers and closes"): (CLOSED, CLOSED),
    ("does not read", "sends much and closes"): (UNREAD, UNREAD),
    ("only listens", "is silent"): (LEFT, LEFT),
    ("only listens", "talks"): (TALKS_ON, TALKS_ON),
    ("only listens", "does not read"): (ABANDONED, ABANDONED),
    ("only listens", "answers and closes"): (LEFT_FIRST, LEFT_FIRST),
    ("only listens", "sends much and closes"): (LEFT_FIRST, LEFT_FIRST),
    ("leaves", "is silent"): (LEFT, LEFT),
    ("leaves", "talks"): (TALKS_ON, TALKS_ON),
    ("leaves", "does not read"): (ABANDONED, ABANDONED),
    ("leaves", "answers and closes"): (LEFT_FIRST, LEFT_FIRST),
    ("leaves", "sends much and closes"): (LEFT_FIRST, LEFT_FIRST),
}
# With a --timeout of 20 seconds: longer than --idle-timeout-ms (1.5 seconds), than the time until Ctrl+C (3 seconds), and than
# each of these sessions may take.
PATIENT = 20.0
PATIENT_SESSIONS = {
    ("does not read", "is silent"): End("idle", 0, STUCK),
    ("does not read", "talks"): NOBODY,
    ("does not read", "sends much and closes"): End("idle", 1, STUCK, f"The program did not read the device's data for {STUCK_MS} ms (--idle-timeout-ms)"),
    ("only listens", "leaves when told"): LEFT_FIRST,
    ("leaves", "leaves when told"): LEFT_FIRST,
}
# The program's port is a terminal: that has no half-close, and holds far less than a socket.
TERMINAL_SESSIONS = {
    ("reads", "answers and closes"): CLOSED,
    ("does not read", "talks"): NOBODY,
    ("does not read", "sends much and closes"): UNREAD,
    ("leaves", "is silent"): LEFT,
    ("leaves", "talks"): TALKS_ON,
}
# The device is a serial one. Nothing tells how much it took of a write that timed out, so that cannot be repeated.
SERIAL_SESSIONS = {("reads", "does not read"): End("device", 1, STUCK, "The device did not take the program's data")}
MUCH = 1024 * 1024  # four times what the proxy keeps for a side that is slow
FILLS_ALL = MUCH if sys.platform == "linux" else 5 * MUCH  # more than that and all socket buffers on the way to a program hold
SAID = random.Random(8).randbytes(FILLS_ALL + 65536)
# A program sends this to a device that does not read, until nothing more is taken. Windows takes megabytes from it although
# nobody reads them. The proxy would then see that the program has left only after IDLE, and end the recording as idle.
ASKED = b"REPORT" + SAID[6 : MUCH if os.name == "nt" else FILLS_ALL]


def run_session(cli_exe: str, tmp: Path, ports: str, program: str, device_does: str, expected: End, timeout: float, idle: float) -> None:
    port, device_port = ports.split(" to ")
    rec = tmp / f"session {program} {device_does} {ports} {timeout} {idle}.jsonl"
    over = threading.Event()
    said = 0  # so much of SAID the system has taken from the device
    much = FILLS_ALL if program == "does not read" and port == "tcp" else MUCH

    def say(channel: Channel, size: int) -> None:
        nonlocal said
        until = said + size
        while said < until and not over.is_set():
            try:
                said += channel.sock.send(SAID[said : min(until, said + 65536)])
            except TimeoutError:
                pass

    def act(channel: Channel) -> None:
        if device_does != "does not read":
            channel.recv_exact(6)
        if channel.sock:
            channel.sock.settimeout(0.2)
        if (program, device_does) == ("does not read", "talks"):
            say(channel, much)
        while device_does == "talks" and said < len(SAID) and not over.is_set():
            say(channel, 10)
            over.wait(0.02)
        if device_does.endswith("closes"):
            time.sleep(0.5)  # a program that leaves has left by then
            say(channel, much if device_does == "sends much and closes" else 10)
        elif device_does == "leaves when told":
            while channel.recv(100, wait_s=60):
                pass
        else:
            over.wait(60)

    device = Device(device_port, act, small_buffer=device_port == "tcp" and device_does == "does not read")
    options = ["--idle-timeout-ms", str(int(idle * 1000))] if idle else []
    channel, got = None, bytearray()

    def read() -> None:
        while piece := channel.recv(65536, wait_s=60):
            got.extend(piece)

    reader = threading.Thread(target=read, daemon=True)
    try:
        with Cli(cli_exe, "--timeout", str(int(timeout * 1000)), "record", str(rec), device.uri, "--proxy", *port_args(port), *options) as proxy:
            channel = open_channel(proxy.ready, small_buffers="does not read" in (program, device_does))
            began = time.monotonic()
            channel.send(ASKED[:6])
            asked = 6
            if device_does == "does not read":
                channel.sock.settimeout(0.5)
                try:
                    while asked < len(ASKED):
                        asked += channel.sock.send(ASKED[asked : asked + 65536])
                except TimeoutError:
                    pass  # nothing more is taken from the program
            last_step, before = time.monotonic(), said
            if program in ("only listens", "leaves"):
                began = last_step
                channel.close() if program == "leaves" else channel.sock.shutdown(socket.SHUT_WR)
            if program in ("only listens", "reads"):
                reader.start()
            if expected.by == "ctrl_c":
                time.sleep(3 if timeout > 3 else IDLE + 1)
                assert proxy.proc.poll() is None, "the recording has ended by itself"
                last_step, before = time.monotonic(), said
                proxy.press_ctrl_c()
            elif expected.by == "idle":
                time.sleep(1)
                before = said
            try:
                rc, done = proxy.finish(wait_s=expected.after + 25)
            except subprocess.TimeoutExpired:
                raise AssertionError("the recording does not end") from None
            now = time.monotonic()
            if expected.by == "device" or device_does.endswith("closes"):
                before = said
        assert (rc, done["ended_by"], "error" in done) == (expected.rc, expected.by, rc != 0), (rc, done)
        assert expected.says in done.get("error", "") + done.get("warning", ""), done
        assert lasted_at_least(began, now, expected.after) and now - last_step < expected.after + 20, (now - began, now - last_step, done)
        entries = recorded(rec)
        tx, rx = (b"".join(p for d, p in entries if d == n) for n in (0, 1))
        assert SAID.startswith(rx) and len(rx) >= before, f"{len(rx)} of the {before} bytes that the device had sent are recorded, {done}"
        # What waits in the system's buffers for a device that does not read is not all recorded then. The error says so.
        assert ASKED.startswith(tx) and (len(tx) == asked or (device_does, expected.rc) == ("does not read", 1)), (len(tx), asked, done)
        assert expected.by != "program" or len(tx) == asked, (len(tx), asked, done)
        if program in ("only listens", "reads"):
            reader.join(20)
            assert rx.startswith(got) and (expected.by == "ctrl_c" or len(got) == len(rx)), (len(got), len(rx), done)
    except AssertionError as e:
        raise AssertionError(f"the program {program}, the device {device_does} ({ports}, --timeout {timeout} s, idle {idle} s): {str(e)[:900]}") from None
    finally:
        over.set()
        if channel and program != "leaves":
            channel.close()
        device.close()


def fills_buffers(program: str, device_does: str) -> bool:
    return device_does == "does not read" or (program == "does not read" and device_does in ("talks", "sends much and closes"))


def test_how_a_session_ends(cli_exe: str, tmp: Path) -> None:
    """Every state of the program with every state of the device: who ends the recording, when, and what it then holds."""
    rows = [("tcp to tcp", *row, end, STUCK, idle) for row, ends in SESSIONS.items() for end, idle in zip(ends, (0, IDLE))]
    rows += [("tcp to tcp", *row, end, PATIENT, STUCK if end.by == "idle" else 0) for row, end in PATIENT_SESSIONS.items()]
    if os.name == "posix":
        rows += [("pty to tcp", *row, end, STUCK, 0) for row, end in TERMINAL_SESSIONS.items()]
        rows += [("tcp to pty", *row, end, STUCK, 0) for row, end in SERIAL_SESSIONS.items()]
    # Bound concurrency to host CPUs so low-core loaded runners (e.g. 2-core VMs) do not starve session threads past STUCK.
    cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
    wrong = []
    with ThreadPoolExecutor(max_workers=min(max(cpus * 2, 4), 16)) as waiting, ThreadPoolExecutor(max_workers=min(max(cpus, 1), 4)) as busy:
        for future in [(busy if fills_buffers(*row[1:3]) else waiting).submit(run_session, cli_exe, tmp, *row) for row in rows]:
            if error := future.exception():
                wrong.append(f"{type(error).__name__}: {error}")
    assert not wrong, f"{len(wrong)} of {len(rows)} sessions:\n" + "\n".join(wrong)


def test_program_without_traffic(cli_exe: str, tmp: Path) -> None:
    rec = tmp / "nothing.jsonl"
    device = Device("tcp")
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            open_channel(proxy.ready).close()
            rc, done = proxy.finish()
        assert rc == 1 and "no traffic" in done["error"] and not rec.exists(), (rc, done)
    finally:
        device.close()


def test_terminal_program_that_only_listens(cli_exe: str, tmp: Path) -> None:
    """A scale or a GPS receiver speaks first. What it says before the program is there is kept for the program."""
    rec = tmp / "listener.jsonl"
    over = threading.Event()

    def speak(channel: Channel) -> None:
        channel.send(b"1.250 kg\r\n")
        over.wait(60)

    device = Device("tcp", speak)
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--pty") as proxy:
            time.sleep(0.5)
            channel = open_channel(proxy.ready)
            assert channel.recv_exact(10) == b"1.250 kg\r\n"
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and done["ended_by"] == "program" and recorded(rec) == [(1, b"1.250 kg\r\n")], (rc, done)
    finally:
        over.set()
        device.close()

    # A tool that opens the port only to set it up is not the program.
    device = Device("tcp")
    try:
        with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--pty") as proxy:
            open_channel(proxy.ready).close()
            time.sleep(0.2)
            request = frame(b"hello")
            channel = open_channel(proxy.ready)
            channel.send(request)
            assert channel.recv_frame() == answer(request)
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0 and recorded(rec) == [(0, request), (1, answer(request))], (rc, done)
    finally:
        device.close()


def test_terminal_modes(cli_exe: str, tmp: Path) -> None:
    """Every byte passes, whether the program sets the mode of the port at once, late, or never. macOS resets it at every opening."""
    greeting, request, reply = b"HI" + CONTROL, b"?" + CONTROL, b"=" + CONTROL * 2

    def program(ready: dict, sets_mode: str, greeted: bool) -> None:
        channel = Channel(fd=os.open(ready["pty_path"], os.O_RDWR | os.O_NOCTTY))
        if sets_mode != "at once":
            time.sleep(0.1)
        if sets_mode != "never":
            _configure_raw_pty(channel.fd)
        if greeted:
            got = channel.recv_exact(len(greeting))
            assert got == greeting, (sets_mode, got)
        channel.send(request)
        got = channel.recv_exact(len(reply))
        assert got == reply, (sets_mode, got)
        channel.close()

    for sets_mode in ("at once", "late", "never"):
        rec = tmp / "modes.jsonl"
        heard = bytearray()

        def speak_first(channel: Channel) -> None:
            channel.send(greeting)
            while piece := channel.recv(100):
                heard.extend(piece)
                if heard.endswith(request):
                    channel.send(reply)

        device = Device("tcp", speak_first)
        try:
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--pty") as proxy:
                program(proxy.ready, sets_mode, greeted=True)
                rc, done = proxy.finish()
            assert rc == 0 and bytes(heard) == request, (sets_mode, rc, done, bytes(heard))
            assert recorded(rec) == [(1, greeting), (0, request), (1, reply)], (sets_mode, recorded(rec))
        finally:
            device.close()
        with Cli(cli_exe, "serve", str(rec), "--pty") as served:
            program(served.ready, sets_mode, greeted=True)
            rc, done = served.finish()
        assert rc == 0 and done["exchanges_served"] == 2, (sets_mode, rc, done)

    # With --loop every client opens the port anew.
    rec = tmp / "modes-loop.jsonl"
    write_verified_pairs_recording(rec, [(request, reply)])
    order = ("at once", "never", "late", "never", "at once", "late")
    with LoopServer(cli_exe, rec, "pty", "--count", str(len(order))) as server:
        for sets_mode in order:
            program(server.ready, sets_mode, greeted=False)
        rc, lines, summary = server.finish()
        assert rc == 0 and summary["clients_complete"] == len(order), (rc, lines, summary)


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

    # Whatever the recording waits for at that moment, Ctrl+C is not an error of the device.
    for n in range(10):
        device = Device("tcp")
        try:
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
                channel = open_channel(proxy.ready)
                channel.send(login)
                assert channel.recv_frame() == answer(login)
                time.sleep(0.02 + n * 0.0013)
                proxy.press_ctrl_c()
                rc, done = proxy.finish()
                channel.close()
        finally:
            device.close()
        assert rc == 0 and done["ended_by"] == "ctrl_c" and "error" not in done, (n, rc, done)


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


def measure_the_end(cli_exe: str, tmp: Path, options: list[str]) -> dict:
    """test_program_sends_and_leaves over TCP, with the time of everything."""
    rec = tmp / "measured.jsonl"
    data = random.Random(2).randbytes(1024 * 1024)
    got = bytearray()
    answers: list[tuple[float, bytes]] = []
    sent_at: list[float] = []

    def slow(channel: Channel) -> None:
        while block := channel.recv(16384):
            got.extend(block)
            answers.append((time.monotonic(), b"block %d\n" % len(answers)))
            channel.send(answers[-1][1])
            sent_at.append(time.monotonic())
            time.sleep(0.005)

    device = Device("tcp", slow)
    try:
        with Cli(cli_exe, *options, "record", str(rec), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.send(data)
            all_taken = wait_until_sent(channel.sock)
            channel.close()
            left = time.monotonic()
            rc, done = proxy.finish()
            ended = time.monotonic()
        entries = recorded(rec)
        got_then = len(got)
        had = len(answers)  # in the order of the test
        sent = sum(len(p) for d, p in entries if d == 0)
        in_file = sum(p.count(b"\n") for d, p in entries if d == 1)
        times = [t for t, _ in answers[:had]]
        gaps = [b - a for a, b in zip(times, times[1:])]
        return {
            "rc": rc, "all_taken": all_taken, "answers": had, "recorded": in_file, "sent": sent, "got": got_then,
            "device_worked_after_program_left_s": round(times[-1] - left, 2), "longest_gap_s": round(max(gaps, default=0), 2),
            "last_answers_before_end_s": [round(ended - t, 2) for t in times[-4:]],
            "last_sent_before_end_s": [round(ended - t, 2) for t in sent_at[-2:]],
            "end_after_program_left_s": round(ended - left, 2),
            "still_sending": "still sending" in done.get("warning", ""), "warning": done.get("warning", ""),
        }
    finally:
        device.close()


def measure_main(cli_exe: str) -> int:
    kinds: dict[str, list[str]] = {"2000": []}
    seen: dict[str, list[dict]] = {kind: [] for kind in kinds}
    with tempfile.TemporaryDirectory(prefix="pl_proxy_") as td:
        tmp = Path(td)
        for transport in ("tcp", "udp"):
            test_unchanged_and_served(cli_exe, tmp, transport)
        for test in (test_free_conversation, test_udp_replies, test_both_directions_at_once, test_side_that_stops_reading,
                     test_program_leaves_a_device_that_does_not_read, test_idle_timeout_longer_than_timeout, test_device_pauses):
            test(cli_exe, tmp)
        for _ in range(4):
            for kind, options in kinds.items():
                seen[kind].append(measure_the_end(cli_exe, Path(td), options))
    for kind, rounds in seen.items():
        replies = [r for r in rounds if r["got"] == r["sent"] and r["recorded"] != r["answers"]]
        data = [r for r in rounds if r["got"] != r["sent"]]
        works = sorted(r["device_worked_after_program_left_s"] for r in rounds)
        print(f"MEASURED timeout_ms={kind} rounds={len(rounds)} only_replies_missing={len(replies)} data_missing={len(data)} "
              f"with_the_warning={sum(r['still_sending'] for r in replies + data)} "
              f"device_worked_s median={works[len(works) // 2]} longest={works[-1]}")
        near = [r for r in rounds if r not in replies and r not in data and r["device_worked_after_program_left_s"] > 0.6]
        print("   seconds of processor time:", round(time.process_time(), 1), "threads:", [t.name for t in threading.enumerate()])
        for r in (replies + data + near)[:9]:
            print("  ", json.dumps({k: v for k, v in r.items() if k not in ("warning", "rc", "all_taken")}))
    return 1  # so that the summary keeps the output


def main() -> int:
    return measure_main(sys.argv[1])


def main_as_it_was() -> int:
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
        test_program_leaves_a_device_that_does_not_read(cli_exe, tmp)
        test_idle_timeout_longer_than_timeout(cli_exe, tmp)
        test_device_pauses(cli_exe, tmp)
        for transport in transports:
            if transport != "udp":  # nothing tells that a UDP program has left
                test_program_sends_and_leaves(cli_exe, tmp, transport)
                test_device_that_talks_by_itself(cli_exe, tmp, transport)
        test_device_that_talks_by_itself(cli_exe, tmp, "tcp", half_close=True)
        test_device_that_talks_and_does_not_read(cli_exe, tmp)
        test_slow_device_is_not_cut_off(cli_exe, tmp)
        test_device_leaves(cli_exe, tmp)
        test_late_answer(cli_exe, tmp)
        test_reply_with_a_pause(cli_exe, tmp, "tcp", ctrl_c=True)
        for transport in transports:
            if transport != "udp":
                test_answer_after_the_last_byte(cli_exe, tmp, transport)
                test_reply_with_a_pause(cli_exe, tmp, transport)
                test_program_speaks_after_its_device_has_left(cli_exe, tmp, transport)
        test_how_a_session_ends(cli_exe, tmp)
        test_program_without_traffic(cli_exe, tmp)
        if os.name == "posix":
            test_terminal_program_that_only_listens(cli_exe, tmp)
            test_terminal_modes(cli_exe, tmp)
        test_ctrl_c_and_credentials(cli_exe, tmp)
        test_refusals(cli_exe, tmp)
    print(f"CLI_RECORD_PROXY_OK transports={','.join(transports)} requests={REQUESTS} unchanged=true served_same_program=true replayed=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
