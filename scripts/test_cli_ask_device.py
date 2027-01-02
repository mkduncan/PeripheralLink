#!/usr/bin/env python3
"""
Independent Python client verification for `pl-cli serve <recording> --any-order --ask <device>`.

Over TCP, UDP, and (POSIX) a terminal: what the recording does not have is answered by a device in this script, and by the
recording from then on, with the device switched off. Further: several requests at once, requests and replies in pieces,
devices that stay silent, greet, close the connection, or go on talking, credentials, another device than the recorded one,
a recording that changes meanwhile or that two programs complete at once, and `pl-cli` killed around the moment at which it writes the recording.

Usage: test_cli_ask_device.py <path-to-pl-cli>
"""
from __future__ import annotations

import json
import os
import random
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_cli_any_order import WAIT_S, ask, leave, new_client, write_messages
from test_cli_growing import make_rep, make_req, ok_json
from test_cli_rules import run_cli
from test_cli_serve import FaultClient, LoopServer, parse_ndjson_lines, write_verified_pairs_recording

EXCHANGES = [(b"ID?\r\n", b"SCALE-7 SN=0042\r\n"), (make_req(1), make_rep(1, 9)), (b"STATUS?\r\n", b"READY\r\n")]
SLOW_REPLY = [b"1 bolts\r\n", b"2 nuts\r\n", b"3 washers\r\n"]
BINARY = b"\x01\x02"  # has no line that ends
BINARY_REPLY = b"\x06\x00\x0a"
KILLS = 25


class Device:
    """The real device. It answers lines and commands of two bytes, and keeps what it was asked."""

    def __init__(self, transport: str, greeting: bytes = b"", closes: bool = False) -> None:
        self.asked: list[bytes] = []
        self.connections = 0
        self.weighed = 0
        self.greeting, self.closes = greeting, closes
        self.datagrams = transport == "udp"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if self.datagrams else socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.uri = f"{'udp' if self.datagrams else 'tcp'}:127.0.0.1:{self.sock.getsockname()[1]}"
        self.conn: socket.socket | None = None
        if not self.datagrams:
            self.sock.listen(4)
        self.thread = threading.Thread(target=self.run_udp if self.datagrams else self.run_tcp, daemon=True)
        self.thread.start()

    def reply_to(self, request: bytes) -> list[bytes]:
        """What it says, each piece 0.1 seconds after the one before it."""
        self.asked.append(request)
        if request == b"WEIGHT?\r\n":
            self.weighed += 1
            return [b"W=%d g\r\n" % self.weighed]
        if request == b"SLOW?\r\n":
            return SLOW_REPLY
        if request in (b"MUTE\r\n", b"\x05"):
            return []
        if request == b"TALK\r\n":
            return [b"tick\r\n"] * 500
        if request == BINARY:
            return [BINARY_REPLY]
        if len(request) > 4096:
            return [b"GOT %d\r\n" % len(request)]
        return [b"ECHO " + request]

    def say(self, pieces: list[bytes], send) -> None:
        for i, piece in enumerate(pieces):
            if i > 0:
                time.sleep(0.1)
            send(piece)

    def run_tcp(self) -> None:
        while True:
            try:
                self.conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            try:
                self.conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if self.greeting:
                    self.conn.sendall(self.greeting)
                data = b""
                while piece := self.conn.recv(4096):
                    data += piece
                    while request := data[:2] if data[:1] < b"\x20" else data[: data.find(b"\n") + 1]:
                        data = data[len(request) :]
                        self.say(self.reply_to(request), self.conn.sendall)
                        if self.closes:
                            raise ConnectionAbortedError
            except OSError:
                pass
            self.conn.close()

    def run_udp(self) -> None:
        while True:
            try:
                request, peer = self.sock.recvfrom(65536)
                if peer is None:  # switched off
                    return
                self.say(self.reply_to(request), lambda piece: self.sock.sendto(piece, peer))
            except ConnectionResetError:
                continue
            except OSError:
                return

    def switch_off(self) -> None:
        for sock in (self.sock, self.conn):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)  # wakes the thread that waits at it
                except OSError:
                    pass
                sock.close()
        self.thread.join(timeout=10)


def record(cli_exe: str, tmp: Path, transport: str, device: Device, name: str) -> Path:
    """A recording of the device with rules in its second exchange."""
    rec = tmp / f"ask-{name}-{transport}.jsonl"
    write_verified_pairs_recording(rec, EXCHANGES, target_uri=device.uri)
    crc = ["--after", "C=", "--length", "4", "--kind", "checksum", "--algorithm", "crc16", "--encoding", "hex_upper", "--cover-offset", "0"]
    seq = ["--after", "SEQ=", "--kind", "digits", "--max-length", "4"]
    for rule in (["--direction", "tx", *seq], ["--direction", "tx", *crc], ["--direction", "rx", *seq, "--from-request", "9"],
                 ["--direction", "rx", *crc]):
        ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "2", *rule)
    return rec


def serve(cli_exe: str, rec: Path, transport: str, device: Device, *options: str, timeout_ms: int = 20_000) -> LoopServer:
    return LoopServer(cli_exe, rec, transport, "--any-order", "--ask", device.uri, "--until-stdin-ends", *options, timeout_ms=timeout_ms)


def expect_source(server: LoopServer, request: bytes, source: str, **fields: object) -> dict:
    said = server.next_line()
    assert said["event"] == "request" and said["ok"] is True and bytes.fromhex(said["request_hex"]) == request, (request, said)
    assert said["source"] == source and all(said.get(name) == value for name, value in fields.items()), (request, source, fields, said)
    return said


def added(cli_exe: str, old: Path, new: Path) -> list[int]:
    """The exchanges that the new recording has in addition. It must have all others unchanged."""
    r = run_cli(cli_exe, ["--json", "recording", "diff", str(old), str(new)], timeout=60)
    said = json.loads(r.stdout)
    assert r.returncode == (3 if said["differences"] else 0), (r.returncode, r.stdout, r.stderr)
    assert all(d["kind"] == "added" for d in said["differences"]), said
    return [d["new_exchange"] for d in said["differences"]]


def copy_of(rec: Path) -> Path:
    old = rec.with_suffix(".old.jsonl")
    old.write_bytes(rec.read_bytes())
    return old


def test_two_new_requests(cli_exe: str, tmp: Path, transport: str) -> None:
    """The device answers them once. From then on the recording does, also with the device switched off."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "two")
    old = copy_of(rec)
    known = [(b"STATUS?\r\n", b"READY\r\n", 3), (make_req(345), make_rep(345, 9), 2)]
    new = [(b"WEIGHT?\r\n", b"W=1 g\r\n", 4), (BINARY, BINARY_REPLY, 5)]
    with serve(cli_exe, rec, transport, device) as server:
        assert server.ready["ask"] == device.uri, server.ready
        client = new_client(server)
        for request, reply, exchange in (known[0], new[0], known[1], new[1]):
            ask(client, request, reply)
            if (request, reply, exchange) in new:
                expect_source(server, request, "device", answered=True, added=True, exchange=exchange)
            else:
                expect_source(server, request, "recording", exchange=exchange)
        for request, reply, exchange in new:  # the same client, too, has the recorded reply now
            ask(client, request, reply)
            expect_source(server, request, "recording", exchange=exchange)
        client.close()
        rc, results, summary = server.finish()
    assert rc == 0 and summary["ok"] is True and summary["from_device"] == summary["added_exchanges"] == 2, (rc, summary)
    assert len(results) == 1 and results[0]["from_device"] == results[0]["added_exchanges"] == 2 and results[0]["requests"] == 6, results
    assert device.asked == [b"WEIGHT?\r\n", BINARY] and device.connections == (0 if device.datagrams else 1), (device.asked, device.connections)
    assert added(cli_exe, old, rec) == [4, 5]
    device.switch_off()

    learned = rec.read_bytes()
    with serve(cli_exe, rec, transport, device) as server:
        for _ in range(2):
            client = new_client(server)
            for request, reply, exchange in [*new, *known]:
                ask(client, request, reply)
                expect_source(server, request, "recording", exchange=exchange)
            client.close()
            if transport != "udp":
                assert server.next_line()["ok"] is True
        rc, _, summary = server.finish()
    assert rc == 0 and summary["from_device"] == summary["added_exchanges"] == 0 and rec.read_bytes() == learned, (rc, summary)


def test_many_at_once(cli_exe: str, tmp: Path, transport: str) -> None:
    """Known and new requests that were sent together get their replies in that order, and each new one is an exchange."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "many")
    old = copy_of(rec)
    requests = [b"A\r\n", b"B\r\n", b"ID?\r\n", b"C\r\n", b"STATUS?\r\n"]
    replies = b"ECHO A\r\nECHO B\r\nSCALE-7 SN=0042\r\nECHO C\r\nREADY\r\n"
    with serve(cli_exe, rec, transport, device) as server:
        for source_of_new in ("device", "recording"):
            client = new_client(server)
            ask(client, b"".join(requests), replies)
            for request in requests:
                expect_source(server, request, source_of_new if request in (b"A\r\n", b"B\r\n", b"C\r\n") else "recording")
            client.close()
            assert server.next_line()["requests"] == len(requests)
        rc, _, summary = server.finish()
    assert rc == 0 and summary["added_exchanges"] == 3 and device.asked == [b"A\r\n", b"B\r\n", b"C\r\n"], (rc, summary, device.asked)
    assert added(cli_exe, old, rec) == [4, 5, 6]
    device.switch_off()


def test_in_pieces(cli_exe: str, tmp: Path, transport: str) -> None:
    """A request in single bytes is one request, and a reply with pauses is one reply."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "pieces")
    old = copy_of(rec)
    with serve(cli_exe, rec, transport, device) as server:
        client = new_client(server)
        for byte in b"SLOW?":
            assert client.ask(bytes([byte]), 0) == []
            time.sleep(0.02)
        ask(client, b"\r\n", b"".join(SLOW_REPLY))
        expect_source(server, b"SLOW?\r\n", "device", answered=True, added=True, exchange=4)
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["added_exchanges"] == 1 and device.asked == [b"SLOW?\r\n"], (rc, summary, device.asked)
    assert added(cli_exe, old, rec) == [4]
    if transport != "udp":  # where each of them is a reply of its own
        reply = json.loads(rec.read_text(encoding="utf-8").splitlines()[-2])
        assert sum(size for size, _ in reply["pieces"]) == len(b"".join(SLOW_REPLY)) and reply["pieces"][-1][1] > 10_000, reply
    device.switch_off()


def test_silent_device(cli_exe: str, tmp: Path, transport: str) -> None:
    """Nothing is added without a reply, and the session goes on."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "silent")
    before = rec.read_bytes()
    with serve(cli_exe, rec, transport, device, timeout_ms=1500) as server:
        client = new_client(server)
        assert client.ask(b"MUTE\r\n", 1, wait_s=0.2) == []
        said = expect_source(server, b"MUTE\r\n", "device", answered=False, added=False)
        assert "1500 ms" in said["reason"], said
        ask(client, b"ID?\r\n", b"SCALE-7 SN=0042\r\n")
        expect_source(server, b"ID?\r\n", "recording", exchange=1)
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["from_device"] == summary["added_exchanges"] == 0 and rec.read_bytes() == before, (rc, summary)
    device.switch_off()


def test_silent_before_another(cli_exe: str, tmp: Path, transport: str) -> None:
    """A request without a reply that another new one follows is recorded with it, as `record` does."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "chain")
    old = copy_of(rec)
    with serve(cli_exe, rec, transport, device) as server:
        client = new_client(server)
        ask(client, b"MUTE\r\nD\r\n", b"ECHO D\r\n")
        expect_source(server, b"MUTE\r\n", "device", answered=False, added=False)
        expect_source(server, b"D\r\n", "device", answered=True, added=True, exchange=4)
        client.close()
        assert server.next_line()["added_exchanges"] == 1
        client = new_client(server)
        ask(client, b"MUTE\r\nD\r\nMUTE\r\nID?\r\n", b"ECHO D\r\nSCALE-7 SN=0042\r\n")
        for request in (b"MUTE\r\n", b"D\r\n", b"MUTE\r\n", b"ID?\r\n"):
            expect_source(server, request, "recording")
        client.close()
        rc, _, _ = server.finish()
    assert rc == 0 and added(cli_exe, old, rec) == [4] and device.asked == [b"MUTE\r\n", b"D\r\n"], (rc, device.asked)
    device.switch_off()


def test_too_many_silent(cli_exe: str, tmp: Path) -> None:
    """What was asked before a reply is not kept without end. Such a reply is passed on, and the next one is added again."""
    device = Device("tcp")
    rec = record(cli_exe, tmp, "tcp", device, "mute")
    old = copy_of(rec)
    with serve(cli_exe, rec, "tcp", device, timeout_ms=60_000) as server:
        client = new_client(server)
        for mute, learned in ((65, False), (64, True)):  # each waits for 0.3 seconds
            reply = b"ECHO D\r\n"
            assert b"".join(client.ask(b"MUTE\r\n" * mute + b"D\r\n", len(reply), wait_s=60)) == reply
            for _ in range(mute):
                expect_source(server, b"MUTE\r\n", "device", answered=False, added=False)
            said = expect_source(server, b"D\r\n", "device", answered=True, added=learned)
            assert learned or "too many" in said["reason"], said
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["from_device"] == 2 and summary["added_exchanges"] == 1 and added(cli_exe, old, rec) == [4], (rc, summary)
    device.switch_off()


def test_long_request(cli_exe: str, tmp: Path) -> None:
    """A request that does not end goes to the device in parts of 1 MiB. In the recording it is one exchange."""
    device = Device("tcp")
    rec = record(cli_exe, tmp, "tcp", device, "long")
    old = copy_of(rec)
    request, reply = b"x" * 2_500_000 + b"\r\n", b"GOT 2500002\r\n"
    for source in ("device", "recording"):
        with serve(cli_exe, rec, "tcp", device, timeout_ms=60_000) as server:
            client = new_client(server)
            client.sock.sendall(request[:-2])
            assert b"".join(client.ask(request[-2:], len(reply), wait_s=60)) == reply
            said = [server.next_line()]
            while not said[-1].get("added", True):
                said.append(server.next_line())
            client.close()
            rc, _, summary = server.finish()
        sizes = [part["request_bytes"] for part in said]
        assert all(part["source"] == source for part in said) and sum(sizes) == len(request), (source, said)
        assert (len(said) >= 3 and max(sizes) < 1_100_000) if source == "device" else len(said) == 1, (source, said)
        assert rc == 0 and summary["added_exchanges"] == int(source == "device") and said[-1]["exchange"] == 4, (rc, summary, said)
    assert added(cli_exe, old, rec) == [4] and device.asked == [request]
    device.switch_off()


def test_silent_datagram_before_another(cli_exe: str, tmp: Path) -> None:
    """The same over UDP, where each request is an exchange. What another client sends does not follow such a request."""
    device = Device("udp")
    rec = record(cli_exe, tmp, "udp", device, "chain")
    old = copy_of(rec)
    with serve(cli_exe, rec, "udp", device) as server:
        client, other = new_client(server), new_client(server)
        for known in (False, True):
            client.sock.send(b"MUTE\r\n")
            ask(client, b"D\r\n", b"ECHO D\r\n")
            for request, answered, exchange in ((b"MUTE\r\n", False, 4), (b"D\r\n", True, 5)):
                if known:
                    expect_source(server, request, "recording", exchange=exchange)
                else:
                    expect_source(server, request, "device", answered=answered, added=answered)
        client.sock.send(b"\x05")
        ask(other, b"E\r\n", b"ECHO E\r\n")
        expect_source(server, b"\x05", "device", answered=False, added=False)
        expect_source(server, b"E\r\n", "device", answered=True, added=True, exchange=6)
        rc, _, summary = server.finish()
        client.close()
        other.close()
    assert rc == 0 and summary["from_device"] == 2 and summary["added_exchanges"] == 3 and added(cli_exe, old, rec) == [4, 5, 6], (rc, summary)
    assert device.asked == [b"MUTE\r\n", b"D\r\n", b"\x05", b"E\r\n"], device.asked
    device.switch_off()


def test_ended_after_the_reply(cli_exe: str, tmp: Path, transport: str) -> None:
    """The end of the loop right after a reply does not lose it."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "end")
    old = copy_of(rec)
    with serve(cli_exe, rec, transport, device) as server:
        client = new_client(server)
        ask(client, b"WEIGHT?\r\n", b"W=1 g\r\n")
        rc, _, summary = server.finish()
        client.close()
    assert rc == 0 and summary["added_exchanges"] == 1 and added(cli_exe, old, rec) == [4], (rc, summary)
    device.switch_off()


def test_device_that_goes_on(cli_exe: str, tmp: Path, transport: str) -> None:
    """A reply that does not end reaches the program and is not added. The next request does not get the rest of it."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "talk")
    before = rec.read_bytes()
    with serve(cli_exe, rec, transport, device, timeout_ms=1500) as server:
        client = new_client(server)
        got = b"".join(client.ask(b"TALK\r\nID?\r\n", 100_000, wait_s=1.0))
        assert got.startswith(b"tick\r\n" * 5) and got.replace(b"tick\r\n", b"") == b"SCALE-7 SN=0042\r\n", got
        assert got.endswith(b"0042\r\n"), got
        said = expect_source(server, b"TALK\r\n", "device", answered=False, added=False)
        assert "still sending" in said["reason"], said
        expect_source(server, b"ID?\r\n", "recording", exchange=1)
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["added_exchanges"] == 0 and rec.read_bytes() == before, (rc, summary)
    device.switch_off()


def test_ended_during_a_reply(cli_exe: str, tmp: Path, transport: str) -> None:
    """Ctrl+C does not wait for a device that never stops talking, and what it has said so far is not added."""
    device = Device(transport)
    rec = record(cli_exe, tmp, transport, device, "ended")
    before = rec.read_bytes()
    with serve(cli_exe, rec, transport, device) as server:
        client = new_client(server)
        assert b"".join(client.ask(b"TALK\r\n", 6, wait_s=WAIT_S)).startswith(b"tick\r\n")
        server.press_ctrl_c()
        said = expect_source(server, b"TALK\r\n", "device", answered=False, added=False)
        assert "still sending" in said["reason"], said
        rc, _, summary = server.finish()
        client.close()
    assert rc == 0 and summary["added_exchanges"] == 0 and rec.read_bytes() == before, (rc, summary)
    device.switch_off()


def test_udp_replies(cli_exe: str, tmp: Path) -> None:
    """Each datagram of a reply is one in the recording, too. Another client is not lost while the device answers."""
    device = Device("udp")
    rec = record(cli_exe, tmp, "udp", device, "datagrams")
    old = copy_of(rec)
    with serve(cli_exe, rec, "udp", device) as server:
        client, other = new_client(server), new_client(server)
        client.sock.send(b"SLOW?\r\n")
        ask(other, b"STATUS?\r\n", b"READY\r\n")
        for _ in range(2):
            client.sock.settimeout(WAIT_S)
            assert [client.sock.recv(4096) for _ in SLOW_REPLY] == SLOW_REPLY
            client.sock.send(b"SLOW?\r\n")
        client.sock.settimeout(WAIT_S)
        assert [client.sock.recv(4096) for _ in SLOW_REPLY] == SLOW_REPLY
        rc, _, summary = server.finish()
        client.close()
        other.close()
    assert rc == 0 and summary["from_device"] == summary["added_exchanges"] == 1 and device.asked == [b"SLOW?\r\n"], (rc, summary, device.asked)
    assert added(cli_exe, old, rec) == [4]
    device.switch_off()


def test_connection(cli_exe: str, tmp: Path) -> None:
    """A device that greets, and closes the connection after each reply. The greeting is in no reply."""
    device = Device("tcp", greeting=b"HELLO\r\n", closes=True)
    rec = tmp / "ask-greeting.jsonl"
    write_messages(rec, [("rx", b"HELLO\r\n", 0.0), ("tx", b"ID?\r\n", 0.1), ("rx", b"SCALE-7\r\n", 0.2)])
    with serve(cli_exe, rec, "tcp", device, "--accept-other-device") as server:
        client = new_client(server)
        ask(client, b"", b"HELLO\r\n")
        for n, name in enumerate((b"A", b"B", b"C"), start=3):
            ask(client, name + b"\r\n", b"ECHO " + name + b"\r\n")
            expect_source(server, name + b"\r\n", "device", answered=True, added=True, exchange=n)
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["added_exchanges"] == 3 and device.connections == 3, (rc, summary, device.connections)
    device.switch_off()

    device = Device("tcp")  # this one does not greet
    with serve(cli_exe, rec, "tcp", device, "--accept-other-device", timeout_ms=1500) as server:
        client = new_client(server)
        ask(client, b"", b"HELLO\r\n")
        ask(client, b"D\r\n", b"ECHO D\r\n")
        expect_source(server, b"D\r\n", "device", answered=True, added=True, exchange=6)
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["added_exchanges"] == 1, (rc, summary)
    device.switch_off()


def test_request_without_reply_at_the_end(cli_exe: str, tmp: Path) -> None:
    """What is added does not become the reply to the last request of the recording."""
    device = Device("tcp")
    rec = tmp / "ask-end.jsonl"
    write_messages(rec, [("tx", b"ID?\r\n", 0.0), ("rx", b"SCALE-7\r\n", 0.1), ("tx", b"BYE", 0.2)])
    old = copy_of(rec)
    for source_of_new in ("device", "recording"):
        with serve(cli_exe, rec, "tcp", device, "--accept-other-device") as server:
            client = new_client(server)
            ask(client, b"WEIGHT?\r\n", b"W=1 g\r\n")
            ask(client, b"ID?\r\n", b"SCALE-7\r\n")
            assert client.ask(b"BYE", 0) == []
            leave(client)
            for request in (b"WEIGHT?\r\n", b"ID?\r\n", b"BYE"):
                expect_source(server, request, source_of_new if request == b"WEIGHT?\r\n" else "recording")
            rc, _, summary = server.finish()
        assert rc == 0 and summary["unused_requests"] == [], (rc, summary)
    assert added(cli_exe, old, rec) == [2] and device.asked == [b"WEIGHT?\r\n"], device.asked
    device.switch_off()


def test_credentials(cli_exe: str, tmp: Path) -> None:
    device = Device("tcp")
    rec = record(cli_exe, tmp, "tcp", device, "secret")
    old = copy_of(rec)
    logins = [b"LOGIN password=letmein\r\n"], [b"PA", b"SS letmein\r\n"]  # the second with a pause in between
    for options, is_added in ((), False), (("--keep-credentials",), True):
        with serve(cli_exe, rec, "tcp", device, *options) as server:
            client = new_client(server)
            for shown, (*parts, last) in zip((b"LOGIN password=[REDACTED]\r\n", b"[REDACTED]"), logins):
                for part in parts:
                    assert client.ask(part, 0) == []
                    time.sleep(1)
                ask(client, last, b"ECHO " + b"".join([*parts, last]))
                for part in parts:
                    expect_source(server, part, "device", answered=False, added=False)
                redacted = None if is_added else True
                expect_source(server, last if is_added else shown, "device", answered=True, added=is_added, redacted=redacted)
            client.close()
            rc, _, summary = server.finish()
        assert rc == 0 and summary["from_device"] == 2 and summary["added_exchanges"] == 2 * int(is_added), (rc, summary)
        assert (b"letmein".hex().encode() in rec.read_bytes()) == is_added
    assert added(cli_exe, old, rec) == [4, 5]
    device.switch_off()
    for options in (), ("--keep-credentials",):
        with serve(cli_exe, rec, "tcp", device, *options) as server:
            client = new_client(server)
            client.ask(b"LOGIN password=hunter2\r\n", 0)
            said = server.next_line()
            assert said["ok"] is False and said["ask_error"] and (b"hunter2".hex() in said["actual_hex"]) == bool(options), said
            assert ("hunter2" in said["error"]) == bool(options), said
            assert said["mismatch_exchange"] == 4 and (b"letmein".hex() in said["expected_hex"]) == bool(options), said
            assert ("letmein" in said["error"]) == bool(options) and said.get("redacted", False) != bool(options), said
            client.close()
            _, _, summary = server.finish()
            unused = {u["exchange"]: u for u in summary["unused_requests"]}
            assert (b"letmein".hex() in unused[4]["request_hex"]) == bool(options) and unused[4].get("redacted", False) != bool(options), summary


def test_not_this_device(cli_exe: str, tmp: Path) -> None:
    """Nothing reaches a device that the recording does not name, unless that was asked for."""
    recorded, other = Device("tcp"), Device("tcp")
    rec = record(cli_exe, tmp, "tcp", recorded, "other")
    before = rec.read_bytes()

    def refused(*options: str) -> dict:
        r = run_cli(cli_exe, ["--json", "serve", str(rec), "--tcp", "127.0.0.1:0", *options], timeout=30)
        said = parse_ndjson_lines(r.stdout, expected_count=1)[0]
        assert r.returncode == 2 and said["ok"] is False and "event" not in said, (options, r.returncode, said)
        return said

    assert refused("--any-order", "--ask", other.uri)["error_code"] == "OTHER_DEVICE"
    refused("--ask", recorded.uri)
    refused("--any-order", "--accept-other-device")
    refused("--any-order", "--ask", recorded.uri, "--fault", "byte_corruption")
    refused("--any-order", "--ask", recorded.uri.replace("tcp:", "udp:"), "--accept-other-device")
    assert other.connections == recorded.connections == 0 and rec.read_bytes() == before
    with serve(cli_exe, rec, "tcp", other, "--accept-other-device") as server:
        client = new_client(server)
        ask(client, b"WEIGHT?\r\n", b"W=1 g\r\n")
        client.close()
        rc, _, _ = server.finish()
    assert rc == 0 and other.asked == [b"WEIGHT?\r\n"] and recorded.connections == 0, (rc, other.asked)
    recorded.switch_off()
    other.switch_off()


def test_unreachable(cli_exe: str, tmp: Path) -> None:
    """Without the device, a new request is what it is without --ask. The next client is served."""
    device = Device("tcp")
    rec = record(cli_exe, tmp, "tcp", device, "off")
    before = rec.read_bytes()
    device.switch_off()
    with serve(cli_exe, rec, "tcp", device) as server:
        client = new_client(server)
        client.ask(b"STATUS!\r\n", 0)
        wrong = server.next_line()
        assert wrong["ok"] is False and wrong["mismatch_exchange"] == 3 and wrong["mismatch_byte_offset"] == 6 and wrong["ask_error"], wrong
        client.close()
        client = new_client(server)
        ask(client, b"STATUS?\r\n", b"READY\r\n")
        client.close()
        rc, _, summary = server.finish()
    assert rc == 3 and summary["clients"] == 2 and summary["clients_complete"] == 1 and rec.read_bytes() == before, (rc, summary)


def test_changed_meanwhile(cli_exe: str, tmp: Path) -> None:
    """What another program wrote into the recording is not lost. The program has its reply all the same."""
    device = Device("tcp")
    rec = record(cli_exe, tmp, "tcp", device, "changed")
    with serve(cli_exe, rec, "tcp", device) as server:
        ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "1", "--direction", "rx", "--after", "SN=", "--kind", "digits", "--length", "4")
        changed = rec.read_bytes()
        client = new_client(server)
        ask(client, b"WEIGHT?\r\n", b"W=1 g\r\n")
        expect_source(server, b"WEIGHT?\r\n", "device", answered=True, added=False)
        failed = server.next_line()
        assert failed["ok"] is False and "changed" in failed["error"], failed
        client.close()
        rc, _, _ = server.finish()
    assert rc == 1 and rec.read_bytes() == changed, rc
    device.switch_off()


def test_two_programs_at_once(cli_exe: str, tmp: Path) -> None:
    """One of them adds its exchange, and the other one says that it could not. Its program has its reply all the same."""
    devices = [Device("tcp"), Device("tcp")]
    for n in range(4):
        rec = tmp / f"ask-at-once-{n}.jsonl"
        write_verified_pairs_recording(rec, [(b"PICTURE?\r\n", b"x" * (1 << 20) + b"\r\n")], target_uri=devices[0].uri)
        with serve(cli_exe, rec, "tcp", devices[0]) as one, serve(cli_exe, rec, "tcp", devices[1], "--accept-other-device") as other:
            servers = [one, other]
            clients = [new_client(server) for server in servers]
            requests = [b"NEW %d\r\n" % (10 * n + i) for i in range(2)]
            for client, request in zip(clients, requests):
                ask(client, request, b"ECHO " + request)
            for client in clients:
                client.close()  # both replies count as complete 0.3 seconds later
            said = [expect_source(server, request, "device", answered=True) for server, request in zip(servers, requests)]
            assert sorted(s["added"] for s in said) == [False, True], said
            late = 0 if said[1]["added"] else 1
            assert "changed" in said[late]["reason"], said
            failed = servers[late].next_line()
            assert failed["ok"] is False and "changed" in failed["error"], failed
            codes = [server.finish()[0] for server in servers]
            assert codes[late] == 1 and codes[1 - late] == 0, codes
        entries = ok_json(cli_exe, "recording", "show", str(rec))["entries"]
        assert len(entries) == 4 and requests[1 - late].hex() in json.dumps(entries).lower(), (n, len(entries))
        assert not Path(f"{rec}.lock").exists()
    for device in devices:
        device.switch_off()


def test_counter(cli_exe: str, tmp: Path, transport: str) -> None:
    """A request that the device answered counts like one that the recording answers."""
    device = Device(transport)
    rec = tmp / f"ask-counter-{transport}.jsonl"
    write_verified_pairs_recording(rec, [(b"JOBS?\r\n", b"JOBS=00\r\n")], target_uri=device.uri)
    ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "1", "--direction", "rx", "--after", "JOBS=", "--kind", "digits",
            "--length", "2", "--count-from", "0")
    with serve(cli_exe, rec, transport, device) as server:
        client = new_client(server)
        for source, jobs in (("device", b"JOBS=01\r\n"), ("recording", b"JOBS=03\r\n")):
            ask(client, b"NEW\r\n", b"ECHO NEW\r\n")
            expect_source(server, b"NEW\r\n", source)
            ask(client, b"JOBS?\r\n", jobs)
            expect_source(server, b"JOBS?\r\n", "recording")
        client.close()
        rc, _, summary = server.finish()
    assert rc == 0 and summary["added_exchanges"] == 1, (rc, summary)
    device.switch_off()


def test_killed(cli_exe: str, tmp: Path) -> None:
    """Killed at any moment around the write, the old recording is there or the new one."""
    device = Device("tcp")
    rec = tmp / "ask-killed.jsonl"
    write_verified_pairs_recording(rec, [(b"REQUEST %d\r\n" % n, b"REPLY %d\r\n" % n) for n in range(3000)], target_uri=device.uri)
    rng = random.Random(14)
    kept = 0
    entries = 6000
    for n in range(KILLS):
        before = rec.read_bytes()
        with serve(cli_exe, rec, "tcp", device) as server:
            client = new_client(server)
            ask(client, b"NEW %d\r\n" % n, b"ECHO NEW %d\r\n" % n)
            client.close()  # 0.3 seconds later the reply counts as complete
            time.sleep(0.28 + rng.random() * 0.2)
            server.proc.kill()
            server.proc.wait(timeout=10)
        if rec.read_bytes() == before:
            continue
        kept += 1
        entries += 2
        said = ok_json(cli_exe, "recording", "show", str(rec))
        assert len(said["entries"]) == entries, (n, len(said["entries"]))
    with serve(cli_exe, rec, "tcp", device) as server:
        rc, _, _ = server.finish()
    assert rc == 0, rc
    print(f"  killed {KILLS} times around the write: {kept} times the new recording was there, {KILLS - kept} times the old one")
    device.switch_off()


def verify_ask_device(cli_exe: str, tmp: Path) -> list[str]:
    transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
    test_not_this_device(cli_exe, tmp)
    test_unreachable(cli_exe, tmp)
    test_changed_meanwhile(cli_exe, tmp)
    test_two_programs_at_once(cli_exe, tmp)
    test_credentials(cli_exe, tmp)
    test_connection(cli_exe, tmp)
    test_request_without_reply_at_the_end(cli_exe, tmp)
    test_udp_replies(cli_exe, tmp)
    test_silent_datagram_before_another(cli_exe, tmp)
    test_too_many_silent(cli_exe, tmp)
    test_long_request(cli_exe, tmp)
    test_killed(cli_exe, tmp)
    for transport in transports:
        test_two_new_requests(cli_exe, tmp, transport)
        test_counter(cli_exe, tmp, transport)
        test_silent_device(cli_exe, tmp, transport)
        test_ended_after_the_reply(cli_exe, tmp, transport)
        test_ended_during_a_reply(cli_exe, tmp, transport)
        if transport != "udp":
            test_many_at_once(cli_exe, tmp, transport)
            test_in_pieces(cli_exe, tmp, transport)
            test_silent_before_another(cli_exe, tmp, transport)
            test_device_that_goes_on(cli_exe, tmp, transport)
    return transports


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: test_cli_ask_device.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="pl_cli_ask_device_") as td:
        transports = verify_ask_device(str(Path(sys.argv[1]).resolve()), Path(td))
    print(f"CLI_ASK_DEVICE_OK transports={','.join(transports)} kills={KILLS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
