#!/usr/bin/env python3
"""
Independent Python client verification for `pl-cli serve <recording> --any-order`.

Over TCP, UDP, and (POSIX) a terminal: 200 clients send 30 requests each from a recording of eight exchanges, in random
order, and every reply is the one that a model of the device in this script gives. Requests cut into single bytes, requests
that begin like a longer one, requests that are not in the recording, clients that stay quiet or leave, faults, what the
device sends unasked, and what comes just before the end.

Usage: test_cli_any_order.py <path-to-pl-cli>
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_cli_growing import make_rep, make_req, ok_json
from test_cli_serve import FaultClient, LoopServer, parse_ndjson_lines, run_with_faults, write_verified_pairs_recording

WAIT_S = 15.0  # for what comes at once unless something is wrong
CLIENTS = 200
REQUESTS_EACH = 30

LIST_REPLY = [b"1 bolts\r\n2 nuts\r\n", b"3 washers\r\nEND\r\n"]
EXCHANGES = [
    (b"ID?\r\n", b"SCALE-7 SN=0042\r\n"),
    (make_req(1), make_rep(1, 9)),
    (b"STATUS?\r\n", b"BUSY\r\n"),
    (b"LIST?\r\n", LIST_REPLY),
    (b"STATUS?\r\n", b"READY\r\n"),
    (b"MODE 1\r\n", []),
    (b"MODE?\r\n", b"MODE=1\r\n"),
    (b"\x02\x00\xff\x03", b"\x06"),
]


class Device:
    """What the recorded device answers one client."""

    def __init__(self) -> None:
        self.asked_status = False

    def reply_to(self, request: bytes) -> bytes:
        if seq := re.match(rb"JOB\? SEQ=(\d+)", request):
            return make_rep(int(seq[1]), 9)
        if request == b"STATUS?\r\n":
            reply = b"READY\r\n" if self.asked_status else b"BUSY\r\n"
            self.asked_status = True
            return reply
        reply = dict(EXCHANGES)[request]
        return reply if isinstance(reply, bytes) else b"".join(reply)


def a_request(rng: random.Random) -> bytes:
    request = rng.choice(EXCHANGES)[0]
    return make_req(rng.randrange(10 ** rng.randrange(1, 5))) if request.startswith(b"JOB?") else request


def record_device(cli_exe: str, tmp: Path, transport: str) -> Path:
    rec = tmp / f"any-{transport}.jsonl"
    write_verified_pairs_recording(rec, EXCHANGES, target_uri=f"{'udp' if transport == 'udp' else 'tcp'}:127.0.0.1:9100")
    crc = ["--exchange", "2", "--after", "C=", "--length", "4", "--kind", "checksum", "--algorithm", "crc16", "--encoding", "hex_upper",
           "--cover-offset", "0"]
    seq = ["--exchange", "2", "--after", "SEQ=", "--kind", "digits", "--max-length", "4"]
    for rule in (["--direction", "tx", *seq], ["--direction", "tx", *crc],
                 ["--direction", "rx", *seq, "--from-request", "9"], ["--direction", "rx", *crc]):
        ok_json(cli_exe, "recording", "allow", str(rec), *rule)
    return rec


def write_messages(path: Path, messages: list[tuple]) -> None:
    """A recording of (`tx` or `rx`, bytes, time in seconds), and for a reply with pauses its pieces."""
    lines = [{"record_type": "pl_session_header", "format_version": 1, "target_uri": "tcp:127.0.0.1:9100", "profile_id": "any-order-test",
              "sim_seed": 0, "sdk_version": "0.15.0"}]
    payloads = hashlib.sha256()
    for seq, (side, payload, at_s, *pieces) in enumerate(messages, start=1):
        lines.append({"seq": seq, "timestamp_ns": int(at_s * 1e9), "correlation_id": "any", "device_id": "any", "transport": "tcp:127.0.0.1:9100",
                      "direction": int(side == "rx"), "summary": side, "payload_hex": payload.hex(), "redacted": False, **({"pieces": pieces[0]} if pieces else {})})
        payloads.update(struct.pack(">BI", int(side == "rx"), len(payload)) + payload)
    body = "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines).encode()
    footer = {"record_type": "pl_session_footer", "entry_count": len(messages), "entries_sha256": hashlib.sha256(body).hexdigest(),
              "payload_sha256": payloads.hexdigest()}
    path.write_bytes(body + json.dumps(footer, separators=(",", ":")).encode() + b"\n")


def new_client(server: LoopServer) -> FaultClient:
    client = FaultClient(server.ready)
    send_at_once(client)
    return client


def send_at_once(client: FaultClient) -> None:
    if client.transport == "tcp":
        client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def leave(client: FaultClient) -> None:
    """Closes a client whose last request may have no reply, once the device has it (see check_what_a_closed_terminal_keeps)."""
    if client.transport == "pty":
        import termios

        termios.tcdrain(client.fd)
    client.close()


def ask(client: FaultClient, request: bytes, reply: bytes) -> None:
    got = b"".join(client.ask(request, len(reply), wait_s=WAIT_S))
    assert got == reply, (client.transport, request, got, reply, client.ended)


def test_random_order(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = record_device(cli_exe, tmp, transport)
    rng = random.Random(14)
    together = 8 if transport == "udp" else 1  # over UDP clients can take turns
    with LoopServer(cli_exe, rec, transport, "--any-order", "--until-stdin-ends", timeout_ms=60_000) as server:
        assert server.ready["any_order"] is True, server.ready
        results = []
        senders = []  # over UDP, a later client with the same port would be the same client
        for _ in range(CLIENTS // together):
            group = [(new_client(server), Device()) for _ in range(together)]
            turns = [who for who in group for _ in range(REQUESTS_EACH)]
            rng.shuffle(turns)
            for client, device in turns:
                request = a_request(rng)
                ask(client, request, device.reply_to(request))
            if transport == "udp":
                senders += group
                continue
            for client, _ in group:
                leave(client)
            results.append(server.next_line())
        rc, rest, summary = server.finish()
        for client, _ in senders:
            client.close()
    results = sorted(results + rest, key=lambda result: result["client"])
    assert rc == 0 and summary["ok"] is True and summary["clients"] == CLIENTS == len(results), (rc, summary, len(results))
    assert summary["unused_requests"] == [], summary
    for n, result in enumerate(results, start=1):
        assert result["ok"] is True and result["any_order"] is True and result["client"] == n, result
        assert result["requests"] == REQUESTS_EACH, result


def test_unused_requests(cli_exe: str, tmp: Path, transport: str) -> None:
    """A client need not ask everything. What it has not asked is said, for it and for all together."""
    rec = record_device(cli_exe, tmp, transport)
    with LoopServer(cli_exe, rec, transport, "--any-order", "--until-stdin-ends", timeout_ms=60_000) as server:
        results = []
        for request in (b"MODE?\r\n", b"STATUS?\r\n"):
            client = new_client(server)
            ask(client, request, Device().reply_to(request))
            client.close()
            if transport != "udp":  # whoever opens a terminal before the device has seen it closed is the same client
                results.append(server.next_line())
        rc, rest, summary = server.finish()
    assert rc == 0, summary
    first, second, both = ([u["exchange"] for u in r["unused_requests"]] for r in (*results, *rest, summary))
    # Over a stream, MODE 1 and MODE? are in one exchange, because nothing came between them.
    assert (first, second, both) == (([1, 2, 3, 4, 6, 8], [1, 2, 4, 6, 7, 8], [1, 2, 4, 6, 8]) if transport == "udp" else
                                     ([1, 2, 3, 4, 6, 7], [1, 2, 4, 6, 6, 7], [1, 2, 4, 6, 7])), (transport, first, second, both)
    assert bytes.fromhex(summary["unused_requests"][0]["request_hex"]) == b"ID?\r\n", summary


def test_single_bytes(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = record_device(cli_exe, tmp, transport)

    def session(client: FaultClient) -> None:
        device = Device()
        for request in (make_req(4711), b"STATUS?\r\n", b"\x02\x00\xff\x03", b"STATUS?\r\n"):
            for i in range(len(request) - 1):
                client.ask(request[i:i + 1], 0)
                time.sleep(0.002)
            ask(client, request[-1:], device.reply_to(request))

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], session)
    assert rc == 0 and result["requests"] == 4, (rc, result)


def test_longer_and_shorter(cli_exe: str, tmp: Path, transport: str) -> None:
    """One request is the beginning of another one, and one without a field is meant before one with a field."""
    rec = tmp / f"longer-{transport}.jsonl"
    write_verified_pairs_recording(rec, [(b"R", b"short\n"), (b"RESET", b"long\n"), (b"GET 5\n", b"five\n"), (b"GET 7\n", b"any\n")])
    ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "4", "--direction", "tx", "--offset", "4", "--length", "1", "--kind", "digits")

    def session(client: FaultClient) -> None:
        for request, reply in ((b"RESET", b"long\n"), (b"R", b"short\n"), (b"GET 5\n", b"five\n"), (b"GET 6\n", b"any\n"), (b"R", b"short\n")):
            ask(client, request, reply)
        if transport != "udp":
            ask(client, b"GET 5\nRR", b"five\nshort\nshort\n")

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], session, timeout_ms=3000)
    assert rc == 0 and result["requests"] == (5 if transport == "udp" else 8), (rc, result)
    if transport == "udp":
        return

    def in_parts(client: FaultClient) -> None:
        nonlocal began, sent, got
        send_at_once(client)
        began = time.monotonic()
        client.ask(b"R", 0)
        client.ask(b"ES", 0)
        client.ask(b"ET", 0)
        sent = time.monotonic()
        got = b"".join(client.ask(b"", 5, wait_s=WAIT_S))

    in_time = 0
    for _ in range(60):
        began, sent, got = 0.0, 0.0, b""
        rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], in_parts, timeout_ms=3000)
        if sent - began > 0.1:  # a third of what `serve` waits: this computer is too busy to say
            continue
        assert rc == 0 and got == b"long\n" and result["requests"] == 1, (rc, got, sent - began, result)
        in_time += 1
        if in_time == 20:
            break
    assert in_time > 0, "no request was sent within 0.1 s"


def test_ambiguous(cli_exe: str, tmp: Path) -> None:
    """Two requests that both fit one message are refused, before a port opens."""
    rec = tmp / "ambiguous.jsonl"
    write_verified_pairs_recording(rec, [(b"ID?\n", b"x\n"), (b"GET A1\n", b"one\n"), (b"GET B2\n", b"two\n")])
    for exchange, offset in ((2, 4), (3, 5)):
        ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", str(exchange), "--direction", "tx", "--offset", str(offset), "--length", "1",
                "--kind", "any")
    r = subprocess.run([cli_exe, "--json", "serve", str(rec), "--tcp", "127.0.0.1:0", "--any-order"], capture_output=True, text=True, timeout=30)
    said = parse_ndjson_lines(r.stdout, expected_count=1)[0]
    assert r.returncode == 3 and said["ok"] is False, (r.returncode, said)
    # Both fit GET B1.
    assert said["ambiguous_exchanges"] == [2, 3] and "exchange 2" in said["error"] and "exchange 3" in said["error"], said
    in_order = subprocess.run([cli_exe, "--json", "--timeout", "200", "serve", str(rec), "--tcp", "127.0.0.1:0"], capture_output=True, text=True, timeout=30)
    assert parse_ndjson_lines(in_order.stdout)[0]["event"] == "ready", in_order.stdout

    # Of values, whole ones have to be the same.
    for of_the_second, both_fit in (("AB,BA", False), ("AB,BB", True), ("AB,BA,CC,AA", True)):
        write_verified_pairs_recording(rec, [(b"SET AA\n", b"one\n"), (b"SET AB\n", b"two\n")])
        for exchange, values in ((1, "AA,BB"), (2, of_the_second)):
            ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", str(exchange), "--direction", "tx", "--offset", "4", "--length", "2",
                    "--kind", "values", "--values", values)
        r = subprocess.run([cli_exe, "--json", "--timeout", "200", "serve", str(rec), "--tcp", "127.0.0.1:0", "--any-order"], capture_output=True, text=True, timeout=30)
        said = parse_ndjson_lines(r.stdout)[0]
        assert (said.get("ambiguous_exchanges") == [1, 2]) == both_fit and (said.get("event") == "ready") != both_fit, (of_the_second, said)

    # A checksum over bytes that do not change has one value: both of these are 03 for AB, and 83 is the sum.
    for of_the_second, both_fit in (("sum", False), ("xor", True)):
        write_verified_pairs_recording(rec, [(b"AB03", b"one"), (b"AB83" if of_the_second == "sum" else b"AB03", b"two")])
        for exchange, algorithm in ((1, "xor"), (2, of_the_second)):
            ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", str(exchange), "--direction", "tx", "--offset", "2", "--length", "2",
                    "--kind", "checksum", "--algorithm", algorithm, "--encoding", "hex_upper", "--cover-offset", "0", "--cover-length", "2")
        if both_fit:  # the same request twice otherwise
            ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "2", "--direction", "tx", "--offset", "0", "--length", "1", "--kind", "any")
        r = subprocess.run([cli_exe, "--json", "--timeout", "200", "serve", str(rec), "--tcp", "127.0.0.1:0", "--any-order"], capture_output=True, text=True, timeout=30)
        said = parse_ndjson_lines(r.stdout)[0]
        assert said.get("event") == "ready", (of_the_second, said)

    # Of fields that grow, the lengths have to be possible in both. The numbers are offset, length, shortest and longest.
    for first, second, both_fit in (
        ((b"X1!\n", [(1, 1, 1, 2, "digits")]), (b"X123!\n", [(1, 3, 3, 4, "digits")]), False),
        ((b"X1!\n", [(1, 1, 1, 3, "digits")]), (b"X123!\n", [(1, 3, 3, 4, "digits")]), True),
        ((b"X1,22!\n", [(1, 1, 1, 2, "digits")]), (b"X1,222!\n", [(3, 3, 3, 4, "digits")]), False),
        ((b"X1,22!\n", [(1, 1, 1, 2, "digits")]), (b"X1,222!\n", [(3, 3, 2, 4, "digits")]), True),
        # X1a,11! is the longest of the first, and has four bytes after the 1.
        ((b"X1,1!\n", [(1, 1, 1, 2, "any"), (3, 1, 1, 2, "digits")]), (b"X1abcde!\n", [(2, 5, 4, 6, "any")]), True),
        ((b"X1,1!\n", [(1, 1, 1, 2, "any"), (3, 1, 1, 2, "digits")]), (b"X1abcde!\n", [(2, 5, 5, 6, "any")]), False),
    ):
        write_verified_pairs_recording(rec, [(first[0], b"one\n"), (second[0], b"two\n")])
        for exchange, (_, rules) in enumerate((first, second), 1):
            for offset, length, shortest, longest, kind in rules:
                ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", str(exchange), "--direction", "tx", "--offset", str(offset),
                        "--length", str(length), "--min-length", str(shortest), "--max-length", str(longest), "--kind", kind)
        r = subprocess.run([cli_exe, "--json", "--timeout", "200", "serve", str(rec), "--tcp", "127.0.0.1:0", "--any-order"], capture_output=True, text=True, timeout=30)
        said = parse_ndjson_lines(r.stdout)[0]
        assert (said.get("ambiguous_exchanges") == [1, 2]) == both_fit and (said.get("event") == "ready") != both_fit, (first, second, said)


def test_values_written_differently(cli_exe: str, tmp: Path) -> None:
    """The order and the notation of the values make no other request of it: its second answer follows the first one."""
    rec = tmp / "values.jsonl"
    for values in (["--values", "BB,AA"], ["--values", "BB,AA,BB"], ["--values-hex", "4242,4141"]):
        write_verified_pairs_recording(rec, [(b"SET AA\n", b"one\n"), (b"SET BB\n", b"two\n")])
        for exchange, of_it in ((1, ["--values", "AA,BB"]), (2, values)):
            ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", str(exchange), "--direction", "tx", "--offset", "4", "--length", "2",
                    "--kind", "values", *of_it)
        with LoopServer(cli_exe, rec, "tcp", "--any-order", "--until-stdin-ends") as server:
            client = new_client(server)
            ask(client, b"SET BB\n", b"one\n")
            ask(client, b"SET BB\n", b"two\n")
            client.close()


def test_unknown_request(cli_exe: str, tmp: Path, transport: str) -> None:
    """The session ends and names the most similar exchange. The next client, and over UDP every other one, is served as before."""
    rec = record_device(cli_exe, tmp, transport)
    with LoopServer(cli_exe, rec, transport, "--any-order", "--until-stdin-ends", timeout_ms=60_000) as server:
        other = new_client(server) if transport == "udp" else None
        if other:
            ask(other, b"STATUS?\r\n", b"BUSY\r\n")
        client = new_client(server)
        ask(client, b"ID?\r\n", b"SCALE-7 SN=0042\r\n")
        client.ask(b"STATUS!\r\n", 0)
        wrong = server.next_line()
        assert wrong["ok"] is False and wrong["any_order"] is True and wrong["client"] == (2 if other else 1), wrong
        assert wrong["mismatch_exchange"] == 3 and wrong["mismatch_byte_offset"] == 6, wrong
        assert bytes.fromhex(wrong["actual_hex"]) == b"STATUS!\r\n" and bytes.fromhex(wrong["expected_hex"]) == b"STATUS?\r\n", wrong
        if other:
            client.sock.settimeout(0.2)
            try:
                raise AssertionError(f"a request that is not in the recording was answered: {client.sock.recv(4096)!r}")
            except TimeoutError:
                pass
            ask(client, b"STATUS?\r\n", b"BUSY\r\n")  # its next session
            ask(other, b"STATUS?\r\n", b"READY\r\n")
            other.close()
        client.close()
        if not other:
            client = new_client(server)
            ask(client, b"STATUS?\r\n", b"BUSY\r\n")
            client.close()
        rc, results, summary = server.finish()
    assert rc == 3 and summary["ok"] is False and all(r["ok"] for r in results), (rc, results, summary)
    assert summary["clients"] == (3 if other else 2) and len(results) == summary["clients"] - 1, (results, summary)


def test_quiet_client(cli_exe: str, tmp: Path, transport: str) -> None:
    """--timeout is for each wait, and one that ends between two requests is no error."""
    rec = record_device(cli_exe, tmp, transport)

    def session(client: FaultClient) -> None:
        for _ in range(4):
            ask(client, b"MODE?\r\n", b"MODE=1\r\n")
            time.sleep(0.5)
        time.sleep(3.0)

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], session, timeout_ms=1500)
    assert rc == 0 and result["ok"] is True and result["timed_out"] is True and result["requests"] == 4, (rc, result)

    def in_part(client: FaultClient) -> None:
        client.ask(b"MODE", 0)
        time.sleep(1.5)

    if transport != "udp":
        rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], in_part, timeout_ms=500)
        assert rc == 3 and result["timed_out"] is True and "Incomplete request" in result["error"], (rc, result)

    where = ["--pty"] if transport == "pty" else [f"--{transport}", "127.0.0.1:0"]
    r = subprocess.run([cli_exe, "--json", "--timeout", "200", "serve", str(rec), *where, "--any-order"], capture_output=True, text=True, timeout=30)
    said = parse_ndjson_lines(r.stdout, expected_count=2)[1]
    assert r.returncode == 1 and said["timed_out"] is True, (r.returncode, said)


def test_quiet_beside_a_busy_one(cli_exe: str, tmp: Path) -> None:
    """Over UDP, a client that was quiet for --timeout begins again, also while another one never stops sending."""
    rec = record_device(cli_exe, tmp, "udp")
    with LoopServer(cli_exe, rec, "udp", "--any-order", "--until-stdin-ends", timeout_ms=1000) as server:
        quiet, busy = new_client(server), new_client(server)
        ask(quiet, b"STATUS?\r\n", b"BUSY\r\n")
        stop = threading.Event()

        def send_all_the_time() -> None:
            while not stop.is_set():
                try:
                    busy.sock.send(b"MODE?\r\n")
                except OSError:  # the system has no room for it just now
                    time.sleep(0.001)

        sender = threading.Thread(target=send_all_the_time)
        sender.start()
        try:
            time.sleep(3.0)
            reply = b""
            until = time.monotonic() + WAIT_S
            while not reply and time.monotonic() < until:  # the system may drop a datagram
                reply = b"".join(quiet.ask(b"STATUS?\r\n", 6, wait_s=0.5))
        finally:
            stop.set()
            sender.join()
        assert reply == b"BUSY\r\n", reply
        first = server.next_line()
        assert first["client"] == 1 and first["timed_out"] is True and first["requests"] == 1, first
        quiet.close()
        busy.close()


def test_requests_without_a_reply(cli_exe: str, tmp: Path, transport: str) -> None:
    """An answer recorded after two requests without a reply is for exactly these two, however many a client sends.
    A request that was sent again until its reply came is no such request for itself: later it gets the reply at once."""
    rec = tmp / f"no-reply-{transport}.jsonl"
    write_messages(rec, [("tx", b"END\n", 0.0), ("rx", b"free\n", 0.1), ("tx", b"HOLD\n", 1.0), ("tx", b"HOLD\n", 1.1), ("tx", b"END\n", 1.2),
                         ("rx", b"held\n", 1.3)])

    def session(client: FaultClient) -> None:
        for held, reply in ((100, b"free\n"), (0, b"free\n"), (2, b"held\n"), (0, b"free\n")):
            for _ in range(held):
                client.ask(b"HOLD\n", 0)
            ask(client, b"END\n", reply)

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], session, timeout_ms=3000)
    assert rc == 0 and result["requests"] == 102 + 4, (rc, result)

    write_messages(rec, [("tx", b"HI\n", 0.0), ("tx", b"HI\n", 1.0), ("tx", b"HI\n", 2.0), ("rx", b"here\n", 2.1)])

    def sent_again(client: FaultClient) -> None:
        for _ in range(2):
            client.ask(b"HI\n", 0)
        for _ in range(3):
            ask(client, b"HI\n", b"here\n")

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], sent_again, timeout_ms=3000)
    assert rc == 0 and result["requests"] == 5, (rc, result)


def test_unasked(cli_exe: str, tmp: Path, transport: str) -> None:
    """What the device sent more than a second after its reply comes once, after that reply; a greeting comes at the start."""
    rec = tmp / f"unasked-{transport}.jsonl"
    stream = transport == "tcp"
    write_messages(rec, [*([("rx", b"HELLO\n", 0.0)] if stream else []), ("tx", b"START\n", 1.0), ("rx", b"STARTED\n", 1.1), ("rx", b"DONE\n", 4.0),
                         ("tx", b"ID?\n", 5.0), ("rx", b"D1\n", 5.1)])

    def session(client: FaultClient) -> None:
        if stream:
            ask(client, b"", b"HELLO\n")
        for request, reply in ((b"ID?\n", b"D1\n"), (b"START\n", b"STARTED\nDONE\n"), (b"START\n", b"STARTED\n"), (b"ID?\n", b"D1\n")):
            ask(client, request, reply)

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order"], session, timeout_ms=3000)
    assert rc == 0 and result["requests"] == 4, (rc, result)


def test_faults(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = record_device(cli_exe, tmp, transport)

    def silent(client: FaultClient) -> None:
        for _ in range(2):
            assert client.ask(b"ID?\r\n", 1, wait_s=0.3) == []

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order", "--fault", "accept_never_reply"], silent, timeout_ms=2000)
    assert rc == 0 and [a["rule_id"] for a in result["fault_activations"]] == ["accept_never_reply"], (rc, result)

    def broken(client: FaultClient) -> None:
        got = b"".join(client.ask(b"ID?\r\n", 17, wait_s=WAIT_S))
        assert len(got) == 17 and got != EXCHANGES[0][1], got
        ask(client, b"ID?\r\n", b"SCALE-7 SN=0042\r\n")

    rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order", "--fault", "byte_corruption", "--max-activations", "1"], broken, timeout_ms=3000)
    assert rc == 0 and len(result["fault_activations"]) == 1, (rc, result)

    if transport == "udp":
        def lossy(client: FaultClient) -> None:
            assert client.ask(b"STATUS?\r\n", 1, wait_s=0.3) == []
            ask(client, b"STATUS?\r\n", b"BUSY\r\n")  # it has not had this one yet
            ask(client, b"STATUS?\r\n", b"READY\r\n")

        rc, result = run_with_faults(cli_exe, rec, transport, ["--any-order", "--fault", "packet_loss", "--max-activations", "1"], lossy, timeout_ms=3000)
        assert rc == 0 and result["requests"] == 3 and len(result["fault_activations"]) == 1, (rc, result)


def test_very_many_faults(cli_exe: str, tmp: Path, transport: str) -> None:
    """All faults of a client count, and the first 16,384 are listed."""
    rec = record_device(cli_exe, tmp, transport)
    times = 16_400
    with LoopServer(cli_exe, rec, transport, "--count", "1", "--any-order", "--fault", "byte_corruption", timeout_ms=3000) as server:
        client = FaultClient(server.ready)
        for _ in range(times):
            assert len(b"".join(client.ask(b"ID?\r\n", 17, wait_s=WAIT_S))) == 17
        client.close()
        rc, lines, summary = server.finish()
    assert rc == 0 and summary["faults_shown"] == times, (rc, summary)
    assert [(line["requests"], len(line["fault_activations"])) for line in lines] == [(times, 16_384)], (rc, len(lines))


def test_faults_after_a_greeting(cli_exe: str, tmp: Path) -> None:
    """--fault leaves the greeting as it is, and a counter counts it as it does without --any-order."""
    rec = tmp / "greeting.jsonl"
    write_messages(rec, [("rx", b"READY\n", 0.0), ("tx", b"JOBS?\n", 1.0), ("rx", b"JOBS=10\n", 1.1)])
    ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "2", "--direction", "rx", "--after", "JOBS=", "--length", "2", "--kind", "digits",
            "--count-from", "9")

    def counted(client: FaultClient) -> None:
        ask(client, b"", b"READY\n")
        ask(client, b"JOBS?\n", b"JOBS=10\n")

    for options in ([], ["--any-order"]):
        rc, result = run_with_faults(cli_exe, rec, "tcp", options, counted, timeout_ms=3000)
        assert rc == 0, (options, rc, result)

    def silent(client: FaultClient) -> None:
        ask(client, b"", b"READY\n")
        assert client.ask(b"JOBS?\n", 1, wait_s=0.3) == []

    rc, result = run_with_faults(cli_exe, rec, "tcp", ["--any-order", "--fault", "accept_never_reply"], silent, timeout_ms=2000)
    assert rc == 0 and [a["rule_id"] for a in result["fault_activations"]] == ["accept_never_reply"], (rc, result)


def test_just_before_the_end(cli_exe: str, tmp: Path, transport: str) -> None:
    """A test ends as soon as its program has sent something. That is judged, whether or not the device has read it before."""
    rec = record_device(cli_exe, tmp, transport)
    for last, wanted in ((b"MODE 1\r\n", 0), (b"MODE 2\r\n", 3)):
        for _ in range(15):
            with LoopServer(cli_exe, rec, transport, "--any-order", "--until-stdin-ends", timeout_ms=60_000) as server:
                client = new_client(server)
                client.ask(last, 0)
                rc, results, summary = server.finish()
                client.close()
            assert rc == wanted and len(results) == 1 == summary["clients"], (transport, last, rc, results, summary)


def test_more_senders(cli_exe: str, tmp: Path) -> None:
    """Over UDP, one client without --loop, and `--count` with it. The others are ignored and counted."""
    rec = record_device(cli_exe, tmp, "udp")
    for options, served in (([], 1), (["--loop", "--count", "2"], 2)):
        proc = subprocess.Popen([cli_exe, "--json", "--timeout", "3000", "serve", str(rec), "--udp", "127.0.0.1:0", "--any-order", *options],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = parse_ndjson_lines(proc.stdout.readline(), expected_count=1)[0]
            clients = [FaultClient(ready) for _ in range(served + 1)]
            for client in clients[:-1]:
                ask(client, b"ID?\r\n", b"SCALE-7 SN=0042\r\n")
            assert clients[-1].ask(b"ID?\r\n", 1, wait_s=0.3) == []
            rest, _ = proc.communicate(timeout=WAIT_S)
            for client in clients:
                client.close()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        lines = parse_ndjson_lines(rest)
        assert proc.returncode == 0 and len(lines) == served + bool(options), (proc.returncode, lines)
        assert lines[-1]["ignored_other_sender_datagrams"] == 1, lines


def test_ended_at_once(cli_exe: str, tmp: Path, transport: str) -> None:
    """Whoever has read that the device is ready may end it: it still says what it has seen."""
    rec = record_device(cli_exe, tmp, transport)
    for _ in range(20):
        with LoopServer(cli_exe, rec, transport, "--any-order") as server:
            server.press_ctrl_c()
            rc, results, summary = server.finish()
        assert rc == 0 and results == [] and summary["clients"] == 0, (transport, rc, results, summary)


def verify_any_order(cli_exe: str, tmp: Path) -> list[str]:
    transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
    test_ambiguous(cli_exe, tmp)
    test_values_written_differently(cli_exe, tmp)
    test_more_senders(cli_exe, tmp)
    test_quiet_beside_a_busy_one(cli_exe, tmp)
    for transport in transports:
        test_random_order(cli_exe, tmp, transport)
        test_unused_requests(cli_exe, tmp, transport)
        test_ended_at_once(cli_exe, tmp, transport)
        if transport != "udp":
            test_single_bytes(cli_exe, tmp, transport)
        test_requests_without_a_reply(cli_exe, tmp, transport)
        test_longer_and_shorter(cli_exe, tmp, transport)
        test_unknown_request(cli_exe, tmp, transport)
        test_quiet_client(cli_exe, tmp, transport)
        test_unasked(cli_exe, tmp, transport)
        test_faults(cli_exe, tmp, transport)
        if transport != "pty":
            test_very_many_faults(cli_exe, tmp, transport)
        if transport == "tcp":
            test_faults_after_a_greeting(cli_exe, tmp)
        test_just_before_the_end(cli_exe, tmp, transport)
    return transports


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: test_cli_any_order.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="pl_cli_any_order_") as td:
        transports = verify_any_order(str(Path(sys.argv[1]).resolve()), Path(td))
    print(f"CLI_ANY_ORDER_OK transports={','.join(transports)} clients={CLIENTS} requests={CLIENTS * REQUESTS_EACH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
