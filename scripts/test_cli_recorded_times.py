#!/usr/bin/env python3
"""
Independent Python client verification for `pl-cli serve <recording> --recorded-times [--speed <n>]`.

Over TCP, UDP, and (POSIX) a terminal: a reply that the device gave after 600 ms comes after 600 ms again, in order and with
--any-order; so do the pieces of a reply, and what the device sent unasked. --speed divides the times, --fault adds to
them, and they do not count for --timeout. What `record` and `record --proxy` write has the times of the device.

A reply that `record --proxy` or `terminal --record` has seen in three pieces comes in these pieces again, with the same
pauses, also when the recording has rules. With --old-cli, only this: a published release reads such a recording as one
without the pauses, or says what it does not know.

Usage: test_cli_recorded_times.py <path-to-pl-cli> [--old-cli <path>]
"""
from __future__ import annotations

import argparse
import json
import os
import select
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_cli_any_order import new_client, write_messages
from test_cli_growing import ok_json
from test_cli_record_proxy import Channel, Cli, Device, open_channel, port_args
from test_cli_serve import FaultClient, LoopServer

TRANSPORTS = ("tcp", "udp") if os.name == "nt" else ("tcp", "udp", "pty")
DELAY_MS = 600.0
CLIENTS = 10
REQUESTS_EACH = 20
WITHIN_MS = 30.0
# The clock of the test and that of the system's timers are read a moment apart.
EARLY_MS = 2.0
LIST = b"LIST?\r\n"
PIECES = [b"01 BOLTS\r\n", b"02 NUTS\r\n", b"03 WASHERS\r\n"]
PAUSE_S = 0.2
# repeat_tests.py takes the processors away for longer than the limits of this test. Nothing may be early then, but late.
UNDER_LOAD = "PL_TEST_UNDER_LOAD" in os.environ


def ask(client: FaultClient, request: bytes, size: int, wait_s: float = 20) -> list[tuple[float, bytes]]:
    """Sends the request. The pieces that then come, with the milliseconds since it was sent, until there are `size` bytes."""
    pieces: list[tuple[float, bytes]] = []
    began = time.perf_counter()
    if client.transport == "pty":
        if request:
            os.write(client.fd, request)
    elif request:
        client.sock.send(request)
    while sum(len(piece) for _, piece in pieces) < size:
        assert select.select([client.fd if client.transport == "pty" else client.sock], [], [], wait_s)[0], (request, pieces)
        piece = os.read(client.fd, 65536) if client.transport == "pty" else client.sock.recv(65536)
        pieces.append(((time.perf_counter() - began) * 1000, piece))
        assert piece, (request, pieces)
    return pieces


def check_time(got_ms: float, wanted_ms: float, what: object, late_ms: float = 500.0, early_ms: float = EARLY_MS) -> None:
    """A busy machine can hold any program up. How exact the times are is in the figures of the first test."""
    assert wanted_ms - early_ms <= got_ms < wanted_ms + late_ms * (4 if UNDER_LOAD else 1), (what, got_ms, wanted_ms)


def test_replies_at_their_time(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = tmp / f"times-{transport}.jsonl"
    messages = []
    for n in range(REQUESTS_EACH):
        messages += [("tx", b"Q%03d\r\n" % n, 1000 + 2.0 * n), ("rx", b"A%03d\r\n" % n, 1000 + 2.0 * n + DELAY_MS / 1000)]
    write_messages(rec, messages)

    def one_client(number: int) -> list[float]:
        options = ["--recorded-times", *(["--any-order"] if number % 2 else [])]
        # Without --any-order, --timeout limits all of them together.
        with Cli(cli_exe, "--timeout", "60000", "serve", str(rec), *port_args(transport), *options) as server:
            assert server.ready["recorded_times"] is True and server.ready["speed"] == 1, server.ready
            client = FaultClient(server.ready)
            took = []
            for n in range(REQUESTS_EACH):
                (ms, reply), = ask(client, b"Q%03d\r\n" % n, 6)
                assert reply == b"A%03d\r\n" % n, reply
                took.append(ms)
            client.close()
            rc, done = server.finish()
            assert rc == 0 and done["ok"] is True, (rc, done)
        return took

    with ThreadPoolExecutor(CLIENTS) as pool:
        took = sorted(ms for times in pool.map(one_client, range(CLIENTS)) for ms in times)
    within = sum(abs(ms - DELAY_MS) <= WITHIN_MS for ms in took)
    print(f"[test_cli_recorded_times] RECORDED_TIMES_OK transport={transport} recorded_ms={DELAY_MS:.0f} requests={len(took)} "
          f"within_30_ms={within} shortest_ms={took[0]:.1f} median_ms={statistics.median(took):.1f} longest_ms={took[-1]:.1f}")
    assert took[0] >= DELAY_MS - EARLY_MS, took
    assert UNDER_LOAD or (statistics.median(took) <= DELAY_MS + WITHIN_MS and within >= 0.9 * len(took)), took


def test_pieces_speed_and_faults(cli_exe: str, tmp: Path, transport: str) -> None:
    """A reply in two entries; two datagrams over UDP."""
    rec = tmp / f"pieces-{transport}.jsonl"
    write_messages(rec, [("tx", b"RUN\r\n", 50.0), ("rx", b"OK\r\n", 50.1), ("rx", b"DONE\r\n", 50.9)])
    for options, factor, more in (([], 1.0, 0.0), (["--speed", "4"], 0.25, 0.0), (["--speed", "0.5"], 2.0, 0.0),
                                  (["--fault", "delayed_completion", "--delay-ms", "300", "--max-activations", "1"], 1.0, 300.0)):
        for order in ([], ["--any-order"]):
            with Cli(cli_exe, "serve", str(rec), *port_args(transport), "--recorded-times", *options, *order) as server:
                client = FaultClient(server.ready)
                pieces = ask(client, b"RUN\r\n", 10)
                assert [piece for _, piece in pieces] == [b"OK\r\n", b"DONE\r\n"], (transport, options, pieces)
                check_time(pieces[0][0], 100 * factor + more, (transport, options, order))
                check_time(pieces[1][0], 900 * factor + more, (transport, options, order))
                client.close()
    # Without the option, all of it comes at once.
    with Cli(cli_exe, "serve", str(rec), *port_args(transport)) as server:
        client = FaultClient(server.ready)
        assert ask(client, b"RUN\r\n", 10)[-1][0] < 500 and "recorded_times" not in server.ready
        client.close()
    print(f"[test_cli_recorded_times] RECORDED_PIECES_OK transport={transport} speeds=1,4,0.5 fault=added")


def test_times_do_not_count(cli_exe: str, tmp: Path, transport: str) -> None:
    """Without --loop, --timeout limits the whole session, but not what the device takes."""
    rec = tmp / f"limit-{transport}.jsonl"
    write_messages(rec, [message for n in range(3) for message in (("tx", b"Q\r\n", 10.0 + n), ("rx", b"A\r\n", 10.7 + n))])
    with Cli(cli_exe, "--timeout", "1500", "serve", str(rec), *port_args(transport), "--recorded-times") as server:
        client = FaultClient(server.ready)
        for _ in range(3):
            (ms, _), = ask(client, b"Q\r\n", 3)
            check_time(ms, 700, transport)
        client.close()
        rc, done = server.finish()
    assert rc == 0 and done["exchanges_served"] == 3, (transport, rc, done)


def test_unasked(cli_exe: str, tmp: Path, transport: str) -> None:
    """With --any-order, what nobody asked for comes at its time, or before the answer to the next request."""
    rec = tmp / f"unasked-{transport}.jsonl"
    write_messages(rec, [("tx", b"GO\r\n", 5.0), ("rx", b"OK\r\n", 5.1), ("rx", b"EVENT\r\n", 8.1), ("tx", b"ID?\r\n", 9.0), ("rx", b"X1\r\n", 9.2)])
    with LoopServer(cli_exe, rec, transport, "--any-order", "--recorded-times", "--speed", "2", "--until-stdin-ends", timeout_ms=60_000) as server:
        def leave(client: FaultClient) -> None:
            """A terminal does not tell the device that a program has left if the next one opens it at once."""
            client.close()
            if transport == "pty":
                assert server.next_line()["ok"] is True

        client = new_client(server)
        assert ask(client, b"GO\r\n", 4)[0][1] == b"OK\r\n"
        (ms, event), = ask(client, b"", 7)
        assert event == b"EVENT\r\n", event
        check_time(ms, 1500 - 50, (transport, "waited for"))
        leave(client)
        impatient = new_client(server)
        assert ask(impatient, b"GO\r\n", 4)[0][1] == b"OK\r\n"
        pieces = ask(impatient, b"ID?\r\n", 11)
        assert b"".join(piece for _, piece in pieces) == b"EVENT\r\nX1\r\n", pieces
        check_time(pieces[-1][0], 100, (transport, "not waited for"))
        leave(impatient)
        leaves = new_client(server)
        assert ask(leaves, b"GO\r\n", 4)[0][1] == b"OK\r\n"
        leaves.close()  # before the event
        began = time.monotonic()
        rc, results, summary = server.finish()
        assert rc == 0 and summary["ok"] is True and summary["clients"] == 3, (transport, rc, results, summary)
        assert time.monotonic() - began < 5, "the end waits for what nobody asked for"
    print(f"[test_cli_recorded_times] RECORDED_UNASKED_OK transport={transport} waited_for=at_its_time asked_meanwhile=at_once")


def delays_in(rec: Path) -> list[float]:
    entries = [json.loads(line) for line in rec.read_text(encoding="utf-8").splitlines()[1:-1]]
    assert [entry["direction"] for entry in entries] == [0, 1] * (len(entries) // 2), entries
    return [(reply["timestamp_ns"] - request["timestamp_ns"]) / 1e6 for request, reply in zip(entries[::2], entries[1::2])]


def test_what_is_recorded(cli_exe: str, tmp: Path) -> None:
    """The time between the last byte of the request and the first one of the reply, and none of the pauses around them."""
    def answers_late(channel) -> None:
        while channel.sock.recv(100):
            time.sleep(0.3)
            for line in range(15):  # which take a third of a second
                channel.send(b"LINE %02d\r\n" % line)
                time.sleep(0.02)

    device = Device("tcp", session=answers_late)
    try:
        commands = tmp / "commands.txt"
        commands.write_text("LIST?\n", encoding="ascii")
        plain = tmp / "plain.jsonl"
        r = subprocess.run([cli_exe, "--json", "--commands", str(commands), "record", str(plain), device.uri], text=True, capture_output=True, timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        # `record` looks at the clock when the request has left. hold_processor.py can stop it between the two, for 25 ms.
        check_time(delays_in(plain)[0], 300, "record", late_ms=250, early_ms=EARLY_MS + (25 if UNDER_LOAD else 0))
    finally:
        device.close()

    def answers_a_line(channel) -> None:
        received = b""
        while data := channel.sock.recv(100):
            received += data
            if received.endswith(b"\r\n"):
                time.sleep(0.3)
                channel.send(b"A\r\n")

    device = Device("tcp", session=answers_a_line)
    try:
        proxied = tmp / "proxied.jsonl"
        with Cli(cli_exe, "record", str(proxied), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            channel = open_channel(proxy.ready)
            channel.send(b"SLOWLY ")
            time.sleep(0.5)
            channel.send(b"TYPED\r\n")
            assert channel.sock.recv(100) == b"A\r\n"
            channel.close()
            rc, done = proxy.finish()
        assert rc == 0, done
        check_time(delays_in(proxied)[0], 300, "record --proxy", late_ms=400)
    finally:
        device.close()
    print("[test_cli_recorded_times] RECORDED_DELAYS_OK record record_proxy")


def entries_of(rec: Path) -> list[dict]:
    return [json.loads(line) for line in rec.read_text(encoding="utf-8").splitlines()[1:-1]]


def record_a_list(cli_exe: str, tmp: Path, transport: str, writer: str) -> tuple[Path, list[float]]:
    """A device that looks up each line of its reply, as one of the two commands has seen it. And when it has sent them, in milliseconds after
    the request: on a busy machine it sleeps for longer than it wants to."""
    sent: list[float] = []

    def looks_up(channel: Channel) -> None:
        while channel.recv(100):
            asked = time.perf_counter()
            for number, piece in enumerate(PIECES):
                time.sleep(PAUSE_S if number else 0)
                sent.append((time.perf_counter() - asked) * 1000)
                channel.send(piece)

    rec = tmp / f"list-{writer}-{transport}.jsonl"
    device = Device(transport, session=looks_up)
    try:
        if writer == "terminal":
            r = subprocess.run([cli_exe, "--json", "--timeout", "1500", "terminal", device.uri, "--record", str(rec)], input=LIST, capture_output=True, timeout=60)
            assert r.returncode == 0 and r.stdout == b"".join(PIECES), (r.returncode, r.stdout, r.stderr)
        else:
            with Cli(cli_exe, "record", str(rec), device.uri, "--proxy", *port_args(transport)) as proxy:
                channel = open_channel(proxy.ready)
                channel.send(LIST)
                assert channel.recv_exact(len(b"".join(PIECES))) == b"".join(PIECES)
                channel.close()
                rc, done = proxy.finish()
            assert rc == 0, done
    finally:
        device.close()
    return rec, sent


def wanted_times(rec: Path) -> list[float]:
    """When each piece came in the recording, in milliseconds after the request."""
    request, reply = entries_of(rec)
    first = (reply["timestamp_ns"] - request["timestamp_ns"]) / 1e6
    assert [size for size, _ in reply["pieces"]] == [len(piece) for piece in PIECES], reply
    return [first + after_us / 1000 for _, after_us in reply["pieces"]]


def test_pauses_within_a_reply(cli_exe: str, tmp: Path, transport: str) -> None:
    for writer in ("terminal", "proxy"):
        rec, sent = record_a_list(cli_exe, tmp, transport, writer)
        wanted = wanted_times(rec)
        assert len(sent) == len(PIECES) and sent[2] >= 2 * PAUSE_S * 1000 - EARLY_MS, sent
        for ms, sent_ms in zip(wanted, sent):
            check_time(ms, sent_ms, (writer, wanted, sent), late_ms=250)
        for options, factor in ((["--recorded-times"], 1.0), (["--recorded-times", "--speed", "2"], 0.5)):
            with Cli(cli_exe, "serve", str(rec), *port_args(transport), *options) as server:
                client = FaultClient(server.ready)
                got = ask(client, LIST, len(b"".join(PIECES)))
                assert [piece for _, piece in got] == PIECES, (writer, got)
                for (ms, _), at in zip(got, wanted):
                    check_time(ms, at * factor, (transport, writer, options))
                client.close()
        with Cli(cli_exe, "serve", str(rec), *port_args(transport)) as server:  # without the option, all of it comes at once
            client = FaultClient(server.ready)
            (ms, _), = ask(client, LIST, len(b"".join(PIECES)))
            assert UNDER_LOAD or ms < PAUSE_S * 1000, (writer, ms)
            client.close()

    request, reply = entries_of(rec)
    twenty = tmp / f"list-twenty-{transport}.jsonl"
    write_messages(twenty, [message for n in range(REQUESTS_EACH) for message in
                            (("tx", LIST, 10.0 * n + 1), ("rx", b"".join(PIECES), 10.0 * n + 1 + wanted[0] / 1000, reply["pieces"]))])

    def one_client(number: int) -> list[list[tuple[float, bytes]]]:
        file, order = (rec, ["--any-order"]) if number % 2 else (twenty, [])
        # Without --any-order, --timeout limits all of them together.
        with Cli(cli_exe, "--timeout", "60000", "serve", str(file), *port_args(transport), "--recorded-times", *order) as server:
            client = FaultClient(server.ready)
            got = [ask(client, LIST, len(b"".join(PIECES))) for _ in range(REQUESTS_EACH)]
            client.close()
            rc, done = server.finish()
            assert rc == 0 and done["ok"] is True, (rc, done)
        return got

    with ThreadPoolExecutor(CLIENTS) as pool:
        replies = [reply for got in pool.map(one_client, range(CLIENTS)) for reply in got]
    in_three = [[ms for ms, _ in got] for got in replies if [piece for _, piece in got] == PIECES]
    off = sorted(max(abs(ms - at) for ms, at in zip(times, wanted)) for times in in_three)
    within = sum(worst <= WITHIN_MS for worst in off)
    print(f"[test_cli_recorded_times] RECORDED_PAUSES_OK transport={transport} recorded_ms={','.join(f'{at:.0f}' for at in wanted)} requests={len(replies)} "
          f"in_three_pieces={len(in_three)} each_within_30_ms={within} furthest_off_ms={off[-1]:.1f} median_off_ms={statistics.median(off):.1f}")
    for times in in_three:
        assert all(ms >= at - EARLY_MS for ms, at in zip(times, wanted)), (times, wanted)
    assert UNDER_LOAD or within >= 0.9 * len(replies), (within, off)


def add_rules(cli_exe: str, rec: Path) -> None:
    ok_json(cli_exe, "recording", "allow", str(rec), "--exchange", "1", "--direction", "rx", "--match", "02", "--kind", "digits")


def test_pauses_and_rules(cli_exe: str, tmp: Path) -> None:
    rec = tmp / "pauses-and-rules.jsonl"
    pieces = [[len(piece), 200_000 * number] for number, piece in enumerate(PIECES)]
    write_messages(rec, [("tx", LIST, 1.0), ("rx", b"".join(PIECES), 1.0, pieces)])
    add_rules(cli_exe, rec)
    shown = ok_json(cli_exe, "recording", "show", str(rec))
    assert shown["format_version"] == 2 and shown["entries"][1]["pieces"] == pieces and shown["entries"][0]["pieces"] == [], shown
    text = subprocess.run([cli_exe, "recording", "show", str(rec)], capture_output=True, text=True, timeout=30).stdout
    assert "3 pieces, after 0, 200 and 400 ms" in text, text
    with Cli(cli_exe, "serve", str(rec), "--tcp", "127.0.0.1:0", "--recorded-times") as server:
        client = FaultClient(server.ready)
        got = ask(client, LIST, len(b"".join(PIECES)))
        assert [piece for _, piece in got] == PIECES, got
        check_time(got[-1][0], 400, "with a rule")
        client.close()
    for wrong, why in (([[3, 0]], "bytes of the payload"), ([[10, 5], *pieces[1:]], "time 0"), ([*pieces[:2], [12, 100]], "after the one before it"),
                       ([*pieces, [1, 500_000]], "bytes of the payload"), ("x", "a list"), ([[30]], "[bytes, microseconds]")):
        write_messages(rec, [("tx", LIST, 1.0), ("rx", b"".join(PIECES), 1.0, wrong)])
        r = subprocess.run([cli_exe, "--json", "recording", "show", str(rec)], text=True, capture_output=True, timeout=30)
        assert r.returncode == 2 and why in json.loads(r.stdout)["error"], (wrong, r.returncode, r.stdout)
    print("[test_cli_recorded_times] RECORDED_PAUSES_AND_RULES_OK")


def test_an_older_release(cli_exe: str, old_cli: str, tmp: Path) -> None:
    rec, _ = record_a_list(cli_exe, tmp, "tcp", "proxy")
    assert len(wanted_times(rec)) == 3
    for options in ([], ["--any-order"]):
        with Cli(old_cli, "serve", str(rec), "--tcp", "127.0.0.1:0", *options) as server:
            client = FaultClient(server.ready)
            assert b"".join(piece for _, piece in ask(client, LIST, len(b"".join(PIECES)))) == b"".join(PIECES)
            client.close()
            rc, done = server.finish()
            assert rc == 0 and done["ok"] is True, (rc, done)
    assert bytes.fromhex(ok_json(old_cli, "recording", "show", str(rec))["entries"][1]["payload_hex"]) == b"".join(PIECES)
    add_rules(cli_exe, rec)
    for command in (["serve", str(rec), "--tcp", "127.0.0.1:0"], ["recording", "show", str(rec)]):
        r = subprocess.run([old_cli, "--json", *command], text=True, capture_output=True, timeout=30)
        said = json.loads(r.stdout)
        assert r.returncode != 0 and "Unknown field 'pieces'" in said["error"], (command, r.returncode, said)
    version = ok_json(old_cli, "doctor")["sdk_version"]
    print(f"[test_cli_recorded_times] PAUSES_IN_AN_OLDER_RELEASE_OK version={version} without_rules=read_as_before with_rules=refused error={said['error']!r}")


def test_errors(cli_exe: str, tmp: Path) -> None:
    rec = tmp / "errors.jsonl"
    # A recording can hold any time, such as none, one before the request, or one so late that the numbers end.
    write_messages(rec, [("tx", b"Q1\r\n", 0), ("rx", b"A1\r\n", 0), ("tx", b"Q2\r\n", 100), ("rx", b"A2\r\n", 50), ("tx", b"Q3\r\n", -9e9), ("rx", b"A3\r\n", 9e9)])
    for options, why in ((["--speed", "2"], "--speed needs --recorded-times"), (["--recorded-times", "--speed", "0"], "0.01 to 1000"),
                         (["--recorded-times", "--speed", "fast"], "0.01 to 1000"), (["--recorded-times", "--speed", "nan"], "0.01 to 1000")):
        r = subprocess.run([cli_exe, "--json", "serve", str(rec), "--tcp", "127.0.0.1:0", *options], text=True, capture_output=True, timeout=30)
        assert r.returncode == 2 and why in json.loads(r.stdout)["error"], (options, r.returncode, r.stdout)
    with LoopServer(cli_exe, rec, "tcp", "--recorded-times", timeout_ms=60_000) as server:
        client = FaultClient(server.ready)
        for n in (1, 2):
            (ms, reply), = ask(client, b"Q%d\r\n" % n, 4)
            assert reply == b"A%d\r\n" % n and ms < 500, (n, ms, reply)
        client.sock.send(b"Q3\r\n")
        assert not select.select([client.sock], [], [], 0.5)[0]
        server.press_ctrl_c()
        server.finish()  # within 15 seconds, and not in a day
        client.close()
    print("[test_cli_recorded_times] RECORDED_TIMES_ERRORS_OK")


def verify_recorded_times(cli_exe: str) -> None:
    with tempfile.TemporaryDirectory(prefix="pl_cli_times_") as td:
        for transport in TRANSPORTS:
            test_replies_at_their_time(cli_exe, Path(td), transport)
            test_pieces_speed_and_faults(cli_exe, Path(td), transport)
            test_times_do_not_count(cli_exe, Path(td), transport)
            test_unasked(cli_exe, Path(td), transport)
            if transport != "udp":  # where a reply in pieces is several replies
                test_pauses_within_a_reply(cli_exe, Path(td), transport)
        test_pauses_and_rules(cli_exe, Path(td))
        test_what_is_recorded(cli_exe, Path(td))
        test_errors(cli_exe, Path(td))
    print("[test_cli_recorded_times] RECORDED_TIMES_ALL_OK")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("cli")
    parser.add_argument("--old-cli")
    args = parser.parse_args()
    cli_exe = str(Path(args.cli).resolve())
    if args.old_cli:
        with tempfile.TemporaryDirectory(prefix="pl_cli_times_") as td:
            test_an_older_release(cli_exe, str(Path(args.old_cli).resolve()), Path(td))
    else:
        verify_recorded_times(cli_exe)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
