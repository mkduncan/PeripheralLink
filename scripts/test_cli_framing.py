#!/usr/bin/env python3
"""
Verify the replies of devices that do not speak in lines: `send --hex` and `receive` with --reply-length, --reply-until,
--reply-frame and --reply-length-at, and the same in a profile. The devices are plain Python sockets.

1. All 256 byte values come back from an echo.
2. 1,000 replies of each kind that arrive in random pieces are told apart without loss, each within 20 ms of its last byte.
3. A pause does not end such a reply; one that stays incomplete is an error that shows what has come.
4. Wrong values, and what is no frame, are refused.
"""
from __future__ import annotations

import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPLIES = 1000
LIMIT_S = 0.020
# Where a machine with other work now and then stops a process for longer than that.
REPLIES_THAT_MAY_BE_LATE = REPLIES // 50
# repeat_tests.py takes the processors away for longer than the limits of this test. It counts then what is lost, not what is late.
UNDER_LOAD = "PL_TEST_UNDER_LOAD" in os.environ
EVERY_BYTE = bytes(range(256))


class Device:
    """One connection at a time, served by `talk(connection)`."""

    def __init__(self, talk) -> None:
        self._server = socket.create_server(("127.0.0.1", 0))
        self.uri = f"tcp:127.0.0.1:{self._server.getsockname()[1]}"
        self._talk = talk
        self.errors: list[Exception] = []
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            try:
                connection, _ = self._server.accept()
            except OSError:
                return
            with connection:
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                try:
                    self._talk(connection)
                except (ConnectionError, TimeoutError):
                    pass
                except Exception as error:  # noqa: BLE001
                    self.errors.append(error)

    def __enter__(self) -> Device:
        return self

    def __exit__(self, *_exception: object) -> None:
        try:
            self._server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._server.close()
        assert not self.errors, self.errors


def slip(content: bytes) -> bytes:
    return b"\xc0" + content.replace(b"\xdb", b"\xdb\xdd").replace(b"\xc0", b"\xdb\xdc") + b"\xc0"


def cobs(content: bytes) -> bytes:
    out = b""
    for part in (content + b"\0").split(b"\0")[:-1]:
        while len(part) > 253:
            out, part = out + b"\xff" + part[:254], part[254:]
        out += bytes([len(part) + 1]) + part
    return out + b"\0"


# The option, its value, what a device sends for a content, and whether the content is shown or all that was sent.
KINDS = [
    ("--reply-length", "48", lambda c: c[:48].ljust(48, b"\x55"), False),
    ("--reply-until", "0D0A", lambda c: c.replace(b"\n", b"\r") + b"\r\n", False),
    ("--reply-frame", "slip", slip, True),
    ("--reply-frame", "cobs", cobs, True),
    ("--reply-length-at", "1:2:be", lambda c: b"\x02" + len(c).to_bytes(2, "big") + c, False),
    ("--reply-length-at", "2:2:le:-4", lambda c: b"\xaa\x55" + (len(c) + 4).to_bytes(2, "little") + c, False),
]


def run(pl_cli: str, *args: str, timeout: float = 60) -> tuple[int, dict, str]:
    r = subprocess.run([pl_cli, "--json", *args], capture_output=True, encoding="utf-8", timeout=timeout)
    return r.returncode, json.loads(r.stdout) if r.stdout.strip() else {}, r.stderr


def echo(connection: socket.socket) -> None:
    while data := connection.recv(65536):
        connection.sendall(data)


def test_every_byte_comes_back(pl_cli: str, folder: Path) -> None:
    with Device(echo) as device:
        code, out, _ = run(pl_cli, "send", device.uri, EVERY_BYTE.hex(" "), "--hex", "--reply-length", "256")
        assert code == 0 and bytes.fromhex(out["reply_hex"]) == EVERY_BYTE and out["termination"] == "complete", (code, out)
        # Without an end, a pause ends the reply, and nothing is taken out of it.
        code, out, _ = run(pl_cli, "send", device.uri, "02 41 0D", "--hex")
        assert code == 0 and out["reply_hex"] == "02410d" and out["termination"] == "idle_gap", (code, out)
        plain = subprocess.run([pl_cli, "send", device.uri, "02410D", "--hex"], capture_output=True, text=True, timeout=60)
        assert plain.returncode == 0 and plain.stdout == "02 41 0D\n", plain
        # Each kind through `send`, and the same from a profile.
        for option, value, wire, gives_content in KINDS:
            sent = wire(EVERY_BYTE)
            wanted = EVERY_BYTE if gives_content else sent
            code, out, _ = run(pl_cli, "send", device.uri, sent.hex(), "--hex", option, value)
            assert code == 0 and bytes.fromhex(out["reply_hex"]) == wanted, (option, value, code, out)
            profile = folder / "profile.json"
            profile.write_text(json.dumps({"schema_version": 1, "profile_id": "framed", "name": "Framed", "session": {option[2:].replace("-", "_"): value}}), encoding="utf-8")
            code, out, _ = run(pl_cli, "--profile-file", str(profile), "send", device.uri, sent.hex(), "--hex")
            assert code == 0 and bytes.fromhex(out["reply_hex"]) == wanted, (option, value, code, out)
    with Device(lambda connection: (connection.sendall(b"A" + bytes([0, 255])), connection.recv(1))) as device:
        plain = subprocess.run([pl_cli, "receive", device.uri, "--hex"], capture_output=True, text=True, timeout=60)
        assert plain.returncode == 0 and plain.stdout == "41 00 FF" + chr(10), plain
    print("[test_cli_framing] FRAMING_ECHO_OK bytes=256 kinds=length,until,slip,cobs,length_at from=option,profile")


def test_replies_in_pieces(pl_cli: str, option: str, value: str, wire, gives_content: bool) -> None:
    rng = random.Random(0xF4A3)
    contents = [EVERY_BYTE, b"\0" * 5, b"a" * 254, b"a" * 255] + [
        bytes(rng.choice((0x00, 0xC0, 0xDB, 0x0D, 0x0A)) if rng.random() < 0.2 else rng.randrange(256) for _ in range(rng.randrange(1, 300)))
        for _ in range(REPLIES - 4)]
    wires = [wire(c) for c in contents]
    ended_at: list[float] = []

    def talk(connection: socket.socket) -> None:
        """The pieces do not care where a reply ends."""
        ends, total = [], 0
        for w in wires:
            total += len(w)
            ends.append(total)
        stream, at = b"".join(wires), 0
        while at < len(stream):
            piece = stream[at: at + rng.choice((1, 2, 7, 40, 200, 900))]
            now = time.perf_counter()
            connection.sendall(piece)
            at += len(piece)
            while len(ended_at) < len(ends) and ends[len(ended_at)] <= at:
                ended_at.append(now)
            time.sleep(rng.choice((0, 0, 0.001, 0.003)))
        connection.recv(1)

    with Device(talk) as device:
        with subprocess.Popen([pl_cli, "--json", "receive", device.uri, "--count", str(REPLIES), "--timeout", "120000", option, value],
                              stdout=subprocess.PIPE) as process:
            shown_at, shown = [], []
            for line in process.stdout:
                shown_at.append(time.perf_counter())
                shown.append(json.loads(line))
        assert process.returncode == 0, (process.returncode, shown[-1:])
    end = shown.pop()
    assert end["ok"] and end["event"] == "done" and end["count"] == REPLIES, end
    got = [bytes.fromhex(line["reply_hex"]) for line in shown]
    assert got == (contents if gives_content else wires), f"{option} {value}: other replies came out than went in"
    delays = sorted(shown - ended for shown, ended in zip(shown_at, ended_at))
    late = sum(delay > LIMIT_S for delay in delays)
    figures = f"median_ms={delays[REPLIES // 2] * 1000:.1f} longest_ms={delays[-1] * 1000:.1f} later_than_20ms={late}"
    assert UNDER_LOAD or late <= REPLIES_THAT_MAY_BE_LATE, figures
    print(f"[test_cli_framing] FRAMING_PIECES_OK {option[2:]}={value} replies={REPLIES} bytes={sum(map(len, wires))} {figures}")


def test_pauses_and_errors(pl_cli: str) -> None:
    def in_two(pause_s: float, first: bytes, rest: bytes):
        def talk(connection: socket.socket) -> None:
            connection.recv(100)
            connection.sendall(first)
            time.sleep(pause_s)
            connection.sendall(rest)
            connection.recv(1)
        return talk

    with Device(in_two(0.7, b"\x02\x00\x04ab", b"cd")) as device:
        code, out, _ = run(pl_cli, "send", device.uri, "05", "--hex", "--reply-length-at", "1:2:be")
        assert code == 0 and out["reply_hex"] == b"\x02\x00\x04abcd".hex() and out["elapsed_ms"] >= 600, (code, out)
        code, out, _ = run(pl_cli, "--timeout", "400", "send", device.uri, "05", "--hex", "--reply-length-at", "1:2:be")
        # Nobody knows whether the device has carried the command out.
        assert code == 1 and out["error_code"] == "DELIVERY_INDETERMINATE" and "0200046162" in out["error"] and 390 <= out["elapsed_ms"] < 5000, (code, out)
    with Device(in_two(0, b"\xc0a\xdbb", b"\xc0")) as device:
        code, out, _ = run(pl_cli, "send", device.uri, "05", "--hex", "--reply-frame", "slip")
        assert code == 1 and out["error_code"] == "PROTOCOL" and "61DB62" in out["error"], (code, out)
    with Device(lambda connection: connection.recv(100)) as device:  # which closes the connection
        code, out, _ = run(pl_cli, "send", device.uri, "05", "--hex", "--reply-length", "3")
        assert code == 1 and out["error_code"] == "DELIVERY_INDETERMINATE", (code, out)
    printer = "sim-tcp:192.0.2.10:9100"
    for args, message in (
        (("send", printer, "0", "--hex"), "hexadecimal"),
        (("send", printer, "41", "--hex", "--reply-length", "none"), "--reply-length takes"),
        (("send", printer, "41", "--hex", "--reply-until", "0"), "--reply-until takes"),
        (("send", printer, "41", "--hex", "--reply-frame", "hdlc"), "--reply-frame takes slip or cobs"),
        (("send", printer, "41", "--hex", "--reply-length-at", "1:2"), "--reply-length-at takes"),
        (("send", printer, "41", "--hex", "--reply-length", "4", "--reply-frame", "slip"), "only one"),
    ):
        code, out, _ = run(pl_cli, *args)
        assert code == 2 and message in out["error"], (args, code, out)
    # A command in text, and a reply that ends where the option says.
    code, out, _ = run(pl_cli, "send", printer, "@ID?", "--reply-until", "0D0A")
    assert code == 0 and bytes.fromhex(out["reply_hex"]).startswith(b"PL-REF-LP1") and out["termination"] == "complete", (code, out)
    print("[test_cli_framing] FRAMING_ERRORS_OK pause=ignored incomplete=DELIVERY_INDETERMINATE no_frame=PROTOCOL")


def verify_framing(pl_cli: str) -> None:
    with tempfile.TemporaryDirectory(prefix="pl-framing-") as td:
        test_every_byte_comes_back(pl_cli, Path(td))
    for kind in KINDS:
        test_replies_in_pieces(pl_cli, *kind)
    test_pauses_and_errors(pl_cli)
    print("[test_cli_framing] FRAMING_ALL_OK")


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: test_cli_framing.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    verify_framing(str(Path(sys.argv[1]).resolve()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
