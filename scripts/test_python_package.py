#!/usr/bin/env python3
"""
Test the wheel of the Python package as a user gets it: outside any checkout, installed into a fresh virtual environment
with the commands of the README, and without a package index.

1. The README's Python example, taken out of the file and run as printed, talks to the simulated printer and to a TCP device.
2. In that environment (this file again, with --inside): every byte arrives unchanged; strings and bytes are kept apart;
   errors carry the SDK's codes, all of them; every call ends in time; devices are listed; a plugin is loaded (--plugin).
   A reply is read to its end wherever it is cut; a write goes on while a read waits; the settings and the lines of a
   serial port can be changed; datagrams stay whole. What a transport lacks is an error that names it.
3. A recorded device takes the place of a real one over every transport: a right program passes, and a wrong one fails with
   the exchange named. The README's test does the same with pytest, and leaves no process behind when it is interrupted.
   A recording of 8, 9, and 64 MiB in one direction is read, with less than four times its size in memory.
   A type checker accepts the examples of the README and of the guide for users of a serial package, whose program runs too.
4. With --heavy: a reply of 1 MiB arrives whole, and 10,000 opens and closes, of the simulated printer and of a TCP
   device each, leak neither memory nor handles. A planted leak of either kind is noticed.

Usage: test_python_package.py --wheel <file or folder> [--plugin <library>] [--heavy]
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

PRINTER = "sim-tcp:192.0.2.10:9100"
OPENS = 10_000
# What the process may grow by in 10,000 opens: less than 200 bytes each. One lost object of a device is more.
MOST_GROWTH = 2_000_000


# ---------------------------------------------------------------- inside the virtual environment

class TcpDevice:
    """Serves one client after another: `serve(connection)` for each."""

    def __init__(self, serve) -> None:
        self.server = socket.create_server(("127.0.0.1", 0), backlog=socket.SOMAXCONN)
        self.uri = f"tcp:127.0.0.1:{self.server.getsockname()[1]}"
        self.received = b""
        self._serve = serve
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            if self._stop.is_set():
                connection.close()
                return
            with connection:
                try:
                    self._serve(connection)
                except OSError:
                    pass

    def echo(self, connection: socket.socket) -> None:
        while data := connection.recv(65536):
            self.received += data
            connection.sendall(data)

    def __enter__(self) -> TcpDevice:
        return self

    def __exit__(self, *_exception: object) -> None:
        self._stop.set()
        try:
            with socket.create_connection(self.server.getsockname(), timeout=0.5):
                pass
        except OSError:
            pass
        try:
            self.server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._thread.join(timeout=5.0)
        self.server.close()


def echo_device() -> TcpDevice:
    device = TcpDevice(lambda connection: device.echo(connection))
    return device


def read_exactly(device, size: int) -> bytes:
    data = b""
    while len(data) < size:
        data += device.read(size - len(data), timeout=30)
    return data


def check_talks(pl) -> None:
    with pl.open(PRINTER) as printer:
        printer.write(b"@ID?\r\n")
        reply = printer.read()
        assert isinstance(reply, bytes) and reply.endswith(b"\r\n") and len(reply) > 4, reply
    every_byte = bytes(range(256)) * 8
    with echo_device() as echo, pl.open(echo.uri) as device:
        for data in (every_byte, bytearray(every_byte), memoryview(every_byte)):
            device.write(data)
            assert read_exactly(device, len(every_byte)) == every_byte
        device.write(b"abc")
        assert device.read(1) == b"a" and read_exactly(device, 2) == b"bc", "a short read lost what was left"


def expect_error(pl, code, action) -> None:
    try:
        result = action()
    except pl.Error as error:
        assert error.code == code and isinstance(error.code, pl.ErrorCode) and code.name in str(error), repr(error)
        return
    raise AssertionError(f"no {code!r}, but {result!r}")


def expect(kind: type[Exception], action) -> None:
    try:
        result = action()
    except kind as error:
        assert type(error) is kind, repr(error)
        return
    raise AssertionError(f"no {kind.__name__}, but {result!r}")


def check_errors(pl) -> None:
    code = pl.ErrorCode
    expect_error(pl, code.INVALID_ARG, lambda: pl.open("tcp:"))
    unused = socket.create_server(("127.0.0.1", 0))
    port = unused.getsockname()[1]
    unused.close()
    try:
        pl.open(f"tcp:127.0.0.1:{port}")
        raise AssertionError("nobody listens there")
    except pl.Error as error:
        assert error.code in (code.DISCONNECTED, code.IO, code.TIMEOUT) and str(port) in str(error), repr(error)
    expect_error(pl, code.NOT_FOUND, lambda: pl.load_plugin("no-such-plugin"))

    with TcpDevice(lambda connection: connection.recv(1)) as silent:
        device = pl.open(silent.uri)
        for timeout in (0, 0.3):  # 0 is no wait; for the library alone it means 5 seconds
            began = time.monotonic()
            expect_error(pl, code.TIMEOUT, lambda: device.read(timeout=timeout))
            took = time.monotonic() - began
            assert timeout - 0.016 <= took < timeout + 2, (timeout, took)
        device.close()
        device.close()  # twice does no harm
        expect_error(pl, code.NOT_OPEN, device.read)
        expect_error(pl, code.NOT_OPEN, lambda: device.write(b"x"))
    with TcpDevice(lambda connection: None) as leaves, pl.open(leaves.uri) as device:
        expect_error(pl, code.DISCONNECTED, device.read)
    assert pl.Error(-12345, "a plugin's own").code == -12345


def check_a_thread_gets_its_own_error(pl) -> None:
    with echo_device() as echo, pl.open(echo.uri) as device:
        wrong: list[str] = []

        def fail(action, code, text: str) -> None:
            for _ in range(300):
                try:
                    action()
                    wrong.append(f"no {code.name}")
                except pl.Error as error:
                    if error.code != code or text not in str(error):
                        wrong.append(repr(error))

        other = threading.Thread(target=fail, args=(lambda: device.set_speed(9600), pl.ErrorCode.UNSUPPORTED, "does not support set_line_settings"))
        other.start()
        fail(lambda: device.dtr, pl.ErrorCode.UNSUPPORTED, "does not support get_modem_lines")
        other.join(60)
        assert not wrong, (len(wrong), wrong[0])
    print("ERRORS_OF_THREADS_OK threads=2 failures=600", flush=True)


def check_a_timeout_covers_the_whole_call(pl) -> None:
    """Also if every try gets something done, or if the provider reports success and has done nothing."""
    stop_slow = threading.Event()

    def read_slowly(connection: socket.socket) -> None:
        while not stop_slow.is_set() and connection.recv(1 << 16):
            time.sleep(0.002)

    def times_out(action, timeout: float) -> str:
        began = time.monotonic()
        try:
            action()
        except pl.Error as error:
            took = time.monotonic() - began
            assert error.code == pl.ErrorCode.TIMEOUT and timeout - 0.016 <= took < timeout + 2, (repr(error), timeout, took)
            return str(error)
        return ""

    try:
        with TcpDevice(read_slowly) as reader, pl.open(reader.uri) as device:
            data = bytes(64 << 20)  # which this reader needs two seconds for
            # Windows can take one such write as a whole, and then the next one has to wait.
            message = next(filter(None, (times_out(lambda: device.write(data, timeout=0.2), 0.2) for _ in range(5))), "")
            written = re.search(rf"after (\d+) of {len(data)} bytes", message)
            assert written and int(written[1]) < len(data), message or "each write went on until all was written"

            calls = []

            def nothing_done(*_arguments: object) -> int:
                calls.append(time.monotonic())
                assert calls[-1] - calls[0] < 5, "it goes on for ever"
                return 0

            def one_byte_done(_handle, _data, _length, count, _milliseconds) -> int:
                count._obj.value = 1
                return nothing_done()

            with mock.patch.object(pl._lib, "pl_stream_write", one_byte_done):
                message = times_out(lambda: device.write(bytes(1 << 20), timeout=0.2), 0.2)
            assert re.search(rf"after [1-9]\d* of {1 << 20} bytes", message), message or "it wrote until all was written"

            for function, action in (("pl_stream_write", lambda timeout: device.write(b"abc", timeout)), ("pl_stream_read", lambda timeout: device.read(3, timeout))):
                for timeout in (0, 0.2):
                    calls.clear()
                    with mock.patch.object(pl._lib, function, nothing_done):
                        message = times_out(lambda: action(timeout), timeout)
                    assert calls and message, (function, timeout, len(calls))
                    assert function != "pl_stream_write" or "after 0 of 3 bytes" in message, message
            stop_slow.set()
    finally:
        stop_slow.set()


def check_strings_and_bytes_are_kept_apart(pl) -> None:
    with echo_device() as echo, pl.open(echo.uri) as device:
        for wrong in ("text", 5, None, ["a"]):
            expect(TypeError, lambda: device.write(wrong))
        device.write(b"")
        expect(ValueError, lambda: device.read(0))
        for wrong_time in (-1, 301, float("nan")):
            expect(ValueError, lambda: device.read(timeout=wrong_time))
        device.write(b"only this")
        assert read_exactly(device, 9) == b"only this" and echo.received == b"only this", echo.received
    for action in (pl.open, pl.load_plugin):
        expect(TypeError, lambda: action(b"tcp:127.0.0.1:1"))
        expect(ValueError, lambda: action("tcp:127.0.0.1:1\0"))


def check_lists_devices(pl) -> None:
    found = pl.discover()
    assert isinstance(found, list) and all(isinstance(entry, dict) for entry in found), found
    # The devices of the machine that runs this test are left alone.
    simulated = [f"{binding['scheme']}:{binding['locator']}" for entry in found for binding in entry["bindings"]
                 if binding["is_virtual"] and "stream" in binding["capabilities"]]
    assert PRINTER in simulated, found
    for address in simulated:
        pl.open(address).close()


def check_all_codes(pl, codes: str) -> None:
    ours = {code.name: int(code) for code in pl.ErrorCode}
    theirs = {name: int(value) for name, value in (pair.split("=") for pair in codes.split(","))}
    assert ours == theirs, f"the package and the SDK differ in {sorted(set(ours.items()) ^ set(theirs.items()))}"


def check_plugin(pl, plugin: str) -> None:
    uri = "rfc2217:127.0.0.1:1@9600,8N1,none"
    before, after = "", ""
    try:
        pl.open(uri)
    except pl.Error as error:
        before = str(error)
    pl.load_plugin(plugin)
    try:
        pl.open(uri, timeout=2)
    except pl.Error as error:
        after = str(error)
    assert "scheme" in before.lower() and after and "scheme" not in after.lower(), (before, after)


def check_reads_to_an_end(pl) -> None:
    """The end is found at every place where a reply can be cut in two, and what comes after it is kept."""
    data, end = b"", b""
    first_has_come = threading.Event()

    def in_two_pieces(connection: socket.socket) -> None:
        while cut := connection.recv(1):
            connection.sendall(data[: cut[0]])
            assert first_has_come.wait(30)
            connection.sendall(data[cut[0]:])

    cuts = 0
    with TcpDevice(in_two_pieces) as server, pl.open(server.uri) as device:
        receive = device._receive

        def tell_the_device(*arguments: object) -> bytes:
            piece = receive(*arguments)
            first_has_come.set()
            return piece

        device._receive = tell_the_device
        for data, end in ((b"one\r\r\ntwo\r\n", b"\r\n"), (b"aaab\xffaabtail", b"aab"), (b"\0\xff\0\0\xff\xffrest", b"\0\xff\xff"), (b"OK\n>", b"\n")):
            first = data[: data.index(end) + len(end)]
            for cut in range(1, len(data)):
                first_has_come.clear()
                device.write(bytes([cut]))
                assert device.read_until(end) == first, (data, end, cut)
                assert device.read_exactly(len(data) - len(first)) == data[len(first):], (data, end, cut)
                cuts += 1

    with TcpDevice(lambda connection: connection.sendall(b"no end") or connection.recv(1)) as endless, pl.open(endless.uri) as device:
        for action, why in ((lambda: device.read_until(b"\r\n", timeout=0.3), "after 6 bytes"), (lambda: device.read_exactly(7, timeout=0.3), "after 6 of 7 bytes")):
            try:
                raise AssertionError(f"it returned {action()!r}")
            except pl.Error as error:
                assert error.code == pl.ErrorCode.TIMEOUT and why in str(error), repr(error)
        assert device.read(3) == b"no " and device.read() == b"end", "a call that ends too early loses what has come"
        expect(ValueError, lambda: device.read_until(b""))
        expect(TypeError, lambda: device.read_until("\r\n"))
        expect(ValueError, lambda: device.read_exactly(0))

    def talk_without_end(connection: socket.socket) -> None:
        ends = time.monotonic() + 5
        while time.monotonic() < ends:
            connection.sendall(b".")

    longest = 0.0
    with TcpDevice(talk_without_end) as talker, pl.open(talker.uri) as device:
        for action in (lambda: device.read_until(b"\r\n", timeout=0.3), lambda: device.read_exactly(1_000_000, timeout=0.3)):
            began = time.perf_counter()
            expect_error(pl, pl.ErrorCode.TIMEOUT, action)
            longest = max(longest, time.perf_counter() - began)
        assert len(device.read()) > 1, "a call that ends too early loses what has come"
    assert longest < 2, f"a call with a timeout of 0.3 s took {longest:.1f} s, because the device kept talking"
    print(f"READ_UNTIL_OK cuts={cuts} while_it_talks_s={longest:.2f}", flush=True)


def longest_write_while_reading(device, answer) -> float:
    """Writes 20 times while a read of 5 seconds waits. `answer()` lets it end. Returns the longest write in ms."""
    read, took = [], []
    reader = threading.Thread(target=lambda: read.append(device.read(timeout=5)))
    reader.start()
    time.sleep(0.2)
    for _ in range(20):
        began = time.perf_counter()
        device.write(b"W")
        took.append((time.perf_counter() - began) * 1000)
    assert reader.is_alive(), f"the read did not wait for its data: {read}"
    answer()
    reader.join(10)
    assert read == [b"!"], read
    # A machine that is busy can hold one of them up. A lock would hold up each of them, for as long as the read waits.
    assert sorted(took)[len(took) // 2] < 50 and max(took) < 1000, took
    return max(took)


def check_writes_while_it_reads(pl) -> None:
    connections = []
    with TcpDevice(lambda connection: connections.append(connection) or [0 for _ in iter(lambda: connection.recv(100), b"")]) as listens:
        with pl.open(listens.uri) as device:
            print(f"WRITE_WHILE_READING_OK transport=tcp longest_ms={longest_write_while_reading(device, lambda: connections[0].sendall(b'!')):.1f}", flush=True)
    if os.name == "posix":
        import pty
        import tty

        master, port = pty.openpty()
        tty.setraw(port)
        try:
            with pl.open(f"serial:{os.ttyname(port)}@9600,8N1,none") as device:
                print(f"WRITE_WHILE_READING_OK transport=serial longest_ms={longest_write_while_reading(device, lambda: os.write(master, b'!')):.1f}", flush=True)
                assert os.read(master, 100) == b"W" * 20
        finally:
            os.close(port)
            os.close(master)


def check_lines(pl) -> None:
    lines = [b"12.5 KG\r\n", b"\r\n", b"12.75 KG\r\n"]
    with TcpDevice(lambda connection: [connection.sendall(piece) for piece in (b"".join(lines)[:11], b"".join(lines)[11:] + b"13")] and connection.recv(1)) as scale:
        with pl.open(scale.uri) as device:
            assert [line for _, line in zip(range(3), device.lines())] == lines
            expect_error(pl, pl.ErrorCode.TIMEOUT, lambda: next(device.lines(timeout=0.2)))
            assert device.read() == b"13"
    with TcpDevice(lambda connection: time.sleep(1.2) or connection.sendall(b"late\n")) as slow, pl.open(slow.uri) as device:
        lines_of_it = device.lines(b"\n")
        assert next(lines_of_it) == b"late\n"
        expect_error(pl, pl.ErrorCode.DISCONNECTED, lambda: next(lines_of_it))


def check_asyncio(pl) -> None:
    """One thread talks to ten devices. What a read that is cancelled would have got is there for the next one."""
    import asyncio
    import contextlib
    import gc
    import random

    sent_at: dict[tuple[int, int], float] = {}

    def answers(number: int):
        def serve(connection: socket.socket) -> None:
            for n, request in enumerate(connection.makefile("rb")):
                time.sleep(0.005 * number)
                sent_at[number, n] = time.perf_counter()
                connection.sendall(b"%d: " % number + request)
        return serve

    async def ask(number: int, device) -> list[float]:
        took = []
        for n in range(50):
            await device.write(b"%d\r\n" % n)
            reply = await device.read_until()
            took.append((time.perf_counter() - sent_at[number, n]) * 1000)
            assert reply == b"%d: %d\r\n" % (number, n), reply
        return took

    async def talk(uris: list[str]) -> list[float]:
        async with contextlib.AsyncExitStack() as stack:
            devices = [await stack.enter_async_context(pl.open_async(uri)) for uri in uris]
            return [ms for took in await asyncio.gather(*(ask(number, device) for number, device in enumerate(devices))) for ms in took]

    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(TcpDevice(answers(number))) for number in range(10)]
        took = sorted(asyncio.run(talk([server.uri for server in servers])))
    print(f"ASYNCIO_TEN_DEVICES_OK replies={len(took)} longest_ms={took[-1]:.1f} median_ms={took[len(took) // 2]:.1f}", flush=True)
    assert took[-1] < 50 or "PL_TEST_UNDER_LOAD" in os.environ, took[-20:]

    rng = random.Random(1)
    lines = [rng.randbytes(rng.randrange(100)).replace(b"\n", b"") + b"\n" for _ in range(300)]

    def talk_in_pieces(connection: socket.socket) -> None:
        for line in lines:
            cut = rng.randrange(len(line))
            for piece in (line[:cut], line[cut:]):
                connection.sendall(piece)
                time.sleep(0.001)
        connection.recv(1)

    async def cancel_most(uri: str) -> int:
        got, cancelled = [], 0
        complaints = []
        asyncio.get_running_loop().set_exception_handler(lambda _loop, context: complaints.append(context))
        async with pl.open_async(uri) as device:
            while len(got) < len(lines):
                read = asyncio.create_task(device.read_until(b"\n"))
                await asyncio.sleep(random.choice((0, 0.001, 0.002)))  # 0 is once around the loop, also where time comes in steps of 15 ms
                read.cancel()
                try:
                    got.append(await read)
                except asyncio.CancelledError:
                    cancelled += 1
            assert got == lines, "a read that was cancelled has lost something"

            # What waits when the device is closed ends. Nobody waits for the time that it had.
            waits = [asyncio.create_task(action) for action in (device.read(timeout=300), device.read_exactly(5, timeout=300))]
            await asyncio.sleep(0.1)
            waits.pop().cancel()
            began = time.perf_counter()
        assert time.perf_counter() - began < 5, "closing waited for a read"
        for action in (waits[0], device.read(), device.write(b"x")):
            await fails(action, pl.ErrorCode.NOT_OPEN)
        gc.collect()
        assert not complaints, complaints
        return cancelled

    async def fails(action, code) -> None:
        try:
            raise AssertionError(f"it returned {await action!r}")
        except pl.Error as error:
            assert error.code == code, error

    with TcpDevice(talk_in_pieces) as talker:
        cancelled = asyncio.run(cancel_most(talker.uri))
    assert cancelled > 100, cancelled

    async def wait_beside_a_read(uri: str, is_cancelled: bool) -> float:
        took = []
        async with pl.open_async(uri) as device:
            for _ in range(10):
                read = asyncio.create_task(device.read())
                await asyncio.sleep(0.02)
                if is_cancelled:
                    read.cancel()
                began = time.perf_counter()
                await fails(device.read(timeout=0.01), pl.ErrorCode.TIMEOUT)
                took.append(time.perf_counter() - began)
                read.cancel()
        return min(took)

    async def reads_take_turns(uri: str) -> None:
        """A read that waits gets its turn before the next one of a task that reads and reads, and what has come needs no wait."""
        async with pl.open_async(uri) as device:
            order = []

            async def reads(name: str, count: int) -> None:
                for _ in range(count):
                    order.append((name, await device.read_exactly(1)))

            tasks = [asyncio.create_task(reads("busy", 3)), asyncio.create_task(reads("other", 1))]
            await asyncio.sleep(0.05)
            await device.write(b"1234567")
            await asyncio.gather(*tasks)
            assert order == [("busy", b"1"), ("other", b"2"), ("busy", b"3"), ("busy", b"4")], order
            assert await device.read_exactly(1) == b"5"
            read = asyncio.create_task(device.read())
            await asyncio.sleep(0)  # once around the loop is enough
            assert read.done() and read.result() == b"67"

    async def write_behind_another(uri: str) -> None:
        """A write that does not get its turn in time sends nothing, and neither does one that is cancelled before it."""
        async with pl.open_async(uri) as device:
            busy = asyncio.create_task(device._in(device._writer, lambda: time.sleep(1)))  # a write that takes its time
            await asyncio.sleep(0.05)
            cancelled = asyncio.create_task(device.write(b"cancelled"))
            await asyncio.sleep(0.05)
            cancelled.cancel()
            began = time.perf_counter()
            await fails(device.write(b"late", timeout=0.05), pl.ErrorCode.TIMEOUT)
            took = time.perf_counter() - began
            assert not busy.done() and took < 0.5, took
            await device.write(b"next")
            assert cancelled.cancelled() and await device.read_exactly(4) == b"next"
            await fails(device.read(timeout=0.1), pl.ErrorCode.TIMEOUT)

    async def cancel_the_closing(uri: str) -> None:
        async with pl.open_async(uri) as device:
            write = asyncio.create_task(device._in(device._writer, lambda: time.sleep(0.5)))  # a write that takes its time
            await asyncio.sleep(0.1)
            closing = asyncio.create_task(device.close())
            await asyncio.sleep(0.1)
            closing.cancel()
            await asyncio.wait({write, closing})
            assert closing.cancelled() and write.exception() is None, (closing, write)
            until = time.monotonic() + 10
            while device._device._handle and time.monotonic() < until:
                await asyncio.sleep(0.01)
            assert not device._device._handle, "the device is still open"

    with TcpDevice(lambda connection: connection.sendall(connection.recv(100)) or connection.recv(1)) as echo:
        asyncio.run(reads_take_turns(echo.uri))
        asyncio.run(write_behind_another(echo.uri))
    with TcpDevice(lambda connection: connection.recv(1)) as silent:
        for is_cancelled in (True, False):
            shortest = asyncio.run(wait_beside_a_read(silent.uri, is_cancelled))
            assert shortest < 0.15, f"a read with 10 ms took {shortest * 1000:.0f} ms, {is_cancelled=}"
        asyncio.run(cancel_the_closing(silent.uri))

    async def the_rest() -> None:
        async with pl.open_async(PRINTER) as printer:
            await printer.write(b"@ID?\r\n@ID?\r\n")
            replies = [line async for line in some(printer.lines(), 2)]
            assert replies[0] == replies[1] and replies[0].endswith(b"\r\n"), replies
            await fails(printer.read_until(timeout=0.1), pl.ErrorCode.TIMEOUT)
            for wrong, kind in ((lambda: printer.write("text"), TypeError), (lambda: printer.read(0), ValueError), (lambda: printer.read(timeout=301), ValueError)):
                try:
                    await wrong()
                except kind:
                    continue
                raise AssertionError(kind)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as responder:
            responder.bind(("127.0.0.1", 0))
            async with pl.open_async(f"udp:127.0.0.1:{responder.getsockname()[1]}") as device:
                await device.write(b"one")
                data, address = responder.recvfrom(100)
                for datagram in (data + b"!", b"", b"two"):
                    responder.sendto(datagram, address)
                assert [await device.read(1) for _ in range(3)] == [b"one!", b"", b"two"]
                await fails(device.read_until(), pl.ErrorCode.UNSUPPORTED)
        await fails(pl.open_async("tcp:127.0.0.1:1", timeout=10).__aenter__(), pl.ErrorCode.DISCONNECTED)  # Windows asks a closed port for 2 s

    async def some(lines, count: int):
        async for line in lines:
            yield line
            count -= 1
            if not count:
                return

    with TcpDevice(lambda connection: connection.sendall(b"bye") or None) as leaves:
        async def read_the_last() -> None:
            async with pl.open_async(leaves.uri) as device:
                assert await device.read_exactly(3) == b"bye"
                await fails(device.read(), pl.ErrorCode.DISCONNECTED)
        asyncio.run(read_the_last())
    asyncio.run(the_rest())
    print(f"ASYNCIO_CANCELLED_READS_OK lines={len(lines)} cancelled={cancelled}", flush=True)


def check_serial_ports(pl) -> None:
    code = pl.ErrorCode
    with pl.open("sim-serial:echo") as device:
        for on in (False, True):
            device.dtr = device.rts = on
            assert device.dtr is on and device.rts is on
        assert isinstance(device.cts, bool) and isinstance(device.dsr, bool)
        for stop_bits, taken in ((1, 1), (1.0, 1), (1.5, 15), (2, 2), (2.0, 2)):
            device.set_speed(9600, data_bits=7, parity="E", stop_bits=stop_bits)
            settings = device._ask(device._writing, "set_line_settings")
            assert (settings["stop_bits"], settings["data_bits"], settings["parity"]) == (taken, 7, "E"), (stop_bits, settings)
        device.send_break(0.01)
        device.flush()
        for wrong in (lambda: device.set_speed(0), lambda: device.set_speed(9600, parity="X"), lambda: device.set_speed(9600, data_bits=9),
                      lambda: device.set_speed(9600, stop_bits=3.0), lambda: device.set_speed(9600, stop_bits=257)):
            expect_error(pl, code.INVALID_ARG, wrong)
        for seconds in (0, 6):
            expect(ValueError, lambda: device.send_break(seconds))
    if os.name == "posix":
        import pty
        import termios

        master, port = pty.openpty()
        try:
            with pl.open(f"serial:{os.ttyname(port)}@9600,8N1,none") as device:
                assert termios.tcgetattr(port)[4:6] == [termios.B9600, termios.B9600]
                for speed in (2400, 19200, 230400):  # 0.14.0 took 115200 for the first and the last one
                    device.set_speed(speed)
                    code_of_speed = getattr(termios, f"B{speed}")
                    assert termios.tcgetattr(port)[4:6] == [code_of_speed, code_of_speed], (speed, "the speed is another one")
                began = time.monotonic()
                device.send_break(0.4)
                assert 0.39 <= time.monotonic() - began < 5
        finally:
            os.close(port)
            os.close(master)
    with echo_device() as echo, pl.open(echo.uri) as device:
        for name, action in (("get_modem_lines", lambda: device.dtr), ("set_modem_lines", lambda: setattr(device, "rts", True)),
                             ("send_break", device.send_break), ("set_line_settings", lambda: device.set_speed(9600))):
            try:
                raise AssertionError(f"it returned {action()!r}")
            except pl.Error as error:
                assert error.code == code.UNSUPPORTED and f"the ethernet transport does not support {name}" in str(error), repr(error)


def check_signals_are_no_failure(pl) -> None:
    """A read goes on when the program gets a signal, such as that of a timer."""
    if os.name != "posix":
        return
    import pty
    import signal

    came: list[int] = []
    before = signal.signal(signal.SIGALRM, lambda *_: came.append(1))
    master, port = pty.openpty()
    signal.setitimer(signal.ITIMER_REAL, 0.02, 0.02)
    try:
        with TcpDevice(lambda connection: connection.recv(1)) as silent:
            for uri in (silent.uri, f"serial:{os.ttyname(port)}@9600,8N1,none"):
                with pl.open(uri) as device:
                    came.clear()
                    expect_error(pl, pl.ErrorCode.TIMEOUT, lambda: device.read(timeout=0.5))
                    assert came, "there was no signal"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
        os.close(port)
        os.close(master)
    print("SIGNALS_WHILE_READING_OK", flush=True)


def check_datagrams(pl) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(10)
        with pl.open(f"udp:127.0.0.1:{server.getsockname()[1]}") as device:
            sent = [b"first", bytes(range(256)) * 5, b"", b"last"]
            for data in sent:
                device.write(data)
                received, client = server.recvfrom(65536)
                assert received == data, received
            for data in sent:
                server.sendto(data, client)
            assert [device.read(1) for _ in sent] == sent, "a datagram did not stay whole"
            expect_error(pl, pl.ErrorCode.TIMEOUT, lambda: device.read(timeout=0.2))
            for action in (device.read_until, lambda: device.read_exactly(1), device.flush):
                try:
                    raise AssertionError(f"it returned {action()!r}")
                except pl.Error as error:
                    assert error.code == pl.ErrorCode.UNSUPPORTED and " transport " in str(error) and "udp:127.0.0.1" in str(error), repr(error)


def check_long_reply(pl) -> None:
    block = random.Random(1).randbytes(1024 * 1024)

    def send_all(connection: socket.socket) -> None:
        connection.recv(4)
        connection.sendall(block)
        connection.recv(1)

    with TcpDevice(send_all) as device_side, pl.open(device_side.uri) as device:
        device.write(b"ALL?")
        assert hashlib.sha256(read_exactly(device, len(block))).digest() == hashlib.sha256(block).digest()


def handles() -> int:
    if sys.platform == "win32":
        count = ctypes.c_uint32()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        assert kernel32.GetProcessHandleCount(ctypes.c_void_p(kernel32.GetCurrentProcess()), ctypes.byref(count))
        return count.value
    return len(os.listdir("/proc/self/fd" if sys.platform == "linux" else "/dev/fd"))


def memory() -> int:
    """The bytes that belong to this process alone, as far as the system tells."""
    if sys.platform == "win32":
        class Counters(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32), *((f"size{n}", ctypes.c_size_t) for n in range(8)), ("private", ctypes.c_size_t)]
        counters = Counters(cb=ctypes.sizeof(Counters))
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        assert kernel32.K32GetProcessMemoryInfo(ctypes.c_void_p(kernel32.GetCurrentProcess()), ctypes.byref(counters), counters.cb)
        return counters.private
    if sys.platform == "linux":
        return int(re.search(r"RssAnon:\s+(\d+) kB", Path("/proc/self/status").read_text()).group(1)) * 1024
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(os.getpid())], text=True)) * 1024


def growth(action, times: int) -> tuple[int, int]:
    for _ in range(1000):
        action()  # caches fill, and the system's allocator takes what it keeps
    before = memory(), handles()
    for _ in range(times):
        action()
    return memory() - before[0], handles() - before[1]


def reset_after_the_client(connection: socket.socket) -> None:
    connection.recv(1)
    # Without a reset, 10,000 connections would use up the ports of the machine for some minutes.
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if os.name == "nt" else "ii", 1, 0))


def check_nothing_leaks(pl) -> None:
    # Memory that the checks before gave back would take in what is lost here, and hide it. Python has a store of
    # its own for objects of up to 512 bytes.
    taken = [bytearray(size) for size in (500, 600) for _ in range(20_000)]
    kept = []
    lost_memory, lost_handles = growth(lambda: kept.append(bytearray(600)), OPENS)
    assert lost_memory > MOST_GROWTH, f"600 bytes lost {OPENS} times are not noticed: {lost_memory}"
    with TcpDevice(reset_after_the_client) as device_side:
        with TcpDevice(lambda connection: connection.recv(1)) as waiting:
            open_ones = []
            before = handles()
            for _ in range(5):
                open_ones.append(pl.open(waiting.uri))
            assert handles() - before >= 5, "five open devices are not noticed"
            for device in open_ones:
                device.close()
        for uri in (PRINTER, device_side.uri):
            lost_memory, lost_handles = growth(lambda: pl.open(uri).close(), OPENS)
            print(f"  {uri}: {OPENS} opens and closes, memory {lost_memory:+} bytes, handles {lost_handles:+}", flush=True)
            assert lost_memory < MOST_GROWTH and lost_handles <= 3, (uri, lost_memory, lost_handles)
    del taken


def inside(args: argparse.Namespace) -> None:
    import peripherallink as pl

    assert Path(pl.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()), f"not the installed package: {pl.__file__}"
    from importlib.metadata import version
    assert pl.sdk_version() == version("peripherallink"), (pl.sdk_version(), version("peripherallink"))
    checks = [check_talks, check_errors, check_a_thread_gets_its_own_error, check_a_timeout_covers_the_whole_call, check_strings_and_bytes_are_kept_apart, check_lists_devices, lambda pl: check_all_codes(pl, args.codes),
              check_reads_to_an_end, check_lines, check_writes_while_it_reads, check_asyncio, check_serial_ports, check_signals_are_no_failure, check_datagrams]
    if args.plugin:
        checks.append(lambda pl: check_plugin(pl, args.plugin))
    checks += [check_recorded_devices, check_learn_show_and_forbid, check_programs_on_a_device]
    if args.heavy:
        checks += [check_long_reply, check_nothing_leaks]
    checks.append(check_long_recordings)  # the last one: what it leaves free would hide what the one before looks for
    for check in checks:
        check(pl)


# Under Windows the python of a virtual environment only starts another one, so the process reports its own peak.
SHOW_LONG = """\
import hashlib, json, os, sys
import peripherallink.testing
messages = [(m.direction, len(m.payload), hashlib.sha256(m.payload).hexdigest()) for m in peripherallink.testing.show(sys.argv[1])]
peak = 0
if os.name == "nt":
    import ctypes
    sys.path.insert(0, sys.argv[2])
    from test_cli_long_recordings import peak_on_windows
    ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    peak = peak_on_windows(ctypes.windll.kernel32.GetCurrentProcess())
print(json.dumps([messages, peak]))
"""


def check_long_recordings(pl) -> None:
    """Up to what a recording takes in one direction: written by the package's pl-cli, and read by Python."""
    import peripherallink.testing

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_cli_long_recordings as long

    def said(direction: str, data: bytes) -> list:
        return [direction, len(data), hashlib.sha256(data).hexdigest()]

    command = [sys.executable, "-m", "peripherallink"]
    for size, record, ways in ((8 * long.MIB, long.record_with_proxy, "in"), (9 * long.MIB, long.record_with_terminal, "out"),
                               (long.LARGEST, long.record_with_proxy, "in out")):
        data = long.random_bytes(size)
        for request, reply in [(long.ASKS, data)] * ("in" in ways) + [(data, long.TAKEN)] * ("out" in ways):
            file = Path(f"long-{size}.jsonl").absolute()
            record(command, file, request, reply)
            with long.Measured([sys.executable, "-c", SHOW_LONG, str(file), str(Path(long.__file__).parent)]) as show:
                code, out, error = show.end()
            assert code == 0, error[-500:]
            messages, peak = json.loads(out)
            peak = peak or show.peak
            assert messages == [said("tx", request), said("rx", reply)], messages
            assert peak < long.MOST_MEMORY * file.stat().st_size, (size, peak)
            with peripherallink.testing.serve(file) as device:
                host, port = device.address.split(":")
                assert long.ask({"port": int(port)}, request, len(reply)) == reply
            print(f"  a recording of {size} bytes in one direction: read, with {peak / file.stat().st_size:.1f} times its size in memory", flush=True)
            file.unlink()


def check_programs_on_a_device(pl) -> None:
    """What the lab runs on a pair of COM ports and on a USB device, here on stand-ins for them."""
    import peripherallink.testing

    script = Path(__file__).resolve().parent / "test_on_a_device.py"
    for n in range(5):
        print(run([sys.executable, str(script), str(peripherallink.testing._PL_CLI)], Path.cwd(), dict(os.environ)), end="", flush=True)


def check_recorded_devices(pl) -> None:
    import peripherallink.testing

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_cli_serve import write_verified_pairs_recording

    pairs = [(b"ID?\r\n", b"A DEVICE\r\n"), (b"WEIGH\r\n", b"12.5 kg\r\n"), (b"BYE\r\n", b"OK\r\n")]
    write_verified_pairs_recording(Path("device.jsonl"), pairs)
    replies = dict(pairs)
    identify, weigh, bye = replies

    def reply_to(request: bytes) -> bytes | None:
        return next((reply for known, reply in replies.items() if request.startswith(known)), None)

    def program(transport: str, device, requests: list[bytes]) -> None:
        """Sends the requests, and waits for the reply to each that begins like one in the recording."""
        if transport == "terminal":
            with pl.open(device.uri) as port:
                for request in requests:
                    port.write(request)
                    got, reply = b"", reply_to(request) or b""
                    while len(got) < len(reply):
                        got += port.read()
                    assert got == reply
                time.sleep(0.5)  # macOS drops what the device has not read yet when the port is closed
            return
        host, port = device.address.split(":")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM) as connection:
            connection.settimeout(10)
            connection.connect((host, int(port)))
            for request in requests:
                connection.send(request)
                if reply := reply_to(request):
                    assert connection.recv(100) == reply

    def failure(transport: str, requests: list[bytes], fault: str | None = None) -> str | None:
        try:
            with peripherallink.testing.serve("device.jsonl", transport=transport, fault=fault) as device:
                if requests:
                    program(transport, device, requests)
        except AssertionError as error:
            return str(error)
        return None

    transports = ["tcp", "udp", *(["terminal"] if os.name == "posix" else [])]
    for transport in transports:
        # Over TCP the device listens for only 150 ms after its last reply.
        one_too_many = [bye, b"MORE\r\n"] if transport == "udp" else [bye + b"MORE\r\n"]
        for requests, expected in (
            ([identify, weigh, bye], None),
            ([identify, b"WHO?\r\n"], "exchange 2: the program has sent b'WHO?\\r\\n' instead of b'WEIGH\\r\\n'"),
            ([identify, weigh], "exchange 3: the program has sent nothing instead of b'BYE\\r\\n'"),
            ([], "exchange 1: the program has not sent anything"),
            ([identify, weigh, *one_too_many], "exchange 4 is not in the recording: the program has sent b'MORE\\r\\n'"),
        ):
            got = failure(transport, requests)
            assert got == expected, (transport, requests, got)
        # A program that gives up after a fault is no failure, and one that never meets the fault is.
        with peripherallink.testing.serve("device.jsonl", transport=transport, fault="accept_never_reply") as device:
            replies.clear()  # it does not wait for one
            program(transport, device, [identify])
            time.sleep(0.5)
        replies.update(pairs)
        assert failure(transport, [], "accept_never_reply") == "exchange 1: the program has not sent anything"

    # In any order: only a request that is not in the recording is a failure.
    for transport in transports:
        with peripherallink.testing.serve("device.jsonl", transport=transport, any_order=True) as device:
            program(transport, device, [weigh, identify, weigh, weigh])
            program(transport, device, [identify])
            assert device.unused == []
        assert device.unused == [bye], (transport, device)
        with peripherallink.testing.serve("device.jsonl", transport=transport, any_order=True) as device:
            pass
        assert device.unused == [identify, weigh, bye], (transport, device)
        for requests, expected in (
            ([weigh, b"WEIGHT?\r\n"], "the program has sent b'WEIGHT?\\r\\n', which is not in the recording; most like it is exchange 2, b'WEIGH\\r\\n'"),
            ([weigh, b"WEI"], "the program has sent only b'WEI', the beginning of exchange 2, b'WEIGH\\r\\n'"),
        ):
            try:
                with peripherallink.testing.serve("device.jsonl", transport=transport, any_order=True) as device:
                    program(transport, device, requests)
            except AssertionError as error:
                assert str(error) == expected, (transport, str(error))
            else:
                raise AssertionError((transport, requests))

    # With the times of the recording, or some times less.
    from test_cli_any_order import write_messages

    write_messages(Path("slow.jsonl"), [("tx", identify, 1.0), ("rx", replies[identify], 1.6), ("tx", weigh, 2.0), ("rx", replies[weigh], 2.6)])
    for transport in transports:
        for options, wanted_s in (({}, 1.2), ({"speed": 4, "any_order": True}, 0.3)):
            with peripherallink.testing.serve("slow.jsonl", transport=transport, recorded_times=True, **options) as device:
                began = time.perf_counter()
                program(transport, device, [identify, weigh])
                took_s = time.perf_counter() - began - (0.5 if transport == "terminal" else 0)  # which program() waits at its end
            assert wanted_s - 0.01 < took_s < wanted_s + 1, (transport, options, took_s)
            print(f"[python] RECORDED_TIMES_OK transport={transport} wanted_s={wanted_s} took_s={took_s:.3f}")

    # The test's own failure stays the one that is reported, unless the program has sent something wrong before it.
    for requests, expected in (([identify], ZeroDivisionError), ([b"WHO?\r\n"], AssertionError)):
        try:
            with peripherallink.testing.serve("device.jsonl") as device:
                program("tcp", device, requests)
                raise ZeroDivisionError
        except (ZeroDivisionError, AssertionError) as error:
            assert type(error) is expected, repr(error)
            assert expected is ZeroDivisionError or isinstance(error.__cause__, ZeroDivisionError), repr(error.__cause__)
        else:
            raise AssertionError("the test's own failure is lost")
    for recording, options in (("missing.jsonl", {}), ("device.jsonl", {"transport": "usb"}), ("device.jsonl", {"fault": "no_such_fault"}),
                               ("device.jsonl", {"speed": 10})):
        try:
            with peripherallink.testing.serve(recording, **options):
                raise AssertionError(f"served {recording} {options}")
        except ValueError:
            pass

    # Format 2 rules & diff via peripherallink.testing (Item 4 acceptance from the published wheel)
    from test_cli_rules import (
        build_scale_recording_with_rules,
        make_scale_rep,
        make_scale_req,
        make_status_rep,
        make_status_req,
        verify_scale_rep,
        verify_status_rep,
    )

    cli_exe = str(peripherallink.testing._PL_CLI)
    for transport in transports:
        rec = Path(f"py-scale-{transport}.jsonl")
        build_scale_recording_with_rules(cli_exe, rec, f"{'udp' if transport == 'udp' else 'tcp'}:127.0.0.1:9100")

        def run_scale_client(dev, q1: bytes, q2: bytes | None = None) -> tuple[bytes, bytes | None]:
            if transport == "terminal":
                with pl.open(dev.uri) as port:
                    port.write(q1)
                    r1 = read_exactly(port, 37)
                    r2 = None
                    if q2 is not None:
                        port.write(q2)
                        r2 = read_exactly(port, 22)
                    time.sleep(0.5)
                    return r1, r2
            host, port_s = dev.address.split(":")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM) as conn:
                conn.settimeout(10)
                conn.connect((host, int(port_s)))
                conn.send(q1)
                r1 = conn.recv(1024)
                while transport == "tcp" and len(r1) < 37:
                    r1 += conn.recv(1024)
                r2 = None
                if q2 is not None:
                    conn.send(q2)
                    r2 = conn.recv(1024)
                    while transport == "tcp" and len(r2) < 22:
                        r2 += conn.recv(1024)
                return r1, r2

        # 1. Valid dynamic sequence numbers + CRCs pass and receive echoed seq + UTC time + valid CRCs
        with peripherallink.testing.serve(rec, transport=transport) as dev:
            r1, r2 = run_scale_client(dev, make_scale_req(123), make_status_req(124))
            verify_scale_rep(r1, 123)
            assert r2 is not None
            verify_status_rep(r2, 124)

        # 2. Invalid digit / bad CRC / wrong fixed byte fail with AssertionError showing sent beside rule
        bad_q1 = b"SEQ=00X1 W? C=0000\r\n"
        bad_crc = bytearray(make_scale_req(123))
        bad_crc[14] = ord("0") if bad_crc[14] != ord("0") else ord("1")
        if transport == "udp":
            # Over UDP test invalid request on exchange 2 (exchange 1 locks peer)
            bad_q2_dig = b"SEQ=00X4 ST? X=00\r\n"
            bad_q2_crc = bytearray(make_status_req(124))
            bad_q2_crc[15] = ord("0") if bad_q2_crc[15] != ord("0") else ord("1")
            for bad_q2, expect_token in ((bad_q2_dig, "digits"), (bytes(bad_q2_crc), "checksum")):
                try:
                    with peripherallink.testing.serve(rec, transport=transport) as dev:
                        host, port_s = dev.address.split(":")
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
                            conn.settimeout(15)
                            conn.connect((host, int(port_s)))
                            conn.send(make_scale_req(123))
                            _ = conn.recv(1024)
                            conn.send(bad_q2)
                    raise AssertionError(f"expected rule failure ({expect_token}) on UDP")
                except AssertionError as err:
                    msg = str(err)
                    assert "exchange 2" in msg and expect_token in msg and repr(bad_q2) in msg, msg
        else:
            for bad_q, expect_token in ((bad_q1, "digits"), (bytes(bad_crc), "checksum")):
                try:
                    with peripherallink.testing.serve(rec, transport=transport) as dev:
                        if transport == "terminal":
                            with pl.open(dev.uri) as port:
                                port.write(bad_q)
                                time.sleep(0.3)
                        else:
                            host, port_s = dev.address.split(":")
                            with socket.create_connection((host, int(port_s)), timeout=15) as conn:
                                conn.sendall(bad_q)
                    raise AssertionError(f"expected rule failure ({expect_token}) on {transport}")
                except AssertionError as err:
                    msg = str(err)
                    assert "exchange 1" in msg and expect_token in msg, msg

    # 3. peripherallink.testing.diff(old, new) honours rules of old and raises ValueError on invalid files
    old_d = Path("py-diff-old.jsonl")
    new_d = Path("py-diff-new.jsonl")
    build_scale_recording_with_rules(cli_exe, old_d, "tcp:127.0.0.1:9100")
    write_verified_pairs_recording(
        new_d,
        [
            (make_scale_req(77), make_scale_rep(77, "23:59:58", "044.20")),
            (make_status_req(78), make_status_rep(78, "WARN")),
        ],
        target_uri="tcp:127.0.0.1:9100",
    )
    assert peripherallink.testing.diff(old_d, new_d) == [], "allowed differences should diff as equal"

    new_changed = Path("py-diff-changed.jsonl")
    write_verified_pairs_recording(
        new_changed,
        [
            (make_scale_req(77), make_scale_rep(77, "23:59:58", "044.20")),
            (make_status_req(78), make_status_rep(78, "FAIL")),
        ],
        target_uri="tcp:127.0.0.1:9100",
    )
    diffs = peripherallink.testing.diff(old_d, new_changed)
    assert len(diffs) == 1 and diffs[0].kind == "changed" and diffs[0].old_exchange == 2 and diffs[0].side == "reply", diffs
    assert diffs[0].rule and "values" in diffs[0].rule, diffs[0]

    try:
        peripherallink.testing.diff("no-such-file.jsonl", new_d)
        raise AssertionError("expected ValueError on missing file in diff")
    except ValueError:
        pass


def check_learn_show_and_forbid(pl) -> None:
    """The tests of the commands, and beside each command the function, which has to do the same to a copy."""
    import peripherallink.testing as recorded

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_cli_growing

    cli_exe = str(recorded._PL_CLI)
    command_line = test_cli_growing.run_cli
    copies = Path("python-copies")
    copies.mkdir()
    done = {"allow": 0, "show": 0, "forbid": 0}

    def outcome(function, *arguments, **named):
        try:
            return function(*arguments, **named)
        except ValueError as error:
            assert str(error)
            return None

    def both(program: str, args: list[str], **options) -> subprocess.CompletedProcess[str]:
        what = args[args.index("recording") + 1] if "recording" in args else None
        rest = args[args.index("recording") + 2:] if what else []
        copy = copies / f"{sum(done.values())}.jsonl"
        if what == "forbid":
            shutil.copy(rest[0], copy)
        result = command_line(program, args, **options)
        said = json.loads(result.stdout) if "--json" in args and what in done else {}
        if not said and result.returncode == 0:
            return result  # text for people
        if what == "allow" and rest[0] == "--learn":
            output = Path(rest[rest.index("--output") + 1]) if "--output" in rest else None
            files = rest[1:rest.index("--output")] if output else rest[1:]
            to = None if output is None else output if str(output) in files else copy
            learned = outcome(recorded.learn, files, to)
            assert (learned is None) == (result.returncode == 2), (args, learned, said)
            if learned is not None:
                assert [(r.exchange, r.direction, r.entry, r.rule, r.first.hex(), r.other.hex()) for r in learned.rules] == [
                    (r["exchange"], r["direction"], r["entry"], r["rule"], r["first_hex"].lower(), r["other_hex"].lower()) for r in said["rules"]]
                assert [(u.exchange, u.direction, u.offset, u.reason) for u in learned.unexplained] == [
                    (u["exchange"], u["direction"], u["offset"], u["reason"]) for u in said["unexplained"]]
                assert bool(learned.unexplained) == (result.returncode == 3), (learned, result.returncode)
                assert copy.exists() == (output is not None), args
                assert output is None or copy.read_bytes() == output.read_bytes(), args
        elif what == "show":
            messages = recorded.show(rest[0])
            assert [(m.exchange, m.direction, m.entry, m.payload.hex(), m.redacted, m.rules) for m in messages] == [
                (e["exchange"], e["direction"], e["entry"], e["payload_hex"].lower(), e["redacted"], e["rules"]) for e in said["entries"]]
        elif what == "forbid":
            named = {name[2:]: value if name == "--direction" else int(value) for name, value in zip(rest[1::2], rest[2::2])}
            if "offset" not in named:
                return result  # Python itself refuses the call
            removed = outcome(recorded.forbid, copy, **named)
            assert (removed is None) == (result.returncode == 2) and removed == said.get("removed"), (args, removed, said)
            assert copy.read_bytes() == Path(rest[0]).read_bytes(), args
        else:
            return result
        done[what] += 1
        return result

    test_cli_growing.run_cli = both
    try:
        with tempfile.TemporaryDirectory(prefix="pl_python_learn_") as td:
            test_cli_growing.test_learn(cli_exe, Path(td))
            test_cli_growing.test_show_and_forbid(cli_exe, Path(td))
    finally:
        test_cli_growing.run_cli = command_line
    assert done["allow"] >= 7 and done["show"] >= 2 and done["forbid"] >= 5, done

    # pathlib's paths and a name that begins like an option are files too.
    odd = Path("--learned.jsonl")
    test_cli_growing.write_verified_pairs_recording(Path("n1.jsonl"), [(b"N=1\n", b"1 OK\n")], target_uri="tcp:127.0.0.1:9100")
    test_cli_growing.write_verified_pairs_recording(Path("n2.jsonl"), [(b"N=2\n", b"2 OK\n")], target_uri="tcp:127.0.0.1:9100")
    assert len(recorded.learn([Path("n1.jsonl"), Path("n2.jsonl")], odd).rules) == 2 and [len(m.rules) for m in recorded.show(odd)] == [1, 1]
    assert outcome(recorded.show, "no-such-file.jsonl") is None and outcome(recorded.learn, ["n1.jsonl"]) is None
    print(f"PYTHON_LEARN_SHOW_FORBID_OK learn={done['allow']} show={done['show']} forbid={done['forbid']}")


# ---------------------------------------------------------------- outside

def readme_block(readme: str, marker: str) -> str:
    found = re.findall(rf"<!-- {re.escape(marker)} -->\s*```\w*\n(.*?)```", readme, re.DOTALL)
    assert len(found) == 1, f"README.md has {len(found)} blocks {marker}"
    return found[0]


def shell(readme: str, marker: str, allow_last_exit: bool = False) -> list[str]:
    """The README's commands for this system."""
    if os.name == "nt":
        def checked(lines: list[str]) -> str:
            # Windows PowerShell goes on after a program that fails.
            return "\n".join(line + "\nif ($LASTEXITCODE) { [Console]::Error.WriteLine('Exit code ' + $LASTEXITCODE + ': ' + '"
                             + line.replace("'", "''") + "'); exit $LASTEXITCODE }" for line in lines)

        lines = [ln for ln in readme_block(readme, f"{marker}-powershell").splitlines() if ln.strip()]
        if allow_last_exit:
            head = checked(lines[:-1])
            last = lines[-1] if lines else ""
            script = (
                "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n"
                "$ErrorActionPreference = 'Stop'\n"
                + (head + "\n" if head else "")
                + "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $false }\n"
                + last + "\n"
                + "exit $LASTEXITCODE\n"
            )
        else:
            script = (
                "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n"
                "$ErrorActionPreference = 'Stop'\n"
                + checked(lines) + "\n"
            )
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]
    return ["bash", "-euc", readme_block(readme, f"{marker}-bash")]


def sdk_codes(repo_root: Path) -> str:
    """The codes of the C interface, and those that only the C++ interface names."""
    codes = dict(re.findall(r"PL_ERR_(\w+)\s*=\s*(-\d+)", (repo_root / "include/pl/extension_abi.h").read_text(encoding="utf-8")))
    cpp = (repo_root / "include/pl/error.hpp").read_text(encoding="utf-8")
    for name, value in re.findall(r"^\s+(\w+)\s*=\s*(-\d+)", cpp, re.MULTILINE):
        codes[re.search(rf'case ErrorCode::{name}:\s*return "(\w+)"', cpp).group(1)] = value
    assert len(codes) > 20 and "DELIVERY_INDETERMINATE" in codes, codes
    return ",".join(f"{name}={value}" for name, value in codes.items())


def run(command: list[str], folder: Path, environment: dict[str, str]) -> str:
    result = subprocess.run(command, cwd=folder, env=environment, text=True, capture_output=True, timeout=900)
    assert result.returncode == 0, f"{command[:3]} ended with {result.returncode}:\n{result.stdout}\n{result.stderr}"
    return result.stdout


# A test that is interrupted while its device waits. What pl-cli inherits of the output stays open as long as it lives.
INTERRUPTED_TEST = """\
import sys, time
import peripherallink.testing

def test_waits():
    with peripherallink.testing.serve("printer.jsonl"):
        print("WAITS", file=sys.__stderr__, flush=True)
        for _ in range(600):  # Python can miss a Ctrl+C that comes just before a sleep, and notices it after that sleep
            time.sleep(0.1)
"""
LEFT_BEHIND = """\
import subprocess, time
from peripherallink.testing import _PL_CLI
device = subprocess.Popen([_PL_CLI, "serve", "printer.jsonl", "--tcp", "127.0.0.1:0", "--loop"], stdout=subprocess.DEVNULL)
print("WAITS", device.pid, flush=True)
time.sleep(60)
"""


def ends_with_everything(command: list[str], folder: Path, environment: dict[str, str], stop, wait_s: float) -> tuple[bool, str]:
    """Starts the command, stops it when it says WAITS, and tells whether every process that has its output then ends."""
    process = subprocess.Popen(command, cwd=folder, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    printed = ""
    while "WAITS" not in printed:
        line = process.stdout.readline()
        assert line, f"{command} ended too early: {printed}"
        printed += line
    stop(process)
    tail: list[str] = []

    def _drain() -> None:
        try:
            tail.append(process.stdout.read())
        except OSError:
            pass

    drainer = threading.Thread(target=_drain, daemon=True)
    drainer.start()
    deadline = time.monotonic() + wait_s
    drainer.join(timeout=max(0.0, deadline - time.monotonic()))
    if drainer.is_alive():
        diag = f" [pid={process.pid} poll={process.poll()}]"
        if os.name == "posix":
            try:
                ps_out = subprocess.check_output(["ps", "-o", "pid=,ppid=,stat=,command="], text=True, timeout=3)
                rel = [ln.strip() for ln in ps_out.splitlines() if "pl-cli" in ln or "pytest" in ln or str(process.pid) in ln]
                if rel:
                    diag += " ps=" + " | ".join(rel[:8])
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            process.kill()
            process.wait(timeout=1.0)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return False, printed + "".join(tail) + diag
    try:
        process.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except OSError:
            pass
        return False, printed + "".join(tail) + f" [wait timed out pid={process.pid}]"
    process.stdout.close()
    return True, printed + "".join(tail)


def check_types(python: Path, folder: Path, environment: dict[str, str]) -> None:
    """The type checker knows the package, accepts the programs that users are shown, and notices a mistake in one."""
    run([str(python), "-m", "pip", "install", "--quiet", "mypy==1.18.2"], folder, environment)
    programs = ["example.py", "several.py", "job.py", "test_job.py", "weigh.py"]
    checked = run([str(python), "-m", "mypy", "--strict", "--allow-untyped-defs", *programs], folder, environment)
    (folder / "wrong.py").write_text((folder / "weigh.py").read_text(encoding="utf-8").replace('b"W', '"W'), encoding="utf-8")
    wrong = subprocess.run([str(python), "-m", "mypy", "wrong.py"], cwd=folder, env=environment, text=True, capture_output=True, timeout=300)
    assert wrong.returncode == 1 and 'has incompatible type "str"' in wrong.stdout, (wrong.returncode, wrong.stdout, wrong.stderr)
    (folder / "wrong.py").unlink()
    print(f"TYPES_OK {checked.strip()}")


def check_nothing_is_left(python: Path, folder: Path, environment: dict[str, str]) -> None:
    (folder / "interrupted.py").write_text(INTERRUPTED_TEST, encoding="utf-8")
    (folder / "left_behind.py").write_text(LEFT_BEHIND, encoding="utf-8")
    press_ctrl_c = lambda process: process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
    for label, stop in (("ctrl_c", press_ctrl_c), ("kill", subprocess.Popen.kill)):
        ended, printed = ends_with_everything([str(python), "-m", "pytest", "-s", "interrupted.py"], folder, environment, stop, 15)
        assert ended, f"a process is left ({label}): {printed}"
    ended, printed = ends_with_everything([str(python), "left_behind.py"], folder, environment, subprocess.Popen.kill, 2)
    os.kill(int(re.search(r"WAITS (\d+)", printed).group(1)), signal.SIGTERM)
    assert not ended, "a device that was left behind on purpose is not noticed"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wheel", type=Path)
    ap.add_argument("--plugin", default="")
    ap.add_argument("--heavy", action="store_true")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--codes", default="", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.inside:
        inside(args)
        return 0

    repo_root = Path(__file__).resolve().parent.parent
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    wheels = sorted(args.wheel.glob("peripherallink-*.whl")) if args.wheel.is_dir() else [args.wheel]
    assert len(wheels) == 1, f"expected one wheel, got {wheels}"
    # pip gets no index, so the wheel has to be enough.
    environment = {**os.environ, "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    environment.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="pl_wheel_") as td:
        folder = Path(td)
        shutil.copy(wheels[0], folder)
        (folder / "example.py").write_text(readme_block(readme, "pl-example:python"), encoding="utf-8")
        printed = run(shell(readme, "pl-example:python"), folder, environment)
        python = folder / "pl-venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        assert "PL-REF-LP1" in printed.splitlines()[-1], f"the README's example printed {printed!r}"

        def answer(connection: socket.socket) -> None:
            assert connection.recv(100) == b"@ID?\r\n"
            connection.sendall(b"A DEVICE OF MY OWN\r\n")
            connection.recv(1)

        with TcpDevice(answer) as device:
            printed = run([str(python), "example.py", device.uri], folder, environment)
        assert printed.strip() == "A DEVICE OF MY OWN", printed

        (folder / "several.py").write_text(readme_block(readme, "pl-example:python-async"), encoding="utf-8")
        with TcpDevice(answer) as one, TcpDevice(answer) as other:
            printed = run([str(python), "several.py", one.uri, other.uri], folder, environment)
        assert printed.splitlines() == ["A DEVICE OF MY OWN"] * 2, printed

        guide = (repo_root / "docs/guides/coming-from-a-serial-package.md").read_text(encoding="utf-8")
        (folder / "weigh.py").write_text(readme_block(guide, "pl-guide:file weigh.py"), encoding="utf-8")

        def weigh(connection: socket.socket) -> None:
            assert connection.recv(100) == b"W\r\n"
            connection.sendall(b"12.5 kg\r")
            connection.sendall(b"\n")
            connection.recv(1)

        with TcpDevice(weigh) as device:
            printed = run([str(python), "weigh.py", device.uri], folder, environment)
        assert printed.strip() == "12.5 kg", printed

        command = [str(python), "-I", str(Path(__file__).resolve()), "--inside", "--codes", sdk_codes(repo_root)]
        if args.plugin:
            command += ["--plugin", str(Path(args.plugin).resolve())]
        if args.heavy:
            command.append("--heavy")
        print(run(command, folder, environment), end="")

        # The README's test story: create virtual device, record, allow changing fields, pass pytest, then fail on wrong program.
        environment.pop("PIP_NO_INDEX")
        environment["PL_VIRTUAL_STATE"] = str(folder / "virtual-state.json")
        (folder / "job.py").write_text(readme_block(readme, "pl-example:python-job"), encoding="utf-8")
        (folder / "test_job.py").write_text(readme_block(readme, "pl-example:python-test"), encoding="utf-8")
        printed = run(shell(readme, "pl-example:python-test"), folder, environment)
        assert "1 passed" in printed, printed
        wrong = subprocess.run(
            shell(readme, "pl-example:python-test-wrong", allow_last_exit=True),
            cwd=folder,
            env=environment,
            text=True,
            capture_output=True,
            timeout=120,
        )
        assert wrong.returncode == 1 and "exchange 2: the program has sent b'@WHO?" in wrong.stdout, (wrong.returncode, wrong.stdout, wrong.stderr)
        check_types(python, folder, environment)
        check_nothing_is_left(python, folder, environment)
        version = run([str(python), "--version"], folder, environment).strip()
    print(f"PYTHON_PACKAGE_OK {wheels[0].name} python={version.split()[-1]} plugin={'loaded' if args.plugin else 'none'} heavy={str(args.heavy).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
