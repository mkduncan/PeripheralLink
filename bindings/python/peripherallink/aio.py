"""What `open_async()` gives: a device for programs with `asyncio`."""
from __future__ import annotations

import asyncio
import contextlib
import time
from collections import deque
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor

from . import Device, Error, ErrorCode, _milliseconds, open

_SLICE_S = 0.25  # A thread that waits for the device looks this often whether anybody still waits for it.


class AsyncDevice:
    """An open device, made by `open_async()`. Its methods do what those of `Device` do, and other tasks run while one waits.

    One task can write while another one reads. Two reads, or two writes, go one after another. A read that is cancelled
    loses nothing: what comes is for the next one. A write that is cancelled after it has begun goes on to its end.
    """

    def __init__(self, device: Device) -> None:
        self._device = device
        self.uri = device.uri
        self._unread = bytearray()
        self._datagrams: deque[bytes] = deque()
        self._reads: deque[asyncio.Future[None]] = deque()  # one for each read; the first one is under way
        self._wanted_until = 0.0  # as long as somebody waits
        self._coming: asyncio.Future[bytes | None] | None = None
        self._failure: BaseException | None = None  # of a read that nobody has waited for to the end
        # One thread each, so that calls of one kind go one after another. A thread starts with the first call.
        self._reader, self._writer = ThreadPoolExecutor(1, "peripherallink-read"), ThreadPoolExecutor(1, "peripherallink-write")
        self._closed = False

    async def write(self, data: bytes, timeout: float = 5.0) -> None:
        """Returns when all of `data` is written. Over UDP, it is one datagram."""
        data = bytes(memoryview(data))  # which nobody changes while it is written
        await self._write_in_time(timeout, lambda left: self._device.write(data, left))

    async def read(self, size: int = 65536, timeout: float = 5.0) -> bytes:
        """Returns what has come, at most `size` bytes, as soon as there is something. Over UDP, it returns one whole datagram."""
        if size < 1:
            raise ValueError("size must be at least 1")
        async with self._alone(timeout) as until:
            await self._more_than(0, until, f"reading from {self.uri}")
            return self._datagrams.popleft() if self._datagrams else self._take(size)

    async def read_until(self, end: bytes = b"\r\n", timeout: float = 5.0) -> bytes:
        """Returns what has come up to and including `end`. What comes after it is for the next read, as is all of it after a timeout."""
        end = bytes(memoryview(end))
        if not end:
            raise ValueError("end must not be empty")
        self._device._need_a_stream("read_until")
        async with self._alone(timeout) as until:
            looked_at = 0
            while (at := self._unread.find(end, looked_at)) < 0:
                looked_at = max(0, len(self._unread) - len(end) + 1)
                await self._more_than(len(self._unread), until, f"waiting for {end!r} from {self.uri}, after {len(self._unread)} bytes")
            return self._take(at + len(end))

    async def read_exactly(self, size: int, timeout: float = 5.0) -> bytes:
        """Returns `size` bytes. If they do not all come in time, the next read begins with those that have."""
        if size < 1:
            raise ValueError("size must be at least 1")
        self._device._need_a_stream("read_exactly")
        async with self._alone(timeout) as until:
            while len(self._unread) < size:
                await self._more_than(len(self._unread), until, f"reading from {self.uri}, after {len(self._unread)} of {size} bytes")
            return self._take(size)

    async def lines(self, end: bytes = b"\r\n", timeout: float | None = None) -> AsyncIterator[bytes]:
        """Each line that comes, with its end, for `async for`. Without a `timeout` it waits for the next one as long as it takes."""
        while True:
            try:
                line = await self.read_until(end, 300 if timeout is None else timeout)
            except Error as error:
                if timeout is None and error.code == ErrorCode.TIMEOUT:
                    continue
                raise
            yield line

    async def flush(self, timeout: float = 5.0) -> None:
        """Returns when all that was written has left this computer, as far as the system knows."""
        await self._write_in_time(timeout, self._device.flush)

    async def send_break(self, seconds: float = 0.25) -> None:
        """Holds the line of a serial port in the break state, for at most 5 seconds."""
        await self._in(self._writer, lambda: self._device.send_break(seconds))

    async def set_speed(self, baud_rate: int, *, data_bits: int | None = None, parity: str | None = None,
                        stop_bits: float | None = None, flow_control: str | None = None) -> None:
        """Changes the speed of an open serial port, and what else is given, as `Device.set_speed()` does."""
        await self._in(self._writer, lambda: self._device.set_speed(
            baud_rate, data_bits=data_bits, parity=parity, stop_bits=stop_bits, flow_control=flow_control))

    async def close(self) -> None:
        """Closes the device, also if this is cancelled. A read that still waits ends with an `Error`, and a write goes on to its end first."""
        if self._closed:
            return
        self._closed, self._wanted_until = True, 0.0
        self._unread.clear()
        self._datagrams.clear()
        try:
            await asyncio.shield(asyncio.get_running_loop().run_in_executor(self._writer, self._device.close))
        finally:
            self._reader.shutdown(wait=False)
            self._writer.shutdown(wait=False)

    async def _in(self, executor: ThreadPoolExecutor, call: Callable[[], None]) -> None:
        self._check_open()
        await asyncio.get_running_loop().run_in_executor(executor, call)

    async def _write_in_time(self, timeout: float, call: Callable[[float], None]) -> None:
        """Calls it in the thread that writes, with the time that is then left. Waiting for the calls before it counts."""
        seconds = _milliseconds(timeout) / 1000
        until = time.monotonic() + seconds
        self._check_open()
        called = self._writer.submit(lambda: call(max(0.001, until - time.monotonic())))
        done = asyncio.wrap_future(called)
        try:
            await asyncio.wait({done}, timeout=seconds)
            if not done.done() and called.cancel():  # which one that has begun refuses; it ends in a moment
                raise Error(ErrorCode.TIMEOUT, f"waiting for another write to {self.uri}")
            await done
        finally:
            done.cancel()

    def _check_open(self) -> None:
        if self._closed:
            raise Error(ErrorCode.NOT_OPEN, f"{self.uri} is closed")

    @contextlib.asynccontextmanager
    async def _alone(self, timeout: float) -> AsyncIterator[float]:
        """Lets one read after another in. Gives the moment until which this one has time; waiting for its turn counts."""
        seconds = _milliseconds(timeout) / 1000
        until = time.monotonic() + seconds
        turn = asyncio.get_running_loop().create_future()
        self._reads.append(turn)
        try:
            if self._reads[0] is not turn:
                await asyncio.wait({turn}, timeout=seconds)
                if not turn.done():
                    raise Error(ErrorCode.TIMEOUT, f"waiting for another read from {self.uri}")
            yield until
        finally:
            was_first = self._reads[0] is turn
            self._reads.remove(turn)
            if was_first and self._reads:
                self._reads[0].set_result(None)

    async def _more_than(self, size: int, until: float, doing: str) -> None:
        """Waits until more than `size` bytes, or a datagram, have come."""
        while True:
            self._check_open()
            if len(self._unread) > size or self._datagrams:
                return
            if self._failure:
                failure, self._failure = self._failure, None
                raise failure
            if time.monotonic() >= until:
                raise Error(ErrorCode.TIMEOUT, doing)
            self._wanted_until = until
            if self._coming is None:
                self._coming = asyncio.get_running_loop().run_in_executor(self._reader, self._wait_for_the_device)
                self._coming.add_done_callback(self._has_come)
            try:
                # After a cancelled read, the thread can still wait for longer than this one has time.
                await asyncio.wait({self._coming}, timeout=until - time.monotonic())
            except asyncio.CancelledError:
                self._wanted_until = 0.0  # the thread waits a little longer, and what comes until then is for the next read
                raise

    def _wait_for_the_device(self) -> bytes | None:
        """In the thread that reads. Returns None when nobody has waited for a while."""
        while (left := self._wanted_until - time.monotonic()) > 0:
            try:
                with self._device._reading:
                    return self._device._receive(65536, time.monotonic() + min(left, _SLICE_S), f"reading from {self.uri}")
            except Error as error:
                if error.code != ErrorCode.TIMEOUT:
                    raise
        return None

    def _has_come(self, coming: asyncio.Future[bytes | None]) -> None:
        self._coming = None
        if coming.cancelled():
            return
        failure = coming.exception()  # also if nobody wants it any more, or asyncio prints that it was never retrieved
        if self._closed:
            return
        self._failure = failure
        data = None if failure else coming.result()
        if data is not None:
            if self._device._datagrams:
                self._datagrams.append(data)
            else:
                self._unread += data

    def _take(self, size: int) -> bytes:
        taken = bytes(self._unread[:size])
        del self._unread[:size]
        return taken

    def __repr__(self) -> str:
        return f"<peripherallink.AsyncDevice {self.uri} {'closed' if self._closed else 'open'}>"


@contextlib.asynccontextmanager
async def opened(uri: str, timeout: float) -> AsyncIterator[AsyncDevice]:
    device = AsyncDevice(await asyncio.get_running_loop().run_in_executor(None, open, uri, timeout))
    try:
        yield device
    finally:
        await device.close()
