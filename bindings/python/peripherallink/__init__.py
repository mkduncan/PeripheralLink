"""Talks to devices over TCP, serial ports, USB and more, through the PeripheralLink library in this package.

    with peripherallink.open("tcp:192.0.2.10:9100") as device:
        device.write(b"@ID?\\r\\n")
        print(device.read_until(b"\\r\\n"))

Data is `bytes`, addresses are `str`, and times are seconds. Every failure of a device or of the library is an `Error`.
"""
from __future__ import annotations

import ctypes
import enum
import json
import math
import os
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator
    from contextlib import AbstractAsyncContextManager

    from .aio import AsyncDevice

__all__ = ["Device", "Error", "ErrorCode", "discover", "load_plugin", "open", "open_async", "sdk_version"]


class ErrorCode(enum.IntEnum):
    """The SDK's error codes, as in `pl/error.hpp` and `PL_ERR_...` in `pl/extension_abi.h`."""

    INVALID_ARG = -1
    NOT_FOUND = -2
    ALREADY_OPEN = -3
    NOT_OPEN = -4
    TIMEOUT = -5
    CANCELLED = -6
    BUSY = -7
    PERMISSION_DENIED = -8
    IO = -9
    DISCONNECTED = -10
    STALLED = -11
    UNSUPPORTED = -12
    BUFFER_TOO_SMALL = -13
    SCHEMA_INVALID = -14
    PROTOCOL = -15
    SECURITY = -16
    RESOURCE_LIMIT = -17
    VERSION_MISMATCH = -18
    FLOW_DEADLOCK = -19
    DEVICE_REMOVED = -20
    DELIVERY_INDETERMINATE = -22
    INTERNAL = -99


class Error(Exception):
    """`code` says what failed, `os_error` is the number that the system gave, or 0."""

    def __init__(self, code: int, message: str, os_error: int = 0) -> None:
        try:
            self.code: int = ErrorCode(code)
        except ValueError:
            self.code = code  # a plugin can return what it likes
        self.os_error = os_error
        super().__init__(f"{getattr(self.code, 'name', self.code)}: {message}")


_handle = ctypes.c_void_p
_size_p = ctypes.POINTER(ctypes.c_size_t)
_FUNCTIONS = {
    "pl_abi_version": (ctypes.c_uint32, []),
    "pl_sdk_version": (ctypes.c_char_p, []),
    "pl_context_create": (ctypes.c_int32, [ctypes.POINTER(_handle)]),
    "pl_load_plugin": (ctypes.c_int32, [_handle, ctypes.c_char_p]),
    "pl_discover_json": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_char_p, _size_p]),
    "pl_connect_uri": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(_handle)]),
    "pl_device_close": (None, [_handle]),
    "pl_stream_write": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_size_t, _size_p, ctypes.c_uint32]),
    "pl_stream_read": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_size_t, _size_p, ctypes.c_uint32]),
    "pl_stream_drain": (ctypes.c_int32, [_handle, ctypes.c_uint32]),
    "pl_datagram_send": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_uint32]),
    "pl_datagram_receive": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_size_t, _size_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]),
    "pl_device_capabilities_json": (ctypes.c_int32, [_handle, ctypes.c_char_p, _size_p]),
    "pl_device_query_json": (ctypes.c_int32, [_handle, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, _size_p, ctypes.c_uint32]),
    "pl_last_error_json": (None, [_handle, ctypes.c_char_p, _size_p]),
}


def _load() -> ctypes.CDLL:
    name = {"win32": "peripherallink_c.dll", "darwin": "libperipherallink_c.dylib"}.get(sys.platform, "libperipherallink_c.so")
    library = ctypes.CDLL(str(Path(__file__).with_name(name)))
    for function, (result, arguments) in _FUNCTIONS.items():
        getattr(library, function).restype = result
        getattr(library, function).argtypes = arguments
    if library.pl_abi_version() != 1:
        raise ImportError(f"{name} has version {library.pl_abi_version()} of the C interface, and this package needs version 1")
    return library


_lib = _load()
_context = _handle()
# It lives as long as the process: a plugin that is loaded once serves every device that is opened later.
if _lib.pl_context_create(ctypes.byref(_context)) != 0:
    raise ImportError("the PeripheralLink library could not be started")


def _json_from(function, *arguments) -> tuple[int, str]:
    size = ctypes.c_size_t(65536)
    while True:
        buffer = ctypes.create_string_buffer(size.value)
        status = function(*arguments, buffer, ctypes.byref(size))
        if status != ErrorCode.BUFFER_TOO_SMALL:
            return status or 0, buffer.value.decode("utf-8", "replace")  # a path in a message can have another encoding
        size.value += 4096  # what it describes can have grown until the next call


def _check(status: int, doing: str) -> None:
    if status == 0:
        return
    details = json.loads(_json_from(_lib.pl_last_error_json, _context)[1] or "{}")
    # Not every failure leaves a message, and then the last one is about something else.
    if details.get("code") != status:
        details = {}
    message = details.get("message")
    raise Error(status, f"{doing}: {message}" if message else doing, details.get("os_error", 0))


def _milliseconds(timeout: float) -> int:
    if not 0 <= timeout <= 300:
        raise ValueError("timeout must be between 0 and 300 seconds")
    return max(1, math.ceil(timeout * 1000))  # for the library, 0 means its default


def _left(until: float) -> int:
    return _milliseconds(min(max(until - time.monotonic(), 0), 300))


def _encoded(text: str, what: str, encoding: str = "utf-8") -> bytes:
    if not isinstance(text, str):
        raise TypeError(f"{what} must be str, not {type(text).__name__}")
    if "\0" in text:
        raise ValueError(f"{what} must not contain a null character")
    return text.encode(encoding)


class Device:
    """An open device, made by `open()`. One thread can write while another one reads.

    Two reads, or two writes, go one after another. What a device cannot do is an `Error` with the code `UNSUPPORTED`,
    which names the transport.
    """

    def __init__(self, uri: str, handle: ctypes.c_void_p) -> None:
        self.uri = uri
        self._handle: ctypes.c_void_p | None = handle
        self._reading, self._writing, self._asking = threading.Lock(), threading.Lock(), threading.Lock()
        self._unread = bytearray()  # what has come behind the end that read_until() was looking for
        capabilities = json.loads(_json_from(_lib.pl_device_capabilities_json, handle)[1] or "[]")
        self._datagrams = "datagram" in capabilities and "stream" not in capabilities

    def write(self, data: bytes, timeout: float = 5.0) -> None:
        """Returns when all of `data` is written. A text has to be encoded first. Over UDP, it is one datagram."""
        data = bytes(memoryview(data))  # which refuses a str and an int
        written, count = 0, ctypes.c_size_t()
        until = time.monotonic() + _milliseconds(timeout) / 1000
        with self._writing:
            if self._datagrams:
                status = _lib.pl_datagram_send(self._open_handle(), data, len(data), None, _left(until))
                return _check(status, f"sending a datagram of {len(data)} bytes to {self.uri}")
            while written < len(data):
                status = _lib.pl_stream_write(self._open_handle(), data[written:], len(data) - written, ctypes.byref(count), _left(until))
                _check(status, f"writing to {self.uri}, after {written} of {len(data)} bytes")
                written += count.value
                if written < len(data) and time.monotonic() >= until:
                    raise Error(ErrorCode.TIMEOUT, f"writing to {self.uri}, after {written} of {len(data)} bytes")

    def read(self, size: int = 65536, timeout: float = 5.0) -> bytes:
        """Returns what has come, at most `size` bytes, as soon as there is something. A reply can come in several pieces.

        Over UDP, it returns one datagram, whole whatever `size` is. That can be an empty one.
        """
        if size < 1:
            raise ValueError("size must be at least 1")
        until = time.monotonic() + _milliseconds(timeout) / 1000
        with self._reading:
            if self._datagrams:
                return self._receive(65536, until, f"reading from {self.uri}")
            if not self._unread:
                self._unread += self._receive(size, until, f"reading from {self.uri}")
            return self._take(size)

    def read_until(self, end: bytes = b"\r\n", timeout: float = 5.0) -> bytes:
        """Returns what has come up to and including `end`. What comes after it is for the next read.

        If the end does not come in time, nothing is lost either: the next read begins with what has come.
        """
        end = bytes(memoryview(end))
        if not end:
            raise ValueError("end must not be empty")
        self._need_a_stream("read_until")
        until = time.monotonic() + _milliseconds(timeout) / 1000
        with self._reading:
            looked_at, again = 0, False
            while (at := self._unread.find(end, looked_at)) < 0:
                looked_at = max(0, len(self._unread) - len(end) + 1)
                self._unread += self._receive(65536, until, f"waiting for {end!r} from {self.uri}, after {len(self._unread)} bytes", again)
                again = True
            return self._take(at + len(end))

    def read_exactly(self, size: int, timeout: float = 5.0) -> bytes:
        """Returns `size` bytes. If they do not all come in time, the next read begins with those that have."""
        if size < 1:
            raise ValueError("size must be at least 1")
        self._need_a_stream("read_exactly")
        until = time.monotonic() + _milliseconds(timeout) / 1000
        with self._reading:
            again = False
            while (missing := size - len(self._unread)) > 0:
                self._unread += self._receive(missing, until, f"reading from {self.uri}, after {size - missing} of {size} bytes", again)
                again = True
            return self._take(size)

    def lines(self, end: bytes = b"\r\n", timeout: float | None = None) -> Iterator[bytes]:
        """Each line that comes, with its end: `for line in device.lines():`. Without a `timeout` it waits for the next one as long as it takes."""
        while True:
            try:
                line = self.read_until(end, 0.5 if timeout is None else timeout)  # a wait that is not longer, so that Ctrl+C ends it
            except Error as error:
                if timeout is None and error.code == ErrorCode.TIMEOUT:
                    continue
                raise
            yield line

    def flush(self, timeout: float = 5.0) -> None:
        """Returns when all that was written has left this computer, as far as the system knows."""
        with self._writing:
            _check(_lib.pl_stream_drain(self._open_handle(), _milliseconds(timeout)), f"flushing {self.uri}")

    @property
    def dtr(self) -> bool:
        """The output DTR of a serial port. It can be set: `device.dtr = True`."""
        return self._ask(self._asking, "get_modem_lines")["dtr"]

    @dtr.setter
    def dtr(self, on: bool) -> None:
        self._ask(self._asking, "set_modem_lines", dtr=bool(on))

    @property
    def rts(self) -> bool:
        """The output RTS of a serial port. It can be set, unless the port uses it for its flow control."""
        return self._ask(self._asking, "get_modem_lines")["rts"]

    @rts.setter
    def rts(self, on: bool) -> None:
        self._ask(self._asking, "set_modem_lines", rts=bool(on))

    @property
    def cts(self) -> bool:
        """The input CTS of a serial port, as the device sets it."""
        return self._ask(self._asking, "get_modem_lines")["cts"]

    @property
    def dsr(self) -> bool:
        """The input DSR of a serial port, as the device sets it."""
        return self._ask(self._asking, "get_modem_lines")["dsr"]

    def send_break(self, seconds: float = 0.25) -> None:
        """Holds the line of a serial port in the break state, for at most 5 seconds."""
        if not 0 < seconds <= 5:
            raise ValueError("seconds must be more than 0 and at most 5")
        self._ask(self._writing, "send_break", duration_ms=_milliseconds(seconds))

    def set_speed(self, baud_rate: int, *, data_bits: int | None = None, parity: str | None = None,
                  stop_bits: float | None = None, flow_control: str | None = None) -> None:
        """Changes the speed of an open serial port, and what else is given. If something was just written, `flush()` first.

        `parity` is "N", "E", "O", "M" or "S", and `flow_control` is "none", "rtscts", "xonxoff" or "dtrdsr". What the
        port cannot do is an `Error`, and then nothing has changed.
        """
        settings = {"baud_rate": baud_rate, "data_bits": data_bits, "parity": parity, "stop_bits": stop_bits, "flow_control": flow_control}
        self._ask(self._writing, "set_line_settings", **{name: value for name, value in settings.items() if value is not None})

    def close(self) -> None:
        """Closes the device. A call that still waits in another thread ends first."""
        with self._reading, self._writing, self._asking:
            handle, self._handle = self._handle, None
            self._unread.clear()
            if handle:
                _lib.pl_device_close(handle)

    def _receive(self, most: int, until: float, doing: str, again: bool = False) -> bytes:
        """`again`: something has come since the call began, so that it does not look once more when its time is over."""
        if again and time.monotonic() >= until:
            raise Error(ErrorCode.TIMEOUT, doing)
        buffer, count = ctypes.create_string_buffer(most), ctypes.c_size_t()
        while True:
            if self._datagrams:
                status = _lib.pl_datagram_receive(self._open_handle(), buffer, most, ctypes.byref(count), None, 0, _left(until))
            else:
                status = _lib.pl_stream_read(self._open_handle(), buffer, most, ctypes.byref(count), _left(until))
            _check(status, doing)
            if count.value or self._datagrams:
                return buffer.raw[: count.value]
            if time.monotonic() >= until:
                raise Error(ErrorCode.TIMEOUT, doing)

    def _take(self, size: int) -> bytes:
        taken = bytes(self._unread[:size])
        del self._unread[:size]
        return taken

    def _need_a_stream(self, method: str) -> None:
        if self._datagrams:
            raise Error(ErrorCode.UNSUPPORTED, f"{method}() on {self.uri}: the {self.uri.partition(':')[0]} transport carries datagrams, and read() returns a whole one")

    def _ask(self, lock: threading.Lock, action: str, **arguments: object) -> dict:
        answer, size = ctypes.create_string_buffer(65536), ctypes.c_size_t(65536)
        with lock:
            status = _lib.pl_device_query_json(self._open_handle(), action.encode("ascii"), json.dumps(arguments).encode("ascii"),
                                               answer, ctypes.byref(size), 10000)
            _check(status, f"{action} on {self.uri}")
        return json.loads(answer.value)

    def _open_handle(self) -> ctypes.c_void_p:
        if not self._handle:
            raise Error(ErrorCode.NOT_OPEN, f"{self.uri} is closed")
        return self._handle

    def __enter__(self) -> Device:
        return self

    def __exit__(self, *_exception: object) -> None:
        self.close()

    def __del__(self) -> None:
        if getattr(self, "_handle", None):
            self.close()

    def __repr__(self) -> str:
        return f"<peripherallink.Device {self.uri} {'open' if self._handle else 'closed'}>"


def open(uri: str, timeout: float = 5.0) -> Device:
    """Opens the device with this address, such as `tcp:192.0.2.10:9100`, `udp:192.0.2.10:9100` or `serial:COM3@115200,8N1,none`."""
    handle = _handle()
    _check(_lib.pl_connect_uri(_context, _encoded(uri, "uri"), _milliseconds(timeout), ctypes.byref(handle)), f"opening {uri}")
    return Device(uri, handle)


def open_async(uri: str, timeout: float = 5.0) -> AbstractAsyncContextManager[AsyncDevice]:
    """Opens a device for a program with `asyncio`, which can wait for many devices at once in one thread.

        async with peripherallink.open_async("tcp:192.0.2.10:9100") as device:
            await device.write(b"@ID?\\r\\n")
            print(await device.read_until(b"\\r\\n"))
    """
    from .aio import opened  # only a program that needs it loads asyncio

    return opened(uri, timeout)


def discover() -> list[dict]:
    """The devices that the providers find, simulated ones included.

    Each has one or more `bindings`, and the `scheme` and the `locator` of a binding, with a colon between them, are its
    address for `open()`.
    """
    status, found = _json_from(_lib.pl_discover_json, _context, None)
    _check(status, "looking for devices")
    return json.loads(found)


def load_plugin(path: str | os.PathLike[str]) -> None:
    """Loads a provider plugin. From then on `open()` knows its addresses."""
    encoding = "mbcs" if sys.platform == "win32" else sys.getfilesystemencoding()
    _check(_lib.pl_load_plugin(_context, _encoded(os.fspath(path), "path", encoding)), f"loading {path}")


def sdk_version() -> str:
    return _lib.pl_sdk_version().decode("ascii")
