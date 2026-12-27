"""Talks to devices over TCP, serial ports, USB and more, through the PeripheralLink library in this package.

    with peripherallink.open("tcp:192.0.2.10:9100") as device:
        device.write(b"@ID?\\r\\n")
        print(device.read())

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

__all__ = ["Device", "Error", "ErrorCode", "discover", "load_plugin", "open", "sdk_version"]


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
    # Not every failure leaves a message, and another thread can have failed since.
    if details.get("code") != status:
        details = {}
    message = details.get("message")
    raise Error(status, f"{doing}: {message}" if message else doing, details.get("os_error", 0))


def _milliseconds(timeout: float) -> int:
    if not 0 <= timeout <= 300:
        raise ValueError("timeout must be between 0 and 300 seconds")
    return max(1, math.ceil(timeout * 1000))  # for the library, 0 means its default


def _encoded(text: str, what: str, encoding: str = "utf-8") -> bytes:
    if not isinstance(text, str):
        raise TypeError(f"{what} must be str, not {type(text).__name__}")
    if "\0" in text:
        raise ValueError(f"{what} must not contain a null character")
    return text.encode(encoding)


class Device:
    """An open device, made by `open()`. It can be used from several threads, one call after another."""

    def __init__(self, uri: str, handle: ctypes.c_void_p) -> None:
        self.uri = uri
        self._handle: ctypes.c_void_p | None = handle
        self._lock = threading.Lock()

    def write(self, data: bytes, timeout: float = 5.0) -> None:
        """Returns when all of `data` is written. A text has to be encoded first."""
        data = bytes(memoryview(data))  # which refuses a str and an int
        written, count = 0, ctypes.c_size_t()
        until = time.monotonic() + _milliseconds(timeout) / 1000
        with self._lock:
            while written < len(data):
                left = min(max(until - time.monotonic(), 0), 300)
                status = _lib.pl_stream_write(self._open_handle(), data[written:], len(data) - written, ctypes.byref(count), _milliseconds(left))
                _check(status, f"writing to {self.uri}, after {written} of {len(data)} bytes")
                written += count.value
                if written < len(data) and time.monotonic() >= until:
                    raise Error(ErrorCode.TIMEOUT, f"writing to {self.uri}, after {written} of {len(data)} bytes")

    def read(self, size: int = 65536, timeout: float = 5.0) -> bytes:
        """Returns what has come, at most `size` bytes, as soon as there is something. A reply can come in several pieces."""
        if size < 1:
            raise ValueError("size must be at least 1")
        buffer, count = ctypes.create_string_buffer(size), ctypes.c_size_t()
        until = time.monotonic() + _milliseconds(timeout) / 1000
        with self._lock:
            while not count.value:
                left = min(max(until - time.monotonic(), 0), 300)
                _check(_lib.pl_stream_read(self._open_handle(), buffer, size, ctypes.byref(count), _milliseconds(left)), f"reading from {self.uri}")
                if not count.value and time.monotonic() >= until:
                    raise Error(ErrorCode.TIMEOUT, f"reading from {self.uri}")
        return buffer.raw[: count.value]

    def close(self) -> None:
        """Closes the device. A call that still waits in another thread ends first."""
        with self._lock:
            handle, self._handle = self._handle, None
            if handle:
                _lib.pl_device_close(handle)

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
    """Opens the device with this address, such as `tcp:192.0.2.10:9100` or `serial:COM3@115200,8N1,none`."""
    handle = _handle()
    _check(_lib.pl_connect_uri(_context, _encoded(uri, "uri"), _milliseconds(timeout), ctypes.byref(handle)), f"opening {uri}")
    return Device(uri, handle)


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
