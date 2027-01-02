#!/usr/bin/env python3
"""
Verify `pl-cli terminal <device>`, with which a user types to a device and sees at once what it says. The devices are
plain Python sockets and terminals. The console is a pseudo terminal, or on Windows a console window that is not shown.

1. 100,000 random bytes each way arrive unchanged if input and output are pipes, over TCP and (POSIX) a serial port.
2. A key reaches the device within 50 ms while the device sends 1 MB/s, and while it says nothing.
3. Every key goes to the device, Ctrl+C included; the Enter key sends what --line-end says; Ctrl+] ends the session.
4. The console has its settings back after every kind of end, also when the program is killed on Windows. When it is
   killed on Linux or macOS, `stty sane` brings them back, as the README says.
5. A session recorded with --record is served by `serve --any-order` afterwards, also one that Ctrl+C has ended.
6. --hex, --time and --echo; what cannot work says so; what did not reach the device is reported.
"""
from __future__ import annotations

import json
import os
import random
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WINDOWS = os.name == "nt"
if WINDOWS:
    import ctypes
    import msvcrt
    from ctypes import wintypes
else:
    import termios

BYTES = 100_000
KEYS = 200
KEY_LIMIT_S = 0.050
# Where a machine with other work now and then stops a process for longer than that.
KEYS_THAT_MAY_BE_LATE = KEYS // 50
# repeat_tests.py takes the processors away for longer than the limits of this test. It counts then what is lost, not what is late.
UNDER_LOAD = "PL_TEST_UNDER_LOAD" in os.environ
# How long the end of a session may take that waits for nothing. A busy Windows machine has needed 1.9 seconds.
ENDS_S = 20


# ---------------------------------------------------------------- devices

class Device:
    """A device with one connection. `received` grows while the test goes on, with the time at which each byte came."""

    def __init__(self, transport: str = "tcp", small_buffer: bool = False) -> None:
        self.received, self.times = b"", []
        self._came = threading.Condition()
        self._socket: socket.socket | None = None
        self._fd = -1
        self._open = threading.Event()
        self.gone = threading.Event()
        if transport == "tcp":
            self._server = socket.create_server(("127.0.0.1", 0))
            if small_buffer:
                self._server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            self.uri = f"tcp:127.0.0.1:{self._server.getsockname()[1]}"
        else:
            self._fd, self._port = os.openpty()
            self.uri = f"serial:{os.ttyname(self._port)}@115200,8N1,none"
            self._server = None
            self._open.set()
        self.reads = threading.Event()
        self.reads.set()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        if self._server:
            try:
                self._socket, _ = self._server.accept()
            except OSError:
                return
            self._socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._open.set()
        while True:
            self.reads.wait()
            try:
                data = self._socket.recv(65536) if self._socket else os.read(self._fd, 65536)
            except OSError:
                data = b""
            if not data:
                self.gone.set()
                return
            with self._came:
                self.received += data
                self.times += [time.perf_counter()] * len(data)
                self._came.notify_all()

    def send(self, data: bytes) -> None:
        assert self._open.wait(ENDS_S), "nobody has connected"
        if self._socket:
            self._socket.sendall(data)
            return
        while data:
            data = data[os.write(self._fd, data):]

    def wait_for(self, size: int, wait_s: float = ENDS_S) -> bytes:
        with self._came:
            assert self._came.wait_for(lambda: len(self.received) >= size, wait_s), f"{len(self.received)} of {size} bytes: {self.received[-100:]!r}"
            return self.received

    def close(self) -> None:
        self.reads.set()
        for end in (self._socket, self._server):
            if end:
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                end.close()
        if self._fd >= 0:
            os.close(self._port)
            os.close(self._fd)
            self._fd = -1

    def __enter__(self) -> Device:
        return self

    def __exit__(self, *_exception: object) -> None:
        self.close()


# ---------------------------------------------------------------- consoles

class PosixConsole:
    """The two sides of a pseudo terminal: what a user types and sees, and what a program has as its console."""

    def __init__(self) -> None:
        self._user, self.program = os.openpty()
        self.shown = bytearray()  # which grows without being copied each time: macOS hands over a kilobyte at a time
        self._came = threading.Condition()
        self.before = self.settings()
        self._thread = threading.Thread(target=self._look, daemon=True)
        self._thread.start()

    def settings(self) -> list:
        mode = termios.tcgetattr(self.program)
        if hasattr(termios, "PENDIN"):  # macOS sets it on its own
            mode[3] &= ~termios.PENDIN
        return mode

    def _look(self) -> None:
        while True:
            try:
                data = os.read(self._user, 65536)
            except OSError:
                return
            if not data:
                return
            with self._came:
                self.shown += data
                self._came.notify_all()

    def type(self, data: bytes) -> None:
        os.write(self._user, data)

    def wait_for(self, text: bytes, wait_s: float = ENDS_S) -> None:
        with self._came:
            assert self._came.wait_for(lambda: text in self.shown, wait_s), f"{text!r} is not shown: {self.shown[-300:]!r}"

    def start(self, command: list[str]) -> subprocess.Popen:
        return subprocess.Popen(command, stdin=self.program, stdout=self.program, stderr=subprocess.PIPE)

    def close(self) -> None:
        os.close(self.program)
        self._thread.join(ENDS_S)
        os.close(self._user)


if WINDOWS:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.WriteConsoleInputW.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    kernel32.ReadConsoleOutputCharacterW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    kernel32.SetConsoleOutputCP.argtypes = [wintypes.UINT]

    class ScreenInfo(ctypes.Structure):
        _fields_ = [("columns", wintypes.SHORT), ("rows", wintypes.SHORT), ("cursor_column", wintypes.SHORT), ("cursor_row", wintypes.SHORT),
                    ("attributes", wintypes.WORD), ("window", wintypes.SMALL_RECT), ("largest", wintypes.SHORT * 2)]

    kernel32.GetConsoleScreenBufferInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(ScreenInfo)]

    class KeyRecord(ctypes.Structure):
        _fields_ = [("kind", wintypes.WORD), ("down", wintypes.BOOL), ("repeat", wintypes.WORD), ("key", wintypes.WORD),
                    ("scan", wintypes.WORD), ("character", wintypes.WCHAR), ("state", wintypes.DWORD)]

    class WindowsConsole:
        """The console of this process. One process has one."""

        def __init__(self) -> None:
            everything, share, existing = 0xC0000000, 3, 3
            self._input = kernel32.CreateFileW("CONIN$", everything, share, None, existing, 0, None)
            self._output = kernel32.CreateFileW("CONOUT$", everything, share, None, existing, 0, None)
            self.program = msvcrt.open_osfhandle(self._input, os.O_RDWR)
            self._screen = msvcrt.open_osfhandle(self._output, os.O_RDWR)
            kernel32.SetConsoleOutputCP(437)
            self.before = self.settings()

        def settings(self) -> list:
            modes = []
            for handle in (self._input, self._output):
                mode = wintypes.DWORD()
                assert kernel32.GetConsoleMode(handle, ctypes.byref(mode)), ctypes.WinError(ctypes.get_last_error())
                modes.append(mode.value)
            return [*modes, kernel32.GetConsoleOutputCP()]

        def type(self, data: bytes) -> None:
            records = []
            for character in data.decode("utf-8"):
                ctrl = 0x0008 if ord(character) < 32 and character not in "\r\t\b\x1b" else 0
                key = 0x20 if character == "\0" else ord(character) + 64 if ctrl and ord(character) <= 26 else 0
                records += [KeyRecord(1, down, 1, key, 0, character, ctrl) for down in (True, False)]
            done = wintypes.DWORD()
            assert kernel32.WriteConsoleInputW(self._input, (KeyRecord * len(records))(*records), len(records), ctypes.byref(done))

        @property
        def shown(self) -> bytes:
            """The last 100 lines."""
            info, n = ScreenInfo(), wintypes.DWORD()
            assert kernel32.GetConsoleScreenBufferInfo(self._output, ctypes.byref(info)), ctypes.WinError(ctypes.get_last_error())
            first = max(info.cursor_row - 99, 0)
            size = info.columns * (info.cursor_row + 1 - first)
            text = ctypes.create_unicode_buffer(size + 1)
            kernel32.ReadConsoleOutputCharacterW(self._output, text, size, first << 16, ctypes.byref(n))
            return text.value.encode("utf-8")

        def wait_for(self, text: bytes, wait_s: float = ENDS_S) -> None:
            until = time.monotonic() + wait_s
            while text not in self.shown:
                assert time.monotonic() < until, f"{text!r} is not shown: {self.shown.split()[-20:]}"
                time.sleep(0.02)

        def start(self, command: list[str]) -> subprocess.Popen:
            return subprocess.Popen(command, stdin=self.program, stdout=self._screen, stderr=subprocess.PIPE,
                                    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)

        def close(self) -> None:
            pass


def make_console():
    return WindowsConsole() if WINDOWS else PosixConsole()


def device_for(transport) -> Device:
    """A new stand-in, or the device that another test has given. `test_on_a_device.py` uses the tests below with its own."""
    return Device(transport) if isinstance(transport, str) else transport


# ---------------------------------------------------------------- sessions

class Session:
    """A running `pl-cli terminal`. Its messages come over the standard error output, one JSON object in each line."""

    def __init__(self, command: list[str], device: Device, *options: str, console=None) -> None:
        line = [*command, "--json", "terminal", device.uri, *options]
        if console:
            self.process = console.start(line)
        else:
            self.process = subprocess.Popen(line, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ready = self.process.stderr.readline()
        assert ready.strip() and json.loads(ready).get("event") == "ready", ready + self.process.stderr.read()

    def end(self, wait_s: float = ENDS_S) -> tuple[int, dict]:
        """Its exit code and its last message."""
        kill = threading.Timer(wait_s, self.process.kill)
        kill.start()
        text = self.process.stderr.read()
        code = self.process.wait()
        in_time = kill.is_alive()
        kill.cancel()
        assert in_time, f"the session has not ended within {wait_s} s"
        return code, json.loads(text) if text.strip() else {}


def test_bytes_arrive_unchanged(command: list[str], transport) -> None:
    rng = random.Random(0x7E51)
    typed, said = rng.randbytes(BYTES), rng.randbytes(BYTES)
    with device_for(transport) as device:
        session = Session(command, device, "--timeout", "3000")
        shown = []
        reader = threading.Thread(target=lambda: shown.append(session.process.stdout.read()))
        speaker = threading.Thread(target=device.send, args=(said,))
        reader.start()
        speaker.start()
        session.process.stdin.write(typed)
        session.process.stdin.close()
        code, end = session.end(60)
        reader.join()
        speaker.join()
        assert code == 0 and end["ended_by"] == "input" and end["tx_bytes"] == end["rx_bytes"] == BYTES, (code, end)
        assert device.wait_for(BYTES) == typed, "the device got something else than what was typed"
        assert shown[0] == said, "something else was shown than what the device said"
    print(f"[test_cli_terminal] TERMINAL_UNCHANGED_OK transport={transport} bytes_each_way={BYTES}")


def test_a_key_is_not_held_up(command: list[str], console, transport, bytes_per_s: int) -> None:
    line = b"0123456789 abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n"
    stop = threading.Event()
    sent = [0]
    with device_for(transport) as device:
        session = Session(command, device, console=console)

        def speak() -> None:
            began = time.perf_counter()
            while not stop.is_set():
                owed = int((time.perf_counter() - began) * bytes_per_s) - sent[0]
                if owed >= len(line):
                    piece = line * (owed // len(line))
                    try:
                        device.send(piece)
                    except OSError:
                        return
                    sent[0] += len(piece)
                time.sleep(0.005)

        speaker = threading.Thread(target=speak)
        if bytes_per_s:
            speaker.start()
        time.sleep(0.5)
        rng = random.Random(1)
        typed_at = []
        began = time.perf_counter()
        for n in range(KEYS):
            time.sleep(rng.uniform(0.005, 0.025))
            typed_at.append(time.perf_counter())
            console.type(bytes([ord("a") + n % 26]))
        lasted = time.perf_counter() - began
        got = device.wait_for(KEYS)
        stop.set()
        if bytes_per_s:
            speaker.join()
        console.type(b"\x1d")
        code, end = session.end()
        assert code == 0 and end["ended_by"] == "user", (code, end)
        assert got == bytes(ord("a") + n % 26 for n in range(KEYS)), got
        delays = sorted(came - typed for typed, came in zip(typed_at, device.times))
        late = sum(delay > KEY_LIMIT_S for delay in delays)
        rate = sent[0] / (lasted + 0.5)
        figures = f"keys={KEYS} median_ms={delays[KEYS // 2] * 1000:.1f} longest_ms={delays[-1] * 1000:.1f} later_than_50ms={late} device_sent_mb_per_s={rate / 1e6:.2f}"
        assert UNDER_LOAD or late <= KEYS_THAT_MAY_BE_LATE, figures
        assert UNDER_LOAD or rate >= bytes_per_s * 0.9, f"the program did not keep up: {figures}"
    print(f"[test_cli_terminal] TERMINAL_KEY_DELAY_OK transport={transport} {figures}")


def test_keys_and_line_ends(command: list[str], console, transport="tcp") -> None:
    for option, wanted in ((None, b"\r\n"), ("cr", b"\r"), ("lf", b"\n"), ("crlf", b"\r\n"), ("none", b"")):
        with device_for(transport) as device:
            session = Session(command, device, *(["--line-end", option] if option else []), console=console)
            assert console.settings() != console.before, "the console still waits for whole lines"
            typed = b"A\x00\x03\x1a\x11\x13\x04" + "\u00e9".encode() + b"\rB"
            console.type(typed)
            wanted_bytes = typed.replace(b"\r", wanted)
            assert device.wait_for(len(wanted_bytes)) == wanted_bytes, (option, device.received)
            device.send(b"welcome-" + str(option).encode() + b"\r\n")
            console.wait_for(b"welcome-" + str(option).encode())
            console.type(b"\x1d")
            code, end = session.end()
            assert code == 0 and end["ended_by"] == "user", (code, end)
            assert device.gone.wait(ENDS_S) and device.received == wanted_bytes, device.received
    print("[test_cli_terminal] TERMINAL_KEYS_OK ctrl_c=sent line_ends=default,cr,lf,crlf,none ctrl_bracket=ends")


def children_of(pid: int) -> str:
    """Those that pl-cli starts. Windows soon gives the number of a process that has ended to another one, which then seems to have its children."""
    query = (f"Get-CimInstance Win32_Process -Filter 'ParentProcessId = {pid}' | Where-Object {{ $_.CommandLine -like '*--keep-console*' }} | "
             "ForEach-Object { $_.CommandLine }")
    # Not in the console of the test: PowerShell changes its settings.
    return subprocess.run(["powershell", "-NoProfile", "-Command", query], capture_output=True, text=True, timeout=120, check=True,
                          creationflags=subprocess.CREATE_NO_WINDOW).stdout.strip()


def test_the_console_is_restored(command: list[str], console, transport="tcp") -> None:
    def device_leaves(_session: Session, device: Device) -> None:
        device.close()

    def user_leaves(_session: Session, _device: Device) -> None:
        console.type(b"\x1d")

    def signalled(*which: int):
        def send(session: Session, _device: Device) -> None:
            for n, one in enumerate(which):
                time.sleep(0.2 * n)
                session.process.send_signal(one)
        return send

    def killed(session: Session, _device: Device) -> None:
        session.process.kill()

    ends = {"user": user_leaves, "device": device_leaves, "killed": killed}
    if not isinstance(transport, str):
        del ends["device"]  # it has to last for the other ends
    if WINDOWS:
        ends["ctrl_c"] = signalled(signal.CTRL_BREAK_EVENT)
    else:
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"):
            ends[name] = signalled(getattr(signal, name))
    for name, leave in ends.items():
        with device_for(transport) as device:
            session = Session(command, device, console=console)
            assert console.settings() != console.before, name
            console.type(b"x")
            device.wait_for(1)
            if WINDOWS and name == "killed":
                assert "--keep-console" in children_of(session.process.pid), "nobody would restore the console"
            leave(session, device)
            code, end = session.end()
            if name == "killed":
                assert code != 0, code
                if not WINDOWS:
                    assert console.settings() != console.before, "it is not needed to say what to type after a kill"
                    subprocess.run(["stty", "sane"], stdin=console.program, check=True)
                    now = console.settings()
                    assert now[3] & termios.ICANON and now[3] & termios.ECHO and now[3] & termios.ISIG and now[0] & termios.ICRNL, now
                    termios.tcsetattr(console.program, termios.TCSANOW, console.before)
            else:
                assert code == 0 and end["ended_by"] == (name if name in ("user", "device") else "ctrl_c"), (name, code, end)
            until = time.monotonic() + 10
            while console.settings() != console.before:
                assert time.monotonic() < until, f"{name}: the console was {console.before} and is {console.settings()}"
                time.sleep(0.02)
            if WINDOWS:
                assert not children_of(session.process.pid), f"{name}: a process is left"
    after_a_kill = "restored" if WINDOWS else "stty_sane"
    print(f"[test_cli_terminal] TERMINAL_CONSOLE_RESTORED_OK ends={','.join(ends)} after_a_kill={after_a_kill}")


REPLIES = {b"@ID?\r\n": b"SCALE 7\r\n", b"@WEIGHT?\r\n": b"12.5 KG\r\nSTABLE\r\n", b"\x02\x00\xff\x03\r\n": bytes(range(256))}


def test_a_recording_is_served(command: list[str], folder: Path, transport, console=None) -> None:
    recording = folder / f"terminal-{transport}{'-console' if console else ''}.jsonl"
    with device_for(transport) as device:
        session = Session(command, device, "--record", str(recording), console=console)
        asked = b""
        for request, reply in REPLIES.items():
            if console and request.startswith(b"\x02"):
                continue  # no key sends 0xFF
            asked += request
            if console:
                console.type(request.replace(b"\r\n", b"\r"))
            else:
                session.process.stdin.write(request)
                session.process.stdin.flush()
            device.wait_for(len(asked))
            device.send(reply)
            if console:
                console.wait_for(reply.splitlines()[-1])
            else:
                assert session.process.stdout.read(len(reply)) == reply
        if console:
            session.process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
        else:
            session.process.stdin.close()
        code, end = session.end()
        assert code == 0 and end["file"] == str(recording) and end["entries"] == 2 * asked.count(b"\r\n"), (code, end)
    server = subprocess.Popen([*command, "--json", "serve", str(recording), "--tcp", "127.0.0.1:0", "--any-order"], stdout=subprocess.PIPE)
    try:
        ready = json.loads(server.stdout.readline())
        with socket.create_connection(("127.0.0.1", ready["port"]), timeout=ENDS_S) as program:
            for request, reply in reversed([(q, r) for q, r in REPLIES.items() if q in asked]):
                program.sendall(request)
                got = b""
                while len(got) < len(reply):
                    piece = program.recv(len(reply) - len(got))
                    assert piece, (request, got)
                    got += piece
                assert got == reply, (request, got, reply)
        assert server.wait(ENDS_S) == 0
    finally:
        server.kill()
        server.stdout.close()
    print(f"[test_cli_terminal] TERMINAL_RECORDING_SERVED_OK transport={transport} exchanges={asked.count(bytes([13, 10]))} ended_by={end['ended_by']}")


def test_what_is_shown(command: list[str], console) -> None:
    time_of_day = rb"\[\d\d:\d\d:\d\d\.\d\d\d\] "

    def shown(options: list[str], *pieces: tuple[bytes, bytes]) -> bytes:
        """Each piece comes with the end of what is shown for it. The next one is sent a while after that."""
        with Device() as device:
            session = Session(command, device, *options)
            text = b""
            for piece, end_of_it in pieces:
                device.send(piece)
                while not text.endswith(end_of_it):
                    byte = session.process.stdout.read(1)
                    assert byte, (options, text)
                    text += byte
                time.sleep(0.2)
            device.close()
            code, end = session.end()
            assert code == 0 and end["ended_by"] == "device", (code, end)
            return text + session.process.stdout.read()

    text = shown(["--hex"], (bytes(range(18)), b"10 11"), (b"\xff", b"FF"))
    assert text == b"00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F\n10 11\nFF\n", text
    text = shown(["--time"], (b"one\r\nt", b"] t"), (b"wo\r\n", b"wo\r\n"))
    assert re.fullmatch(time_of_day + rb"one\r\n" + time_of_day + rb"two\r\n", text), text
    text = shown(["--time", "--hex"], (b"AB", b"41 42"), (b"C", b"] 43"))
    assert re.fullmatch(time_of_day + rb"41 42\n" + time_of_day + rb"43\n", text), text
    with Device() as device:
        session = Session(command, device, "--hex", "--echo", "--line-end", "cr")
        session.process.stdin.write(b"GO\r")
        session.process.stdin.flush()
        device.wait_for(3)
        device.send(b"OK")
        code, end = (session.process.stdin.close(), session.end())[1]
        text = session.process.stdout.read()
        assert code == 0 and text == b"> 47 4F 0D\n< 4F 4B\n", (code, end, text)
    with Device() as device:
        session = Session(command, device, "--echo", console=console)
        console.type(b"echo-of-this")
        console.wait_for(b"echo-of-this")
        console.type(b"\x1d")
        assert session.end()[0] == 0
    print("[test_cli_terminal] TERMINAL_SHOWN_OK hex time echo")


def test_what_cannot_work(command: list[str], folder: Path) -> None:
    def fails(code: int, message: str, *args: str) -> None:
        r = subprocess.run([*command, "--json", "terminal", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        assert r.returncode == code and message in json.loads(r.stderr)["error"] and not r.stdout, (args, r)

    fails(2, "Usage: pl-cli terminal")
    fails(2, "cr, lf, crlf or none", "sim-tcp:192.0.2.10:9100", "--line-end", "both")
    fails(4, "stream of bytes", "udp:127.0.0.1:9")
    fails(2, "Cannot write to", "sim-tcp:192.0.2.10:9100", "--record", str(folder / "no-such-folder" / "a.jsonl"))
    unused = folder / "unused.jsonl"
    r = subprocess.run([*command, "--json", "--timeout", "100", "terminal", "sim-tcp:192.0.2.10:9100", "--record", str(unused)],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert r.returncode == 0 and "Nothing was recorded" in json.loads(r.stderr.splitlines()[-1])["warning"] and not unused.exists(), r

    # A device that takes nothing more: what did not reach it is reported, and not recorded.
    typed = bytes(range(256)) * 62_500
    recording = folder / "takes-nothing-more.jsonl"
    with Device(small_buffer=True) as device:
        device.reads.clear()
        session = Session(command, device, "--timeout", "700", "--record", str(recording))
        session.process.stdout.close()

        def write() -> None:
            try:
                session.process.stdin.write(typed)
                session.process.stdin.close()
            except OSError:
                pass

        writer = threading.Thread(target=write)
        writer.start()
        code, end = session.end()
        writer.join()
        assert code == 1 and "did not reach the device: it took nothing for 700 ms" in end["error"], (code, end)
        assert 0 < end["tx_bytes"] < len(typed), end
    recorded = b"".join(bytes.fromhex(json.loads(line).get("payload_hex", "")) for line in recording.read_text(encoding="utf-8").splitlines())
    assert recorded == typed[: end["tx_bytes"]], (len(recorded), end)
    print(f"[test_cli_terminal] TERMINAL_ERRORS_OK taken={end['tx_bytes']} recorded={len(recorded)}")


def test_with_a_console(command: list[str], folder: Path) -> None:
    console = make_console()
    try:
        test_keys_and_line_ends(command, console)
        test_a_key_is_not_held_up(command, console, "tcp", 0)
        test_a_key_is_not_held_up(command, console, "tcp", 1_000_000)
        if not WINDOWS:
            test_a_key_is_not_held_up(command, console, "pty", 0)
        test_the_console_is_restored(command, console)
        test_a_recording_is_served(command, folder, "tcp", console)
        test_what_is_shown(command, console)
    finally:
        console.close()


def in_a_console(command: list[str], folder: Path) -> None:
    """On Windows, this file runs again with a console of its own, because the one it has can be shared or missing."""
    report = folder / "console.txt"
    hidden = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=subprocess.SW_HIDE)
    r = subprocess.run([sys.executable, __file__, "--console", str(report), *command], creationflags=subprocess.CREATE_NEW_CONSOLE,
                       startupinfo=hidden, timeout=600)
    print(report.read_text(encoding="utf-8"), end="")
    assert r.returncode == 0, "the tests with a console have failed"


def run(command: list[str]) -> None:
    """`command` is pl-cli, or what starts it."""
    with tempfile.TemporaryDirectory(prefix="pl-terminal-") as td:
        folder = Path(td)
        for transport in ("tcp",) if WINDOWS else ("tcp", "pty"):
            test_bytes_arrive_unchanged(command, transport)
            test_a_recording_is_served(command, folder, transport)
        test_what_cannot_work(command, folder)
        (in_a_console if WINDOWS else test_with_a_console)(command, folder)
    print("[test_cli_terminal] TERMINAL_ALL_OK")


def main() -> int:
    if len(sys.argv) >= 4 and sys.argv[1] == "--console":
        import contextlib
        import traceback
        report = Path(sys.argv[2])
        with report.open("w", encoding="utf-8") as out, contextlib.redirect_stdout(out):
            try:
                test_with_a_console(sys.argv[3:], report.parent)
            except BaseException:
                traceback.print_exc(file=out)
                return 1
        return 0
    if len(sys.argv) < 2:
        print("Usage: test_cli_terminal.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    run([str(Path(sys.argv[1]).resolve())])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
