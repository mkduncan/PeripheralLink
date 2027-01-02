#!/usr/bin/env python3
"""
Run the programs of this package on devices of the system: on two serial ports that are connected with each other, or
on a USB device that sends back what it gets. Without one, stand-ins made of sockets and terminals take their place.

1. 100,000 random bytes each way arrive unchanged: in Python with a thread that reads and one that writes, and through
   `pl-cli terminal`.
2. A write ends within 50 ms while a read of 5 seconds waits.
3. `pl-cli send` gets its reply, and a program talks through `pl-cli record --proxy`. `serve` can play that afterwards.
4. DTR, RTS and a change of speed are seen at the other end. A terminal has neither, so the stand-ins leave this out.
5. The console has its settings back after Ctrl+], Ctrl+C and the end of the port.

The package is the one that is installed, or the one in --package.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import select
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_cli_terminal as terminal  # noqa: E402

WINDOWS = os.name == "nt"
BYTES = 100_000
READ_S = 5.0
WRITE_LIMIT_S = 0.050
WAIT_S = 60
SPEEDS = (57600, 9600, 115200)


def say(text: str) -> None:
    print(f"[test_on_a_device] {text}", flush=True)


def wait_until(what: str, is_so: Callable[[], bool], wait_s: float = 10) -> None:
    until = time.monotonic() + wait_s
    while not is_so():
        assert time.monotonic() < until, f"not within {wait_s} s: {what}"
        time.sleep(0.01)


# ---------------------------------------------------------------- stand-ins

class TcpPair:
    """Two addresses, and what one client sends comes out at the other one. Each takes a new client after the last one."""

    def __init__(self) -> None:
        self._servers = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
        self._clients: list[socket.socket | None] = [None, None]
        self._here = [threading.Event(), threading.Event()]
        self.uris = [f"tcp:127.0.0.1:{server.getsockname()[1]}" for server in self._servers]
        PAIRS.append(self)
        for end in range(2):
            threading.Thread(target=self._pass_on, args=(end,), daemon=True).start()

    def _pass_on(self, end: int) -> None:
        while True:
            try:
                client, _ = self._servers[end].accept()
            except OSError:
                return
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._clients[end] = client
            self._here[end].set()
            with contextlib.suppress(OSError):
                while data := client.recv(65536):
                    self._send(1 - end, data)
            self._here[end].clear()
            client.close()

    def _send(self, end: int, data: bytes) -> None:
        """To the client that is there now. One that waits to be taken comes after one that has left."""
        while True:
            self._here[end].wait()
            if not select.select([self._servers[end]], [], [], 0)[0] and self._here[end].is_set():
                break
            time.sleep(0.001)
        with contextlib.suppress(OSError):
            self._clients[end].sendall(data)

    def close(self) -> None:
        for end in (*self._servers, *self._clients):
            if end:
                with contextlib.suppress(OSError):
                    end.shutdown(socket.SHUT_RDWR)
                end.close()


class TerminalPair:
    """The same with the terminals of Linux and macOS."""

    def __init__(self) -> None:
        self._ends = [os.openpty() for _ in range(2)]
        self._closed = False
        self.uris = [f"serial:{os.ttyname(port)}@115200,8N1,none" for _, port in self._ends]
        self._threads = [threading.Thread(target=self._pass_on, args=(self._ends[end][0], self._ends[1 - end][0]), daemon=True) for end in range(2)]
        for thread in self._threads:
            thread.start()

    def _pass_on(self, source: int, target: int) -> None:
        while not self._closed:
            if select.select([source], [], [], 0.05)[0]:
                data = os.read(source, 65536)
                while data:
                    data = data[os.write(target, data):]

    def close(self) -> None:
        self._closed = True
        for thread in self._threads:  # a terminal lasts for as long as somebody reads from it
            thread.join(WAIT_S)
        for ends in self._ends:
            for end in ends:
                os.close(end)


class TcpEcho:
    """A device that sends back what it gets."""

    def __init__(self) -> None:
        self._server = socket.create_server(("127.0.0.1", 0))
        self.uri = f"tcp:127.0.0.1:{self._server.getsockname()[1]}"
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            try:
                client, _ = self._server.accept()
            except OSError:
                return
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with contextlib.suppress(OSError):
                while data := client.recv(65536):
                    client.sendall(data)
            client.close()

    def close(self) -> None:
        """Without the first call, Linux leaves the thread in accept(), where it can take clients of the next socket with this number."""
        with contextlib.suppress(OSError):
            self._server.shutdown(socket.SHUT_RDWR)
        self._server.close()
        self._thread.join(WAIT_S)
        assert not self._thread.is_alive(), "the device still waits for a client"


PAIRS = []


def what_is_wrong(other) -> None:
    """Only on this branch: who stands where."""
    import fcntl
    import gc
    import struct
    import termios
    out = [f"reader alive: {other._reader.is_alive()} received: {other.received!r}"]
    for pair in [pair for pair in PAIRS if pair._servers[0].fileno() >= 0]:
        out.append(f"pair {pair.uris} here={[h.is_set() for h in pair._here]} waiting={[bool(select.select([x], [], [], 0)[0]) for x in pair._servers]} clients={pair._clients}")
    for c in gc.get_objects():
        if isinstance(c, terminal.PosixConsole):
            waits = struct.unpack("i", fcntl.ioctl(c.program, termios.FIONREAD, bytes(4)))[0]
            out.append(f"console: typed and not read {waits}, settings {c.settings()} before {c.before} shown {bytes(c.shown[-200:])!r}")
    names = {t.ident: t.name for t in threading.enumerate()}
    for ident, frame in sys._current_frames().items():
        out.append(f"--- thread {names.get(ident)}")
        out.extend(traceback.format_stack(frame)[-5:])
        f = frame
        while f:
            if f.f_code.co_name == "test_the_console_is_restored":
                process = f.f_locals["session"].process
                out.append(f"end={f.f_locals.get('name')} session pid={process.pid} poll={process.poll()}")
            f = f.f_back
    ports = "|".join(uri.rsplit(":", 1)[1] for pair in PAIRS for uri in pair.uris)
    for command in (f"sudo ss -tanpoi | grep -A1 -E ':({ports}) '", "ps -eLo pid,ppid,tid,stat,wchan:32,etimes,args | grep '[p]l-cli.*terminal'",
                    "ss -s", "uname -r",
                    "for p in $(pgrep -f 'pl-cli.*terminal'); do for t in /proc/$p/task/*; do echo $t; sudo cat $t/stack; done; sudo ls -l /proc/$p/fd; done"):
        r = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=30)
        out.append(f"$ {command}")
        out.append(r.stdout[-6000:] + r.stderr[-500:])
    Path("/tmp", f"wrong-{os.getpid()}-{time.time():.0f}.txt").write_text(chr(10).join(out), encoding="utf-8")


# ---------------------------------------------------------------- the other end

class OtherEnd:
    """The device at the other port. It stays open; each `with` begins a conversation. The tests of the terminal take it for one of theirs."""

    def __init__(self, pl, name: str, uri: str, far_uri: str) -> None:
        self.uri, self._name = uri, name
        self.received, self.times = b"", []
        self.gone = threading.Event()
        self.gone.set()  # a serial port does not tell
        self._came = threading.Condition()
        self._closed = False
        self._error = pl.Error
        self.device = pl.open(far_uri)
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        while not self._closed:
            try:
                data = self.device.read(timeout=0.5)
            except self._error as error:
                if error.code.name == "TIMEOUT":
                    continue
                return
            with self._came:
                self.received += data
                self.times += [time.perf_counter()] * len(data)
                self._came.notify_all()

    def send(self, data: bytes) -> None:
        self.device.write(data, timeout=WAIT_S)

    def wait_for(self, size: int, wait_s: float = WAIT_S) -> bytes:
        with self._came:
            there = self._came.wait_for(lambda: len(self.received) >= size, 15)
        if not there:
            what_is_wrong(self)
        with self._came:
            assert self._came.wait_for(lambda: len(self.received) >= size, wait_s), f"{len(self.received)} of {size} bytes: {self.received[-100:]!r}"
            return self.received

    def close(self) -> None:
        self._closed = True
        self._reader.join(WAIT_S)
        self.device.close()

    def __str__(self) -> str:
        return self._name

    def __enter__(self) -> OtherEnd:
        with self._came:
            self.received, self.times = b"", []
        return self

    def __exit__(self, *_exception: object) -> None:
        pass


# ---------------------------------------------------------------- two ports

def random_bytes(seed: int) -> bytes:
    return random.Random(seed).randbytes(BYTES)


def test_python_both_ways(pl, other: OtherEnd) -> None:
    sent, said, got = random_bytes(1), random_bytes(2), []
    with other, pl.open(other.uri) as device:
        began = time.monotonic()
        threads = [threading.Thread(target=lambda: got.append(device.read_exactly(BYTES, timeout=WAIT_S))),
                   threading.Thread(target=device.write, args=(sent, WAIT_S)), threading.Thread(target=other.send, args=(said,))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert other.wait_for(BYTES) == sent, "the other end got something else than what was written"
        assert got and got[0] == said, "something else was read than what the other end sent"
        say(f"DEVICE_UNCHANGED_OK device={other} program=python bytes_each_way={BYTES} seconds={time.monotonic() - began:.1f}")


def check_writes(name: str, took: list[float], waited: float, strict: bool) -> None:
    """A device of the system gets no write that takes longer. Beside a stand-in, a machine that other programs use can hold one up."""
    took = sorted(took)
    figures = f"writes={len(took)} median_ms={took[len(took) // 2] * 1000:.1f} longest_ms={took[-1] * 1000:.1f} beside_a_read_of_s={waited:.2f}"
    assert len(took) >= 10 and took[-1 if strict else len(took) // 2] < WRITE_LIMIT_S, figures
    say(f"DEVICE_WRITE_BESIDE_READ_OK device={name} {figures}")


def test_a_write_beside_a_read(pl, other: OtherEnd, strict: bool) -> None:
    waited: list[float] = []
    with other, pl.open(other.uri) as device:
        def read() -> None:
            began = time.perf_counter()
            try:
                data = device.read(timeout=READ_S)
            except pl.Error as error:
                assert error.code.name == "TIMEOUT", error
            else:
                raise AssertionError(f"{data!r} came, and nobody has sent it")
            waited.append(time.perf_counter() - began)

        reader = threading.Thread(target=read)
        reader.start()
        time.sleep(0.3)
        writes, took = 0, []
        while writes < 20:
            began = time.perf_counter()
            device.write(b"%063d\n" % writes)
            writes += 1
            if not reader.is_alive():
                break
            took.append(time.perf_counter() - began)
            time.sleep(0.2)
        reader.join()
        assert waited and waited[0] >= READ_S - 0.1, waited
        assert other.wait_for(64 * writes) == b"".join(b"%063d\n" % n for n in range(writes))
        check_writes(str(other), took, waited[0], strict)


def test_lines_and_speed(pl, other: OtherEnd, wire_log: Path) -> None:
    def other_side_has(speed: int) -> bool:
        lines = [line for line in wire_log.read_text(encoding="utf-8", errors="replace").splitlines() if f" {port} " in f"{line} "]
        return bool(lines) and f" speed={speed} " in f"{lines[-1]} "

    port = "COM=" + other.uri.partition(":")[2].partition("@")[0]
    with other, pl.open(other.uri) as device:
        far = other.device
        for near, end in ((device, far), (far, device)):
            for on in (False, True, False, True):
                near.dtr = on
                wait_until(f"DSR is {on} after DTR was set", lambda: end.dsr is on)
                near.rts = on
                wait_until(f"CTS is {on} after RTS was set", lambda: end.cts is on)
        say(f"DEVICE_LINES_OK device={other} dtr=seen_as_dsr rts=seen_as_cts both_ways=true")
        ping = bytes(range(256))
        for speed in SPEEDS:
            device.set_speed(speed)
            wait_until(f"the other end of the wire sees {speed}", lambda: other_side_has(speed))
            with other:
                device.write(ping)
                assert other.wait_for(len(ping)) != ping, "the two ports have different speeds, and understand each other"
            far.set_speed(speed)
            time.sleep(0.2)  # until the wire knows it
            with other:
                device.write(ping)
                assert other.wait_for(len(ping)) == ping, speed
                far.write(ping[::-1])
                assert device.read_exactly(len(ping)) == ping[::-1], speed
        say(f"DEVICE_SPEED_OK device={other} speeds={','.join(map(str, SPEEDS))}")


REPLIES = {b"@ID?\r\n": b"SCALE 7\r\n", b"@WEIGHT?\r\n": b"12.5 KG\r\n"}


@contextlib.contextmanager
def a_scale(other: OtherEnd):
    """The other end answers."""
    stop = threading.Event()

    def answer() -> None:
        at = 0
        while not stop.is_set():
            for request, reply in REPLIES.items():
                if other.received[at:].startswith(request):
                    at += len(request)
                    other.send(reply)
            time.sleep(0.002)

    with other:
        thread = threading.Thread(target=answer)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()


def test_send(command: list[str], uri: str, name: str, replies: dict[bytes, bytes]) -> None:
    for request, reply in replies.items():
        r = subprocess.run([*command, "--json", "--timeout", "5000", "send", uri, request.decode().strip()], capture_output=True, timeout=WAIT_S)
        assert r.returncode == 0 and reply.decode().strip() in json.loads(r.stdout)["reply"], r
    say(f"DEVICE_SEND_OK device={name} requests={len(replies)}")


def talk(address: tuple[str, int], messages: list[tuple[bytes, bytes]]) -> None:
    with socket.create_connection(address, timeout=WAIT_S) as program:
        program.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for request, reply in messages:
            sender = threading.Thread(target=program.sendall, args=(request,))
            sender.start()
            got = b""
            while len(got) < len(reply):
                piece = program.recv(65536)
                assert piece, f"the connection ended after {len(got)} of {len(reply)} bytes"
                got += piece
            sender.join()
            assert got == reply, "the program got something else than what the device said"


def test_record_proxy(command: list[str], folder: Path, uri: str, name: str, messages: list[tuple[bytes, bytes]]) -> None:
    file = folder / "proxy.jsonl"
    # For `serve` with one client, --timeout limits the whole session, however many requests it has.
    for what, line in (("record", ["--timeout", "3000", "record", str(file), uri, "--proxy"]), ("serve", ["--timeout", "300000", "serve", str(file)])):
        process = subprocess.Popen([*command, "--json", *line, "--tcp", "127.0.0.1:0"], stdout=subprocess.PIPE)
        try:
            ready = json.loads(process.stdout.readline())
            assert ready.get("event") == "ready", (what, ready)
            try:
                talk(("127.0.0.1", int(ready["port"])), messages)
            except (AssertionError, OSError) as error:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(5)
                process.kill()
                raise AssertionError(f"{what}: {error}; exit code {process.wait()}, {process.stdout.read()!r}") from error
            code = process.wait(WAIT_S)
            assert code == 0, (what, code, process.stdout.read())
        finally:
            process.kill()
            process.stdout.close()
    file.unlink()
    say(f"DEVICE_RECORD_PROXY_OK device={name} exchanges={len(messages)} bytes_each_way={sum(len(q) for q, _ in messages)},{sum(len(r) for _, r in messages)} served=true")


def test_console(command: list[str], other: OtherEnd, folder: Path, end_port: Callable[[], None]) -> None:
    console = terminal.make_console()
    try:
        terminal.test_keys_and_line_ends(command, console, other)
        terminal.test_a_key_is_not_held_up(command, console, other, 0)
        terminal.test_the_console_is_restored(command, console, other)
        terminal.test_a_recording_is_served(command, folder, other, console)
        with other:
            session = terminal.Session(command, other, console=console)
            assert console.settings() != console.before, "the console still waits for whole lines"
            console.type(b"x")
            other.wait_for(1)
            end_port()
            code, end = session.end(WAIT_S)
            assert end["ended_by"] == "device", (code, end)
            wait_until(f"the console is as before, {console.before}", lambda: console.settings() == console.before)
        say(f"DEVICE_CONSOLE_OK device={other} ends=user,ctrl_c,end_of_port port_ended_with={code} {end.get('error', '')}")
    finally:
        console.close()


# ---------------------------------------------------------------- one device that sends back what it gets

def test_echo(pl, command: list[str], folder: Path, uri: str, name: str, strict: bool) -> None:
    data = random_bytes(3)
    with pl.open(uri) as device:
        began = time.monotonic()
        writer = threading.Thread(target=device.write, args=(data, WAIT_S))
        writer.start()
        assert device.read_exactly(BYTES, timeout=WAIT_S) == data, "something else came back than what was written"
        writer.join()
        say(f"DEVICE_UNCHANGED_OK device={name} program=python bytes_each_way={BYTES} seconds={time.monotonic() - began:.1f}")
        took, got = [], []
        for n in range(10):
            reader = threading.Thread(target=lambda: got.append(device.read_exactly(64, timeout=READ_S)))
            reader.start()
            time.sleep(0.3)
            began = time.perf_counter()
            device.write(b"%063d\n" % n)
            took.append(time.perf_counter() - began)
            reader.join()
        assert got == [b"%063d\n" % n for n in range(10)], got
        check_writes(name, took, READ_S, strict)

    session = subprocess.run([*command, "--json", "--timeout", "3000", "terminal", uri], input=data, capture_output=True, timeout=WAIT_S)
    end = json.loads(session.stderr.splitlines()[-1])
    assert session.returncode == 0 and end["ended_by"] == "input" and session.stdout == data, (session.returncode, end, len(session.stdout))
    say(f"DEVICE_UNCHANGED_OK device={name} program=terminal bytes_each_way={BYTES}")
    test_send(command, uri, name, {request: request for request in REPLIES})
    test_record_proxy(command, folder, uri, name, [(request, request) for request in REPLIES] * 20 + [(data, data)])


# ---------------------------------------------------------------- all of it

def run_on_a_pair(args: argparse.Namespace, name: str, uris: list[str], end_port: Callable[[], None]) -> None:
    import peripherallink as pl

    command = [str(args.cli)]
    other = OtherEnd(pl, name, *uris)
    with tempfile.TemporaryDirectory(prefix="pl-device-") as td:
        folder = Path(td)
        if args.console:
            test_console(command, other, folder, end_port)
            return
        test_python_both_ways(pl, other)
        test_a_write_beside_a_read(pl, other, bool(args.pair))
        if args.wire_log:
            test_lines_and_speed(pl, other, args.wire_log)
        terminal.test_bytes_arrive_unchanged(command, other)
        terminal.test_a_recording_is_served(command, folder, other)
        with a_scale(other):
            test_send(command, other.uri, name, REPLIES)
        with a_scale(other):
            test_record_proxy(command, folder, other.uri, name, [*REPLIES.items()] * 50)
    other.close()


def in_a_console(arguments: list[str]) -> None:
    """On Windows, this file runs again with a console of its own, because the one it has can be shared or missing."""
    with tempfile.TemporaryDirectory(prefix="pl-console-") as td:
        report = Path(td) / "console.txt"
        hidden = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=subprocess.SW_HIDE)
        r = subprocess.run([sys.executable, __file__, *arguments, "--console", str(report)], creationflags=subprocess.CREATE_NEW_CONSOLE,
                           startupinfo=hidden, timeout=600)
        print(report.read_text(encoding="utf-8"), end="", flush=True)
        assert r.returncode == 0, "the tests with a console have failed"


def run(args: argparse.Namespace) -> None:
    def end_port() -> None:
        subprocess.run(args.end_port if WINDOWS else shlex.split(args.end_port), check=True, timeout=WAIT_S)

    if args.pair:
        run_on_a_pair(args, args.name, args.pair, end_port)
    elif args.echo:
        import peripherallink as pl
        with tempfile.TemporaryDirectory(prefix="pl-device-") as td:
            test_echo(pl, [str(args.cli)], Path(td), args.echo, args.name, True)
    else:
        for kind in (TcpPair,) if WINDOWS else (TcpPair, TerminalPair):
            pair = kind()
            name = {"TcpPair": "tcp", "TerminalPair": "pty"}[kind.__name__]
            run_on_a_pair(args, name, pair.uris, pair.close)
            if not args.console:
                pair.close()
        if not args.console:
            import peripherallink as pl
            echo = TcpEcho()
            with tempfile.TemporaryDirectory(prefix="pl-device-") as td:
                test_echo(pl, [str(args.cli)], Path(td), echo.uri, "tcp_echo", False)
            echo.close()


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--package", type=Path, help="the folder in which the package is")
    parser.add_argument("--name", default="device")
    parser.add_argument("--pair", nargs=2, metavar="URI")
    parser.add_argument("--echo", metavar="URI")
    parser.add_argument("--wire-log", type=Path, help="the file in which the wire between the ports writes down their settings: COM=<port> speed=<baud>")
    parser.add_argument("--end-port", help="the command that takes the first port away while it is open")
    parser.add_argument("--console", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    if args.package:
        sys.path.insert(0, str(args.package.resolve()))
    if args.console and WINDOWS:
        with args.console.open("w", encoding="utf-8") as out, contextlib.redirect_stdout(out):
            try:
                run(args)
            except BaseException:
                traceback.print_exc(file=out)
                out.flush()
                os._exit(1)  # a thread can still wait for the device
        os._exit(0)
    run(args)
    if not args.echo:
        if WINDOWS:
            in_a_console(arguments)
        else:
            args.console = Path(os.devnull)
            run(args)
    say("ON_A_DEVICE_ALL_OK")
    return 0


if __name__ == "__main__":
    code = main(sys.argv[1:])
    sys.stdout.flush()
    os._exit(code)
