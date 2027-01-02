#!/usr/bin/env python3
"""
Verify that a long recording can be read again. The two commands that write one while a program or a user talks to the
device take up to 64 MiB, and all that in one message if the device or the program says so much without a break.

1. 8, 9, and 64 MiB in one direction, recorded by `record --proxy` and by `terminal --record`, are in the file byte for
   byte, and `recording show`, `serve`, and `replay` say the same. A recording that becomes full ends with what it has,
   and can be read.
2. pl-cli never needs more than four times the size of the file in memory.
3. A session of ten hours, with two messages each half second, is read and written in seconds.
4. Only a file with a wrong checksum is called tampered: not one that is missing, damaged, too long, or of an unknown format.
5. With --old-cli, only this: what the pl-cli of a published release has recorded is read.

Usage: test_cli_long_recordings.py <path-to-pl-cli> [--slow-build | --old-cli <path>]
       --slow-build is for a build with sanitizers or without optimization: no 64 MiB, and no limits of memory and time
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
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

from test_cli_serve import write_verified_pairs_recording

MIB = 1024 * 1024
FULL = 64 * MIB
# Each message counts 256 bytes more than it has. With a short one before it or after it, this is what goes in.
LARGEST = FULL - 1024
MOST_MEMORY = 4
ASKS, TAKEN = b"ALL?", b"TAKEN"
WAIT_S = 120
# Two messages each half second, for ten hours.
SESSION_EXCHANGES = 2 * 60 * 60 * 10
SESSION_S = 60
UNDER_LOAD = "PL_TEST_UNDER_LOAD" in os.environ

# A process starts with the peak of the one that has started it, so a small one stands between it and the test.
LAUNCHER = """\
import os, sys
child = os.posix_spawn(sys.argv[2], sys.argv[2:], os.environ)
_, status, used = os.wait4(child, 0)
with open(sys.argv[1], "w") as report:
    report.write(str(used.ru_maxrss * (1 if sys.platform == "darwin" else 1024)))
sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status))
"""


class Measured:
    """A running program. `peak` is the most memory that it has had, once it has ended."""

    def __init__(self, line: list[str], stdin: int | None = subprocess.DEVNULL) -> None:
        self._report = None
        if os.name == "posix":
            handle, self._report = tempfile.mkstemp(prefix="pl-peak-")
            os.close(handle)
            line = [sys.executable, "-S", "-E", "-c", LAUNCHER, self._report, *line]
        self.process = subprocess.Popen(line, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=os.name == "posix")
        self.peak = 0

    def __enter__(self) -> "Measured":
        return self

    def __exit__(self, *_error: object) -> None:
        if self.process.poll() is None:
            if os.name == "posix":
                os.killpg(self.process.pid, 9)  # the small process and pl-cli
            self.process.kill()
        if self.process.stdin:
            self.process.stdin.close()
            self.process.stdin = None
        self.process.communicate()
        if self._report:
            os.unlink(self._report)

    def end(self) -> tuple[int, bytes, bytes]:
        """Its exit code, and what it has printed since the last look."""
        out, error = self.process.communicate(timeout=2 * WAIT_S)
        if os.name == "posix":
            self.peak = int(Path(self._report).read_text())
        else:
            self.peak = peak_on_windows(int(self.process._handle))
        return self.process.returncode, out, error


class Cli(Measured):
    """pl-cli, or what starts it."""

    def __init__(self, command: list[str], *arguments: str, stdin: int | None = subprocess.DEVNULL) -> None:
        super().__init__([*command, "--json", "--timeout", str(WAIT_S * 1000), *arguments], stdin)


def peak_on_windows(process: int) -> int:
    """What the process has had reserved for it at most, which is more than what it has used."""
    import ctypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32), ("peak_used", ctypes.c_size_t), ("used", ctypes.c_size_t),
                    *((f"pool{n}", ctypes.c_size_t) for n in range(4)), ("reserved", ctypes.c_size_t), ("peak_reserved", ctypes.c_size_t)]
    counters = Counters(cb=ctypes.sizeof(Counters))
    get = ctypes.WinDLL("kernel32", use_last_error=True).K32GetProcessMemoryInfo
    get.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    assert get(process, ctypes.byref(counters), counters.cb), ctypes.get_last_error()
    return counters.peak_reserved


def random_bytes(size: int) -> bytes:
    return random.Random(size).randbytes(size)


def receive(connection: socket.socket, size: int) -> bytes:
    """So many bytes, or what came until the other side left."""
    got = bytearray(size)
    have = 0
    while have < size and (n := connection.recv_into(memoryview(got)[have:])):
        have += n
    return bytes(got[:have])


class Device:
    """Waits for one connection, receives what it is to be asked, and answers. `received` is what it was asked."""

    def __init__(self, asked: int, answer: bytes) -> None:
        self._server = socket.create_server(("127.0.0.1", 0))
        self._server.settimeout(WAIT_S)
        self.uri = f"tcp:127.0.0.1:{self._server.getsockname()[1]}"
        self.received = b""
        self._connection: socket.socket | None = None
        self._thread = threading.Thread(target=self._run, args=(asked, answer), daemon=True)
        self._thread.start()

    def _run(self, asked: int, answer: bytes) -> None:
        with contextlib.suppress(OSError):
            connection, _ = self._server.accept()
            self._connection = connection
            with connection:
                connection.settimeout(WAIT_S)
                self.received = receive(connection, asked)
                connection.sendall(answer)
                connection.recv(1)  # until the other side leaves

    def leave(self) -> None:
        self._connection.shutdown(socket.SHUT_RDWR)

    def __enter__(self) -> "Device":
        return self

    def __exit__(self, *_error: object) -> None:
        self._server.close()
        self._thread.join(WAIT_S)


def connect(ready: dict) -> socket.socket:
    return socket.create_connection(("127.0.0.1", ready["port"]), timeout=WAIT_S)


def ask(ready: dict, request: bytes, size: int) -> bytes:
    with connect(ready) as program:
        program.sendall(request)
        return receive(program, size)


# ---------------------------------------------------------------- writing

def record_with_proxy(command: list[str], file: Path, request: bytes, reply: bytes) -> Cli:
    with Device(len(request), reply) as device:
        with Cli(command, "record", str(file), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
            ready = json.loads(proxy.process.stdout.readline())
            assert ready.get("event") == "ready", ready
            assert ask(ready, request, len(reply)) == reply, "the program got something else"
            code, out, _ = proxy.end()
        assert code == 0 and json.loads(out)["entries"] == 2 and device.received == request, (code, out[-500:])
    return proxy


def record_with_terminal(command: list[str], file: Path, request: bytes, reply: bytes) -> Cli:
    with Device(len(request), reply) as device:
        with Cli(command, "terminal", device.uri, "--record", str(file), stdin=subprocess.PIPE) as terminal:
            ready = json.loads(terminal.process.stderr.readline())
            assert ready.get("event") == "ready", ready
            terminal.process.stdin.write(request)
            terminal.process.stdin.flush()
            assert terminal.process.stdout.read(len(reply)) == reply, "something else was shown"
            device.leave()  # or the session goes on for --timeout
            code, _, error = terminal.end()
        end = json.loads(error)
        assert code == 0 and end["ended_by"] == "device" and end["entries"] == 2 and "warning" not in end and device.received == request, (code, end)
    return terminal


WRITERS = {"record_proxy": record_with_proxy, "terminal": record_with_terminal}


def check_file(file: Path, request: bytes, reply: bytes) -> None:
    lines = file.read_bytes().split(b"\n")
    entries = [json.loads(line) for line in lines[1:-2]]
    assert [(e["direction"], bytes.fromhex(e["payload_hex"])) for e in entries] == [(0, request), (1, reply)], \
        f"{file.name} holds {[(e['direction'], len(e['payload_hex']) // 2) for e in entries]}"


# ---------------------------------------------------------------- reading

def read_by_show(command: list[str], file: Path, request: bytes, reply: bytes) -> Cli:
    with Cli(command, "recording", "show", str(file)) as show:
        code, out, _ = show.end()
    assert code == 0, out[-500:]
    assert [(e["direction"], bytes.fromhex(e["payload_hex"])) for e in json.loads(out)["entries"]] == [("tx", request), ("rx", reply)], \
        f"`recording show` says something else than {file.name}"
    return show


def read_by_serve(command: list[str], file: Path, request: bytes, reply: bytes, *options: str) -> Cli:
    with Cli(command, "serve", str(file), "--tcp", "127.0.0.1:0", *options) as server:
        ready = json.loads(server.process.stdout.readline())
        assert ready.get("event") == "ready", ready
        assert ask(ready, request, len(reply)) == reply, f"`serve` says something else than {file.name}"
        code, out, _ = server.end()
    assert code == 0 and json.loads(out)["ok"] is True, (code, out[-500:])
    return server


def read_by_serve_in_any_order(command: list[str], file: Path, request: bytes, reply: bytes) -> Cli:
    return read_by_serve(command, file, request, reply, "--any-order")


def read_by_replay(command: list[str], file: Path, request: bytes, reply: bytes) -> Cli:
    with Device(len(request), reply) as device:
        with Cli(command, "replay", str(file), device.uri) as replay:
            code, out, _ = replay.end()
    assert code == 0 and json.loads(out)["byte_exact"] is True, (code, out[-500:])
    assert device.received == request, f"`replay` sends something else than {file.name}"
    return replay


def read_by_seal(command: list[str], file: Path, *_what: bytes) -> Cli:
    before = hashlib.sha256(file.read_bytes()).digest()
    with Cli(command, "recording", "seal", str(file)) as seal:
        code, out, _ = seal.end()
    assert code == 0 and hashlib.sha256(file.read_bytes()).digest() == before, out[-500:]
    return seal


def read_by_diff(command: list[str], file: Path, *_what: bytes) -> Cli:
    with Cli(command, "recording", "diff", str(file), str(file)) as diff:
        code, out, _ = diff.end()
    assert code == 0, out[-500:]
    return diff


READERS = {"show": read_by_show, "serve": read_by_serve, "serve_any_order": read_by_serve_in_any_order, "replay": read_by_replay,
           "seal": read_by_seal}


def check_memory(what: str, cli: Cli, file: Path, slow_build: bool) -> str:
    size = file.stat().st_size
    assert slow_build or cli.peak < MOST_MEMORY * size, f"{what} needed {cli.peak / MIB:.0f} MiB for a file of {size / MIB:.0f} MiB"
    return f"{what}={cli.peak / size:.1f}"


def test_a_long_message(command: list[str], folder: Path, size: int, slow_build: bool) -> None:
    data = random_bytes(size)
    for way, request, reply in (("from_device", ASKS, data), ("to_device", data, TAKEN)):
        for writer, record in WRITERS.items():
            file = folder / f"{writer}-{way}-{size}.jsonl"
            began = time.monotonic()
            written = record(command, file, request, reply)
            check_file(file, request, reply)
            figures = [check_memory("write", written, file, slow_build)]
            # Both commands write the same kind of file.
            readers = READERS if writer == "record_proxy" else {"show": read_by_show}
            figures += [check_memory(name, read(command, file, request, reply), file, slow_build) for name, read in readers.items()]
            print(f"[test_cli_long_recordings] LONG_MESSAGE_OK writer={writer} way={way} bytes={size} file_bytes={file.stat().st_size} "
                  f"seconds={time.monotonic() - began:.1f} memory_per_file_size: {' '.join(figures)}", flush=True)
            file.unlink()


def test_a_full_recording(command: list[str], folder: Path) -> None:
    """The device says more than a recording takes. What is there by then is saved, and can be read."""
    file = folder / "full.jsonl"
    data = random_bytes(FULL + 2 * MIB)
    with Device(len(ASKS), data) as device, Cli(command, "record", str(file), device.uri, "--proxy", "--tcp", "127.0.0.1:0") as proxy:
        with connect(json.loads(proxy.process.stdout.readline())) as program:
            program.sendall(ASKS)
            with contextlib.suppress(ConnectionError):  # the proxy ends while the device still sends
                receive(program, len(data))
        code, out, _ = proxy.end()
    done = json.loads(out)
    assert code == 1 and done["ended_by"] == "full" and "64 MiB" in done["error"], (code, done)
    kept = done["rx_bytes"]
    assert FULL - 1024 <= kept + len(ASKS) <= FULL + 65536, done
    check_memory("write", proxy, file, False)
    check_file(file, ASKS, data[:kept])
    check_memory("show", read_by_show(command, file, ASKS, data[:kept]), file, False)
    check_memory("serve", read_by_serve(command, file, ASKS, data[:kept]), file, False)
    print(f"[test_cli_long_recordings] FULL_RECORDING_OK bytes={kept + len(ASKS)}")
    file.unlink()


def test_a_session_of_ten_hours(command: list[str], folder: Path, slow_build: bool) -> None:
    count = SESSION_EXCHANGES // (10 if slow_build else 1)
    file = folder / "ten-hours.jsonl"
    write_verified_pairs_recording(file, [(b"W%d\r\n" % n, b"%d.5 kg\r\n" % n) for n in range(count)], target_uri="tcp:192.0.2.10:9100", profile_id="generic")
    figures = []

    def check(what: str, cli: Cli, began: float) -> None:
        took = time.monotonic() - began
        assert slow_build or UNDER_LOAD or took < SESSION_S, f"{what} took {took:.0f} s"
        figures.append(f"{what}={took:.1f}s,{cli.peak / file.stat().st_size:.1f}")

    began = time.monotonic()
    with Cli(command, "recording", "seal", str(file)) as seal:  # which writes the file as the commands that record do
        code, out, _ = seal.end()
    assert code == 0 and json.loads(out)["entry_count"] == 2 * count, out[-500:]
    check("seal", seal, began)
    began = time.monotonic()
    with Cli(command, "recording", "show", str(file)) as show:
        code, out, _ = show.end()
    assert code == 0 and len(json.loads(out)["entries"]) == 2 * count, out[-500:]
    check("show", show, began)
    began = time.monotonic()
    check("diff", read_by_diff(command, file), began)
    began = time.monotonic()
    with Cli(command, "serve", str(file), "--tcp", "127.0.0.1:0", "--any-order") as server:
        ready = json.loads(server.process.stdout.readline())
        last = b"%d.5 kg\r\n" % (count - 1)
        assert ask(ready, b"W%d\r\n" % (count - 1), len(last)) == last
        code, out, _ = server.end()
    assert code == 0, out[-500:]
    check("serve_any_order", server, began)
    began = time.monotonic()
    with Cli(command, "serve", str(file), "--tcp", "127.0.0.1:0") as server:
        ready = json.loads(server.process.stdout.readline())
        with Cli(command, "replay", str(file), f"tcp:127.0.0.1:{ready['port']}") as replay:
            code, out, _ = replay.end()
        assert code == 0 and json.loads(out)["exchanges_replayed"] == count, (code, out[-500:])
        check("replay", replay, began)
        code, out, _ = server.end()
    assert code == 0, out[-500:]
    check("serve", server, began)
    print(f"[test_cli_long_recordings] SESSION_OF_TEN_HOURS_OK messages={2 * count} file_bytes={file.stat().st_size} time,memory_per_file_size: {' '.join(figures)}")
    file.unlink()


# ---------------------------------------------------------------- what is not called tampered

def write_too_long(file: Path, size: int) -> None:
    """A recording whose only reply has so many bytes, all of them zero. It is written in parts, and its checksum is right."""
    entry = {"seq": 1, "timestamp_ns": 1, "correlation_id": "", "device_id": "", "transport": "", "direction": 1, "summary": "rx",
             "payload_hex": "", "redacted": False}
    before, after = json.dumps(entry, separators=(",", ":")).split('"payload_hex":""')
    sha = hashlib.sha256()
    with file.open("wb") as out:
        def add(data: bytes) -> None:
            sha.update(data)
            out.write(data)

        add(b'{"record_type":"pl_session_header","format_version":1,"target_uri":"tcp:192.0.2.10:9100","profile_id":"generic","sim_seed":0,"sdk_version":"0.16.0"}\n')
        add(before.encode() + b'"payload_hex":"')
        for left in range(2 * size, 0, -MIB):
            add(b"0" * min(left, MIB))
        add(b'"' + after.encode() + b"\n")
        footer = {"record_type": "pl_session_footer", "entry_count": 1, "entries_sha256": sha.hexdigest(), "payload_sha256": "0" * 64}
        out.write(json.dumps(footer, separators=(",", ":")).encode() + b"\n")


def test_only_a_wrong_checksum_is_tampered(command: list[str], folder: Path, slow_build: bool) -> None:
    good = folder / "good.jsonl"
    write_verified_pairs_recording(good, [(b"ID?\r\n", b"A DEVICE\r\n"), (b"WEIGH\r\n", b"12.5 kg\r\n")], target_uri="tcp:192.0.2.10:9100", profile_id="generic")
    text = good.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    footer = json.loads(lines[-1])
    wrong_payload = json.dumps({**footer, "payload_sha256": "0" * 64}, separators=(",", ":")) + "\n"
    files = {
        "missing": (None, False),
        "empty": ("", False),
        "no_recording": ("A DEVICE\r\n", False),
        "cut_off": ("".join(lines[:-1]), False),
        "cut_in_a_line": (text[:-20], False),
        "no_checksum": ("".join(lines[:-1]) + '{"record_type":"pl_session_footer","entry_count":4}\n', False),
        "unknown_format": (text.replace('"format_version":1', '"format_version":99'), False),
        "wrong_count": ("".join(lines[:-1]) + lines[-1].replace('"entry_count":4', '"entry_count":5'), False),
        "changed_message": (text.replace(b"12.5".hex(), b"12.6".hex()), True),
        "changed_header": (text.replace("192.0.2.10", "192.0.2.11", 1), True),
        "line_removed": ("".join(lines[:2] + lines[3:]), True),
        "wrong_payload_checksum": ("".join(lines[:-1]) + wrong_payload, True),
    }
    if not slow_build:
        files["too_long"] = (210 * MIB, False)
    for name, (content, tampered) in files.items():
        file = folder / f"{name}.jsonl"
        if isinstance(content, int):
            write_too_long(file, content)
        elif content is not None:
            assert content != text, name
            file.write_text(content, encoding="utf-8", newline="\n")
        for arguments in (["replay", str(file), "tcp:127.0.0.1:1"], ["serve", str(file), "--tcp", "127.0.0.1:0"]):
            with Cli(command, *arguments) as cli:
                code, out, _ = cli.end()
            said = json.loads(out)
            assert code == 3 and said["ok"] is False and said["tampered"] is tampered and said["error"], (name, code, said)
            assert name != "too_long" or "too long" in said["error"], said
            plain = subprocess.run([*command, *arguments], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=WAIT_S)
            line = (plain.stdout + plain.stderr).strip()
            assert plain.returncode == 3 and line.startswith("ERROR [TAMPERED]: " if tampered else "ERROR: "), (name, line)
        if content is not None:
            file.unlink()
    print(f"[test_cli_long_recordings] ONLY_A_WRONG_CHECKSUM_IS_TAMPERED_OK files={','.join(files)}")


# ---------------------------------------------------------------- recordings of published releases

def test_recordings_of_a_release(command: list[str], old: list[str], folder: Path) -> None:
    version = subprocess.run([*old, "--json", "doctor"], capture_output=True, text=True, timeout=WAIT_S, check=True).stdout
    version = json.loads(version)["sdk_version"]
    has_terminal = "  terminal " in subprocess.run([*old, "--help"], capture_output=True, text=True, timeout=WAIT_S).stdout
    writers = WRITERS if has_terminal else {"record_proxy": record_with_proxy}
    for writer, record in writers.items():
        for size in (1000, 9 * MIB, LARGEST):
            data = random_bytes(size)
            for request, reply in ((ASKS, data), (data, TAKEN)):
                file = folder / f"old-{writer}-{size}.jsonl"
                record(old, file, request, reply)
                assert f'"sdk_version":"{version}"'.encode() in file.read_bytes()[:500]
                check_file(file, request, reply)
                for read in (read_by_show, read_by_serve, read_by_replay):
                    read(command, file, request, reply)
                file.unlink()
    print(f"[test_cli_long_recordings] RECORDINGS_OF_A_RELEASE_OK version={version} writers={','.join(writers)} bytes=1000,{9 * MIB},{LARGEST}", flush=True)


def run(command: list[str], slow_build: bool = False) -> None:
    """`command` is pl-cli, or what starts it."""
    with tempfile.TemporaryDirectory(prefix="pl-long-") as td:
        folder = Path(td)
        test_only_a_wrong_checksum_is_tampered(command, folder, slow_build)
        test_a_session_of_ten_hours(command, folder, slow_build)
        for size in (8 * MIB, 9 * MIB) if slow_build else (8 * MIB, 9 * MIB, LARGEST):
            test_a_long_message(command, folder, size, slow_build)
        if not slow_build:
            test_a_full_recording(command, folder)
    print("[test_cli_long_recordings] LONG_RECORDINGS_ALL_OK")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("cli")
    parser.add_argument("--slow-build", action="store_true")
    parser.add_argument("--old-cli")
    args = parser.parse_args()
    command = [str(Path(args.cli).resolve())]
    if args.old_cli:
        with tempfile.TemporaryDirectory(prefix="pl-long-") as td:
            test_recordings_of_a_release(command, [str(Path(args.old_cli).resolve())], Path(td))
    else:
        run(command, args.slow_build)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
