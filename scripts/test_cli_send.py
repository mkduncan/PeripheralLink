#!/usr/bin/env python3
"""
Checks how long `pl-cli send` waits for a reply over a stream: TCP, on POSIX a
terminal, and with `--plugin <lib>` the RFC 2217 plugin against a loopback server.

  1. A device that answers after 600 ms is heard with `--timeout 2000` and without
     `--timeout`, and missed with `--timeout 300`: exit code 1 and an error that
     names the limit.
  2. `--no-reply` sends the whole command, and ends long before `--timeout`. The
     device gets the command, also if it is still sending something itself.
  3. Over TCP, `--timeout` also replaces the profile's limit for a whole reply
     (1,500 ms in the default profile), and a reply that is cut at the limit is
     reported, on stderr or under `--json` as `hard_cap`.

Such a result says something about pl-cli only if the device kept its times. On a
busy machine it can be held up, so it writes down when it did what. A try in which
it was too late is void and is repeated, up to five times in all; if all are void,
the test fails and says so.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import select
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import test_real_record_replay

COMMAND = "@ID?"
FRAMED = b"@ID?\r\n"
REPLY = "PL-REF-LP1,REAL-RECORD-REPLAY,0.13.0"
NEVER = None
TRIES = 10
IDLE_GAP_S = 0.05  # of the default profile: a pause of this length ends a reply
void_tries: list[str] = []  # why


class Device:
    """Answers the first line it is sent after `delay_s`, or never. Its times are final when it has ended."""

    def __init__(self, uri: str, options: list[str], received=None) -> None:
        self.uri = uri
        self.options = options
        self.data = bytearray()
        self.received = received or (lambda: bytes(self.data))
        self.replied_at: float | None = None
        self.talked_until: float | None = None
        self.longest_pause = 0.0

    def wait_for(self, expected: bytes) -> None:
        deadline = time.monotonic() + 5.0
        while self.received() != expected and time.monotonic() < deadline:
            time.sleep(0.01)


def pause(seconds: float) -> None:
    """A sleep of 10 ms takes up to 0.1 s on some machines, and the device would then talk for longer than pl-cli stays."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        pass


@contextlib.contextmanager
def tcp_device(delay_s: float | None, endless: bool = False, talks_first: bool = False):
    stop = threading.Event()
    server = socket.create_server(("127.0.0.1", 0))
    device = Device(f"tcp:127.0.0.1:{server.getsockname()[1]}", [])

    def talk_on(client: socket.socket, began: float) -> None:
        """Goes on without a pause until the other side has left. `began` is the time before the send before."""
        try:
            while not stop.is_set():
                time.sleep(0.002)
                now = time.monotonic()
                client.sendall(b"MORE\r\n")
                device.longest_pause = max(device.longest_pause, time.monotonic() - began)
                began = now
        finally:
            device.longest_pause = max(device.longest_pause, time.monotonic() - began)

    def serve() -> None:
        with contextlib.suppress(OSError):
            client, _ = server.accept()
            with client:
                for _ in range(3 if talks_first else 0):
                    client.sendall(b"STATUS\r\n")
                    pause(0.01)
                device.talked_until = time.monotonic()
                while b"\n" not in device.data:
                    chunk = client.recv(1024)
                    if not chunk:
                        return
                    device.data.extend(chunk)
                if delay_s is NEVER or stop.wait(delay_s):
                    stop.wait()
                    return
                began = time.monotonic()
                client.sendall((REPLY + "\r\n").encode())
                device.replied_at = time.monotonic()
                if endless:
                    talk_on(client, began)
                stop.wait()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield device
    finally:
        stop.set()
        server.close()
        thread.join(timeout=5.0)


@contextlib.contextmanager
def terminal_device(delay_s: float | None):
    import pty
    import tty

    stop = threading.Event()
    master, port = pty.openpty()
    # The port stays open here, because macOS sets its default mode when a program opens a closed one.
    tty.setraw(port)
    device = Device(f"serial:{os.ttyname(port)}@115200,8N1,none", [])

    def serve() -> None:
        while b"\n" not in device.data:
            if stop.is_set():
                return
            if select.select([master], [], [], 0.05)[0]:
                device.data.extend(os.read(master, 1024))
        if delay_s is not NEVER and not stop.wait(delay_s):
            os.write(master, (REPLY + "\r\n").encode())
            device.replied_at = time.monotonic()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield device
    finally:
        stop.set()
        thread.join(timeout=5.0)
        os.close(master)
        os.close(port)


def plugin_device(plugin: str):
    @contextlib.contextmanager
    def device_with(delay_s: float | None):
        port, stop, thread, _, observed, lock, stats = test_real_record_replay._start_rfc2217_loopback_server(reply_delay_s=delay_s)

        def received() -> bytes:
            with lock:
                return b"".join(line.encode() + b"\r\n" for line, _ in observed)

        device = Device(f"rfc2217:127.0.0.1:{port}@115200,8N1,none", ["--plugin", plugin], received)
        try:
            yield device
        finally:
            stop.set()
            thread.join(timeout=5.0)
            if "replied_at_ns" in stats:
                device.replied_at = stats["replied_at_ns"] / 1e9

    return device_with


def first_valid_try(name: str, device_with, void, run) -> subprocess.CompletedProcess[str]:
    """`run(device)` runs the program. `void(device, began, ended)` says why a try says nothing about it, or returns None. The times are those of the program."""
    for _ in range(TRIES):
        with device_with() as device:
            began = time.monotonic()
            r = run(device)
            ended = time.monotonic()
            device.wait_for(FRAMED)
        reason = void(device, began, ended)
        if reason is None:
            assert device.received() == FRAMED, f"{device.uri}: the device received {device.received()!r}, expected {FRAMED!r}: {r}"
            return r
        void_tries.append(reason)
    raise AssertionError(f"{name}: {TRIES} of {TRIES} tries are void. In the last one, {reason}: {r}")


def send(cli: str, device_with, void, *options: str) -> subprocess.CompletedProcess[str]:
    return first_valid_try(f"send {' '.join(options)}", device_with, void, lambda device: subprocess.run(
        [cli, *device.options, *options, "send", device.uri, COMMAND], text=True, capture_output=True, timeout=20))


def never_void(device: Device, began: float, ended: float) -> None:
    return None


def reply_came_too_late(limit_s: float):
    def void(device: Device, began: float, ended: float) -> str | None:
        took = (device.replied_at or ended) - began
        return f"the device had not answered {took:.3f} s after the start, with a limit of {limit_s} s" if took > limit_s - 0.3 else None

    return void


def reply_came_before_the_end(device: Device, began: float, ended: float) -> str | None:
    return "the device answered while pl-cli was still there" if device.replied_at and device.replied_at < ended else None


def left_while_the_device_talked(device: Device, began: float, ended: float) -> str | None:
    # pl-cli closes the connection shortly before it ends.
    return "pl-cli left while the device was still talking" if not device.talked_until or device.talked_until > ended - 0.05 else None


def device_paused(idle_gap_s: float = IDLE_GAP_S):
    def void(device: Device, began: float, ended: float) -> str | None:
        longest = device.longest_pause
        return f"the device that talks on paused for {longest:.3f} s, which can end its reply" if longest > 0.8 * idle_gap_s else None

    return void


def check_waits_for_the_reply(cli: str, name: str, device_with) -> None:
    answers_late = lambda: device_with(0.6)

    r = send(cli, answers_late, reply_came_too_late(2.0), "--json", "--timeout", "2000")
    assert r.returncode == 0, f"{name}: a reply after 600 ms was missed with --timeout 2000: {r}"
    j = json.loads(r.stdout)
    assert j["ok"] is True and j["reply"] == REPLY and j["termination"] == "idle_gap" and j["elapsed_ms"] >= 500, f"{name}: {j}"

    r = send(cli, answers_late, reply_came_too_late(2.0))
    assert (r.returncode, r.stdout.strip(), r.stderr) == (0, REPLY, ""), f"{name}: without --timeout: {r}"

    r = send(cli, answers_late, reply_came_before_the_end, "--json", "--timeout", "300")
    assert r.returncode == 1, f"{name}: no reply within --timeout 300 has to give exit code 1: {r}"
    j = json.loads(r.stdout)
    assert j["ok"] is False and j["error_code"] == "TIMEOUT" and j["timeout_ms"] == 300, f"{name}: {j}"
    assert j["reply"] == "" and j["termination"] == "no_reply" and j["elapsed_ms"] >= 290, f"{name}: {j}"

    r = send(cli, lambda: device_with(NEVER), never_void, "--timeout", "300")
    assert r.returncode == 1 and "after 300 ms (no reply received)" in r.stdout, f"{name}: a silent device: {r}"


def check_no_reply_returns_at_once(cli: str, name: str, device_with) -> None:
    r = send(cli, lambda: device_with(NEVER), never_void, "--json", "--timeout", "5000", "--no-reply")
    assert r.returncode == 0, f"{name}: --no-reply: {r}"
    j = json.loads(r.stdout)
    assert j["ok"] is True and j["no_reply"] is True and j["bytes_sent"] == len(FRAMED), f"{name}: --no-reply: {j}"
    assert j["elapsed_ms"] < 2500, f"{name}: --no-reply waited: {j}"


def check_no_reply_reaches_a_device_that_talks(cli: str) -> None:
    r = send(cli, lambda: tcp_device(NEVER, talks_first=True), left_while_the_device_talked, "--no-reply")
    assert (r.returncode, r.stdout.strip()) == (0, "Sent 6 bytes (no-reply)"), f"--no-reply to a device that talks: {r}"


def check_limit_of_a_whole_reply(cli: str) -> None:
    r = send(cli, lambda: tcp_device(1.8), reply_came_too_late(4.0), "--timeout", "4000")
    assert (r.returncode, r.stdout.strip()) == (0, REPLY), f"a reply after 1,800 ms was missed with --timeout 4000: {r}"

    # 0 stands for the library's default of 5 seconds, not for its automatic 200 ms.
    r = send(cli, lambda: tcp_device(0.6), reply_came_too_late(5.0), "--timeout", "0")
    assert (r.returncode, r.stdout.strip()) == (0, REPLY), f"a reply after 600 ms was missed with --timeout 0: {r}"

    talks_on = lambda: tcp_device(0.0, endless=True)
    # Use a wider idle_gap_ms profile so OS scheduler pauses on loaded machines do not mimic an idle gap before --timeout.
    base_profile = Path(__file__).resolve().parent.parent / "profiles" / "reference-label-printer.json"
    prof_data = json.loads(base_profile.read_text(encoding="utf-8"))
    prof_data["session"]["idle_gap_ms"] = 250
    with tempfile.TemporaryDirectory(prefix="pl_send_prof_") as td:
        wide_prof = Path(td) / "wide-idle-profile.json"
        wide_prof.write_text(json.dumps(prof_data), encoding="utf-8")
        r = send(cli, talks_on, device_paused(0.25), "--profile-file", str(wide_prof), "--timeout", "800")
        assert r.returncode == 0 and r.stdout.startswith(REPLY + "\nMORE"), f"a device that goes on talking: {r}"
        assert "it can be incomplete" in r.stderr, f"a reply that was cut has to be reported: {r}"

        r = send(cli, talks_on, device_paused(0.25), "--profile-file", str(wide_prof), "--json", "--timeout", "800")
        assert r.returncode == 0 and json.loads(r.stdout)["termination"] == "hard_cap", f"a reply that was cut has to be reported: {r}"


def check_plugin(cli: str, plugin: str) -> None:
    check_waits_for_the_reply(cli, "plugin", plugin_device(plugin))
    check_no_reply_returns_at_once(cli, "plugin", plugin_device(plugin))


def check_builtin(cli: str) -> list[str]:
    transports = {"tcp": tcp_device}
    if os.name == "posix":
        transports["terminal"] = terminal_device
    failures = []
    for name, device_with in transports.items():
        try:
            check_waits_for_the_reply(cli, name, device_with)
            check_no_reply_returns_at_once(cli, name, device_with)
        except AssertionError as failure:
            failures.append(str(failure))
    assert not failures, "\n".join(failures)
    check_no_reply_reaches_a_device_that_talks(cli)
    check_limit_of_a_whole_reply(cli)
    return list(transports)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cli")
    ap.add_argument("--plugin", help="check the RFC 2217 plugin in this file, and nothing else")
    args = ap.parse_args()
    cli = os.path.abspath(args.cli)
    if args.plugin:
        check_plugin(cli, os.path.abspath(args.plugin))
        transports = ["plugin"]
    else:
        transports = check_builtin(cli)
    print(f"CLI_SEND_OK transports={','.join(transports)} heard_600ms_of_2000=true missed_600ms_of_300=exit_1 no_reply_at_once=true "
          f"void_tries={len(void_tries)}", *void_tries, sep="\n  ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
