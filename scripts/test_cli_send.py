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
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import select
import socket
import subprocess
import threading
import time

import test_real_record_replay

COMMAND = "@ID?"
FRAMED = b"@ID?\r\n"
REPLY = "PL-REF-LP1,REAL-RECORD-REPLAY,0.10.0"
NEVER = None


class Device:
    """Answers the first line it is sent after `delay_s`, or never."""

    def __init__(self, uri: str, options: list[str], received) -> None:
        self.uri = uri
        self.options = options
        self.received = received

    def wait_for(self, expected: bytes) -> None:
        deadline = time.monotonic() + 5.0
        while self.received() != expected and time.monotonic() < deadline:
            time.sleep(0.01)
        assert self.received() == expected, f"{self.uri}: the device received {self.received()!r}, expected {expected!r}"


@contextlib.contextmanager
def tcp_device(delay_s: float | None, endless: bool = False, talks_first: bool = False):
    received = bytearray()
    stop = threading.Event()
    server = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        with contextlib.suppress(OSError):
            client, _ = server.accept()
            with client:
                for _ in range(3 if talks_first else 0):
                    client.sendall(b"STATUS\r\n")
                    time.sleep(0.01)
                while b"\n" not in received:
                    chunk = client.recv(1024)
                    if not chunk:
                        return
                    received.extend(chunk)
                if delay_s is NEVER or stop.wait(delay_s):
                    stop.wait()
                    return
                client.sendall((REPLY + "\r\n").encode())
                while endless and not stop.wait(0.01):
                    client.sendall(b"MORE\r\n")
                stop.wait()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield Device(f"tcp:127.0.0.1:{server.getsockname()[1]}", [], lambda: bytes(received))
    finally:
        stop.set()
        server.close()
        thread.join(timeout=5.0)


@contextlib.contextmanager
def terminal_device(delay_s: float | None):
    import pty
    import tty

    received = bytearray()
    stop = threading.Event()
    master, port = pty.openpty()
    # The port stays open here, because macOS sets its default mode when a program opens a closed one.
    tty.setraw(port)

    def serve() -> None:
        while b"\n" not in received:
            if stop.is_set():
                return
            if select.select([master], [], [], 0.05)[0]:
                received.extend(os.read(master, 1024))
        if delay_s is not NEVER and not stop.wait(delay_s):
            os.write(master, (REPLY + "\r\n").encode())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield Device(f"serial:{os.ttyname(port)}@115200,8N1,none", [], lambda: bytes(received))
    finally:
        stop.set()
        thread.join(timeout=5.0)
        os.close(master)
        os.close(port)


def plugin_device(plugin: str):
    @contextlib.contextmanager
    def device(delay_s: float | None):
        port, stop, thread, _, observed, lock, _ = test_real_record_replay._start_rfc2217_loopback_server(reply_delay_s=delay_s)

        def received() -> bytes:
            with lock:
                return b"".join(line.encode() + b"\r\n" for line, _ in observed)

        try:
            yield Device(f"rfc2217:127.0.0.1:{port}@115200,8N1,none", ["--plugin", plugin], received)
        finally:
            stop.set()
            thread.join(timeout=5.0)

    return device


def send(cli: str, device: Device, *options: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [cli, *device.options, *options, "send", device.uri, COMMAND], text=True, capture_output=True, timeout=20
    )


def check_waits_for_the_reply(cli: str, name: str, device_with) -> None:
    with device_with(0.6) as device:
        r = send(cli, device, "--json", "--timeout", "2000")
        assert r.returncode == 0, f"{name}: a reply after 600 ms was missed with --timeout 2000: {r}"
        j = json.loads(r.stdout)
        assert j["ok"] is True and j["reply"] == REPLY and j["termination"] == "idle_gap" and j["elapsed_ms"] >= 500, f"{name}: {j}"
        device.wait_for(FRAMED)

    with device_with(0.6) as device:
        r = send(cli, device)
        assert (r.returncode, r.stdout.strip(), r.stderr) == (0, REPLY, ""), f"{name}: without --timeout: {r}"

    with device_with(0.6) as device:
        r = send(cli, device, "--json", "--timeout", "300")
        assert r.returncode == 1, f"{name}: no reply within --timeout 300 has to give exit code 1: {r}"
        j = json.loads(r.stdout)
        assert j["ok"] is False and j["error_code"] == "TIMEOUT" and j["timeout_ms"] == 300, f"{name}: {j}"
        assert j["reply"] == "" and j["termination"] == "no_reply" and j["elapsed_ms"] >= 290, f"{name}: {j}"
        device.wait_for(FRAMED)

    with device_with(NEVER) as device:
        r = send(cli, device, "--timeout", "300")
        assert r.returncode == 1 and "after 300 ms (no reply received)" in r.stdout, f"{name}: a silent device: {r}"


def check_no_reply_returns_at_once(cli: str, name: str, device_with) -> None:
    with device_with(NEVER) as device:
        r = send(cli, device, "--json", "--timeout", "5000", "--no-reply")
        assert r.returncode == 0, f"{name}: --no-reply: {r}"
        j = json.loads(r.stdout)
        assert j["ok"] is True and j["no_reply"] is True and j["bytes_sent"] == len(FRAMED), f"{name}: --no-reply: {j}"
        assert j["elapsed_ms"] < 2500, f"{name}: --no-reply waited: {j}"
        device.wait_for(FRAMED)


def check_no_reply_reaches_a_device_that_talks(cli: str) -> None:
    with tcp_device(NEVER, talks_first=True) as device:
        r = send(cli, device, "--no-reply")
        assert (r.returncode, r.stdout.strip()) == (0, "Sent 6 bytes (no-reply)"), f"--no-reply to a device that talks: {r}"
        device.wait_for(FRAMED)


def check_limit_of_a_whole_reply(cli: str) -> None:
    with tcp_device(1.8) as device:
        r = send(cli, device, "--timeout", "4000")
        assert (r.returncode, r.stdout.strip()) == (0, REPLY), f"a reply after 1,800 ms was missed with --timeout 4000: {r}"

    # 0 stands for the library's default of 5 seconds, not for its automatic 200 ms.
    with tcp_device(0.6) as device:
        r = send(cli, device, "--timeout", "0")
        assert (r.returncode, r.stdout.strip()) == (0, REPLY), f"a reply after 600 ms was missed with --timeout 0: {r}"

    with tcp_device(0.0, endless=True) as device:
        r = send(cli, device, "--timeout", "500")
        assert r.returncode == 0 and r.stdout.startswith(REPLY + "\nMORE"), f"a device that goes on talking: {r}"
        assert "it can be incomplete" in r.stderr, f"a reply that was cut has to be reported: {r}"

    with tcp_device(0.0, endless=True) as device:
        r = send(cli, device, "--json", "--timeout", "500")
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
    print(f"CLI_SEND_OK transports={','.join(transports)} heard_600ms_of_2000=true missed_600ms_of_300=exit_1 no_reply_at_once=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
