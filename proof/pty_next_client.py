#!/usr/bin/env python3
"""Temporary proof: does `serve --loop --pty` lose the first request of a client that follows another one at once?

Usage: pty_next_client.py <scripts dir> <clients per round> <rounds> <name>=<pl-cli> [<name>=<pl-cli> ...]
"""
import os
import random
import select
import sys
import tempfile
import termios
import threading
import time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from test_cli_serve import LoopServer, _configure_raw_pty, write_verified_pairs_recording  # noqa: E402

REQUEST, REPLY = b"ID?\r\n", b"LOOP-DEVICE\r\n"


def waiting(fd: int, wait_s: float = 0.2) -> bytes:
    return os.read(fd, 4096) if select.select([fd], [], [], wait_s)[0] else b""


def kernel_facts() -> None:
    """What the calls of forget_unread_replies() do to a request that waits for the device."""
    for name in ("flush the output of the controlling side", "open, flush the input, close, after the client has opened",
                 "open before the client has, flush the input and close after its request"):
        master, first = os.openpty()
        path = os.ttyname(first)
        _configure_raw_pty(first)
        os.close(first)
        other = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK) if name.startswith("open before") else -1
        client = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        _configure_raw_pty(client)
        os.write(client, REQUEST)
        if name.startswith("flush"):
            termios.tcflush(master, termios.TCOFLUSH)
        else:
            if other < 0:
                other = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            termios.tcflush(other, termios.TCIFLUSH)
            os.close(other)
        print(f"KERNEL {sys.platform}: {name}: request {'kept' if waiting(master) == REQUEST else 'LOST'}", flush=True)
        os.close(client)
        os.close(master)


def ask(fd: int, wait_s: float) -> bytes:
    os.write(fd, REQUEST)
    got = b""
    while len(got) < len(REPLY) and (piece := waiting(fd, wait_s)):
        got += piece
    return got


def round_of_clients(cli: str, rec: Path, clients: int, pause: bool, rng: random.Random) -> tuple[int, int]:
    """Returns the lost first requests, and the replies that only came late."""
    lost = late = 0
    with LoopServer(cli, rec, "pty") as server:
        reader = threading.Thread(target=lambda: [None for _ in iter(server.proc.stdout.readline, "")], daemon=True)
        reader.start()
        path = server.ready["pty_path"]
        for _ in range(clients):
            if pause:
                until = time.perf_counter() + rng.random() * 200e-6
                while time.perf_counter() < until:
                    pass
            fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            _configure_raw_pty(fd)
            got = ask(fd, 0.3)
            if not got:
                got = ask(fd, 2.0)
                # Both requests answered: the first one was not lost.
                if waiting(fd, 0.1):
                    late += 1
                else:
                    lost += 1
            assert got == REPLY, got
            os.close(fd)
        server.proc.kill()
        reader.join()
    return lost, late


def main() -> int:
    clients, rounds = int(sys.argv[2]), int(sys.argv[3])
    programs = dict(arg.split("=", 1) for arg in sys.argv[4:])
    kernel_facts()
    rng = random.Random(1)
    totals = {(name, pause): [0, 0, 0] for name in programs for pause in (False, True)}
    with tempfile.TemporaryDirectory() as td:
        rec = Path(td) / "one.jsonl"
        write_verified_pairs_recording(rec, [(REQUEST, REPLY)])
        for number in range(1, rounds + 1):
            for pause in (False, True):
                for name, cli in programs.items():
                    began = time.monotonic()
                    lost, late = round_of_clients(cli, rec, clients, pause, rng)
                    total = totals[name, pause]
                    for i, n in enumerate((clients, lost, late)):
                        total[i] += n
                    print(f"round {number} {name:8} pause={'0-200us' if pause else 'none':8} clients={clients} lost={lost} late={late} "
                          f"seconds={time.monotonic() - began:.1f}", flush=True)
    for (name, pause), (n, lost, late) in totals.items():
        print(f"TOTAL {sys.platform} {name:8} pause={'0-200us' if pause else 'none':8} clients={n} lost_first_requests={lost} late={late}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
