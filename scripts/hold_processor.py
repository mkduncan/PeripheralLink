#!/usr/bin/env python3
"""Takes the given processors away from everything else for 25 ms at a time, at any point, as the host of a virtual machine does.
A normal busy loop does not do that: it never stops a program inside a system call. Needs root for the real-time priority."""
from __future__ import annotations

import os
import random
import sys
import time


def main() -> int:
    if len(sys.argv) != 4:
        print("Usage: hold_processor.py <cpu0,cpu1,...> <shortest_ms> <longest_ms>", file=sys.stderr)
        return 2
    cpus = [int(c) for c in sys.argv[1].split(",") if c.strip()]
    if not cpus:
        print("ERROR: at least one CPU index is required", file=sys.stderr)
        return 2
    shortest_ms = float(sys.argv[2])
    longest_ms = float(sys.argv[3])
    for cpu in cpus[1:]:
        if os.fork() == 0:
            cpus = [cpu]
            break
    os.sched_setaffinity(0, [cpus[0]])
    os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(50))
    random.seed(cpus[0])
    while True:
        time.sleep(random.uniform(shortest_ms, longest_ms) / 1000.0)
        until = time.monotonic() + 0.025
        while time.monotonic() < until:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
