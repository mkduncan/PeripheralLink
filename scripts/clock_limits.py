#!/usr/bin/env python3
"""
A lower limit for a time that a test has measured with time.monotonic().

A program that waits for exactly 1.5 seconds can be measured as less: on Windows the clock moves in steps of 15.6 ms, and
the difference between two floating-point readings is rounded (1.4999999999999432). Only so much is allowed for.

--self-test: times that the clock makes too short pass, and an end that is 50 ms early does not.
"""
from __future__ import annotations

import math
import sys
import time

RESOLUTION_S = time.get_clock_info("monotonic").resolution
ROUNDING_S = 1e-6
MOST_S = 0.016


def lasted_at_least(began: float, ended: float, limit_s: float, resolution_s: float = RESOLUTION_S) -> bool:
    """`began` and `ended` are readings of time.monotonic()."""
    return ended - began >= limit_s - min(resolution_s + ROUNDING_S, MOST_S)


def self_test() -> None:
    windows, posix = 0.015625, 1e-9
    plainly_too_short = 0
    for resolution in (windows, posix):
        for limit in (0.3, 1.5, 2.5, 4.0):
            for n in range(1000):
                began = 86400.0 + n * 0.00137  # at every point of a step
                for early, wanted in ((0.0, True), (0.05, False)):
                    # Windows counts whole milliseconds, and only at each step.
                    first, last = (math.floor(math.floor(t / resolution) * resolution * 1000) / 1000 if resolution == windows else t
                                   for t in (began, began + limit - early))
                    assert lasted_at_least(first, last, limit, resolution) is wanted, (resolution, limit, first, last, early)
                    plainly_too_short += wanted and last - first < limit
    assert plainly_too_short > 0, "no time was measured as too short, so this shows nothing"
    assert lasted_at_least(0.0, 1.4999999999999432, 1.5, posix)
    assert not lasted_at_least(0.0, 1.48, 1.5, 1.0), "a coarse clock is allowed more than 16 ms"
    print(f"CLOCK_LIMITS_OK resolution={RESOLUTION_S} measured_too_short={plainly_too_short} ends_50ms_early=noticed")


if __name__ == "__main__":
    if sys.argv[1:] != ["--self-test"]:
        sys.exit("Usage: clock_limits.py --self-test")
    self_test()
