"""exp_visits.py shim|natural <pl-cli> <seconds>: how often a terminal client right after another one gets no reply of its own."""
from __future__ import annotations

import multiprocessing
import os
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from test_cli_serve import FaultClient, LoopServer, ask_right_after_another, build_late_reports, write_verified_pairs_recording

PAIRS = [(b"ID?\r\n", b"DEVICE\r\n"), (b"BYE\r\n", b"CLOSED\r\n")]


def rounds(cli: str, rec: Path, env: dict | None, until: float, most: int) -> tuple[int, int, list]:
    done, bad, seen = 0, 0, []
    while time.monotonic() < until and done < most:
        with LoopServer(cli, rec, "pty", env=env) as server:
            for n in range(40):
                left = FaultClient(server.ready)
                os.write(left.fd, b"I")
                left.close()
                client = FaultClient(server.ready)
                right, *what = ask_right_after_another(client, PAIRS, b"I")
                client.close()
                done += 1
                if not right:
                    bad += 1
                    seen.append((n, *what))
                    break
    return done, bad, seen[:3]


def natural(args: tuple) -> tuple[int, int, list]:
    cli, rec, seconds = args
    return rounds(cli, rec, None, time.monotonic() + seconds, 10**9)


def main() -> int:
    what, cli, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rec = tmp / "visits.jsonl"
        write_verified_pairs_recording(rec, PAIRS)
        if what == "shim":
            lib = str(build_late_reports(tmp))
            for us in (10, 30, 100, 300, 1000):
                env = {**os.environ, "LD_PRELOAD": lib, "LATE_US": "0", "CHANGE_US": str(us)}
                print(f"{cli} CHANGE_US={us}", rounds(cli, rec, env, time.monotonic() + seconds, 400), flush=True)
            return 0
        with multiprocessing.Pool(6) as pool:
            got = pool.map(natural, [(cli, rec, seconds)] * 6)
        print(f"{cli} natural: {sum(g[1] for g in got)} of {sum(g[0] for g in got)} rounds wrong", [s for g in got for s in g[2]][:6], flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
