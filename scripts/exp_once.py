from __future__ import annotations

import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from test_cli_any_order import record_device
from test_cli_serve import LoopServer


def small(exe: str, mode: str, times: int) -> Counter:
    seen: Counter = Counter()
    for _ in range(times):
        with subprocess.Popen([exe, mode], stdout=subprocess.PIPE, text=True) as p:
            assert p.stdout.readline() == "ready\n"
            p.send_signal(signal.SIGINT)
            rest = p.stdout.read()
        seen[f"rc={p.returncode} {rest.strip()}"] += 1
    return seen


def main() -> int:
    for exe in ("/tmp/once-x86", "/tmp/once-arm"):
        for mode, what in (("0", "SA_RESETHAND"), ("1", "by hand"), ("2", "counts")):
            print(exe, what, dict(small(exe, mode, 1500)), flush=True)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for which in ("old", "new"):
            cli = f"/tmp/pl-cli-{which}"
            recs = {}
            for t in ("tcp", "udp", "pty"):
                (tmp / which / t).mkdir(parents=True)
                recs[t] = record_device(cli, tmp / which / t, t)
            seen: Counter = Counter()
            end = time.monotonic() + 420
            while time.monotonic() < end:
                for transport, rec in recs.items():
                    with LoopServer(cli, rec, transport, "--any-order") as server:
                        server.press_ctrl_c()
                        out, _ = server.proc.communicate(timeout=60)
                        good = server.proc.returncode == 0 and '"loop_done"' in out
                    seen[f"{transport} {'good' if good else server.proc.returncode}"] += 1
            print(which, dict(seen), flush=True)
            # The second one still ends it.
            late: Counter = Counter()
            for _ in range(50):
                p = subprocess.Popen([cli, "--json", "serve", str(recs["tcp"]), "--tcp", "127.0.0.1:0", "--loop", "--fault", "delayed_completion", "--delay-ms", "5000"], stdout=subprocess.PIPE, text=True)
                p.stdout.readline()
                p.send_signal(signal.SIGSTOP)
                p.send_signal(signal.SIGINT)
                p.send_signal(signal.SIGTERM)
                p.send_signal(signal.SIGCONT)
                p.communicate(timeout=30)
                late[p.returncode] += 1
            print(which, "two different ones at once", dict(late), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
