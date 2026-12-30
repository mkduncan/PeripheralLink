from __future__ import annotations

import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from test_cli_any_order import record_device
from test_cli_serve import LoopServer


def main() -> int:
    cli, seconds = str(Path(sys.argv[1]).resolve()), float(sys.argv[2])
    seen: Counter = Counter()
    longest: list[tuple[float, str]] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        recs = {t: record_device(cli, tmp, t) for t in ("tcp", "udp", "pty")}
        end = time.monotonic() + seconds
        n = 0
        while time.monotonic() < end:
            for transport, rec in recs.items():
                n += 1
                began = time.monotonic()
                with LoopServer(cli, rec, transport, "--any-order") as server:
                    ready = time.monotonic()
                    server.press_ctrl_c()
                    out, err = server.proc.communicate(timeout=60)
                    took = time.monotonic() - ready
                    rc = server.proc.returncode
                good = rc == 0 and '"loop_done"' in out
                seen[(transport, "good" if good else f"rc={rc} out={len(out)} err={len(err)}")] += 1
                longest = sorted([*longest, (took, transport)], reverse=True)[:12]
                if not good:
                    print(f"{n} {transport} rc={rc} start={ready - began:.3f} s end={took:.3f} s out={out!r} err={err!r}", flush=True)
    print(n, dict(seen))
    print("longest", [(round(t, 3), w) for t, w in longest])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
