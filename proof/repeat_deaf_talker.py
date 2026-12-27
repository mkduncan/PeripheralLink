"""Runs the checks of `record --proxy` with a side that does not read many times, with the test as it was and as it is."""
import collections, importlib, os, pathlib, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))


def main() -> int:
    cli, times = os.path.abspath(sys.argv[1]), int(sys.argv[2])
    bad = 0
    for name in ("test_cli_record_proxy_old", "test_cli_record_proxy"):
        test = importlib.import_module(name)
        for what, count in (("test_device_that_talks_and_does_not_read", times), ("test_side_that_stops_reading", times // 4)):
            for at_once in (1, 4):
                kinds, lock, began = collections.Counter(), threading.Lock(), time.monotonic()

                def once(_n: int) -> None:
                    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
                        try:
                            getattr(test, what)(cli, pathlib.Path(tmp))
                            kind = "ok"
                        except (AssertionError, OSError) as error:
                            text = str(error)
                            kind = "rc 0: all of it was taken" if text.startswith("(0,") else type(error).__name__ + " " + text[:120]
                    with lock:
                        kinds[kind] += 1

                n = count if at_once == 4 else count // 4
                with ThreadPoolExecutor(at_once) as pool:
                    list(pool.map(once, range(n)))
                print(f"DEAF_TALKER test={name} check={what} at_once={at_once} times={n} seconds={time.monotonic() - began:.0f}",
                      *(f"{c} x {k}" for k, c in kinds.most_common()), sep="\n  ", flush=True)
                if name == "test_cli_record_proxy":
                    bad += n - kinds["ok"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
