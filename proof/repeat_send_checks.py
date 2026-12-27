"""Runs the two checks of `pl-cli send` with a device that talks by itself, many times, with the test as it was and as it is."""
import collections, importlib, multiprocessing, os, pathlib, re, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))

def burn():
    while True:
        pass

def main() -> int:
    cli, times = os.path.abspath(sys.argv[1]), int(sys.argv[2])
    bad = 0
    for busy in (0, os.cpu_count() or 2):
        burners = [multiprocessing.Process(target=burn, daemon=True) for _ in range(busy)]
        for burner in burners:
            burner.start()
        for name in ("test_cli_send_old", "test_cli_send"):
            test = importlib.import_module(name)
            talks = lambda: test.tcp_device(0.0, endless=True)
            checks = {
                "no-reply": lambda: test.check_no_reply_reaches_a_device_that_talks(cli),
                "talks-on": lambda: test.send(cli, talks, test.device_paused, "--timeout", "500"),
            }
            for what, check in checks.items():
                test.void_tries.clear()
                failures, began = [], time.monotonic()
                for _ in range(times):
                    try:
                        check()
                    except AssertionError as error:
                        failures.append(str(error)[:160])
                kinds = collections.Counter(re.sub(r"[0-9.]+ s", "N s", v) for v in test.void_tries)
                print(f"SEND_DEVICE test={name} check={what} busy={busy} times={times} failures={len(failures)} void={len(test.void_tries)} "
                      f"seconds={time.monotonic() - began:.0f}", *failures[:2], *(f"{n} x {k}" for k, n in kinds.items()), sep="\n  ", flush=True)
                if name == "test_cli_send" and busy == 0:
                    bad += len(failures) + (len(test.void_tries) > times // 20)
        for burner in burners:
            burner.kill()
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
