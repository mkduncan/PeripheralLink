"""Runs the check of a write's time limit many times while other processes keep the processors busy."""
import importlib.util, multiprocessing, os, pathlib, sys, time

def burn():
    while True:
        pass

def main() -> int:
    times, expect = int(sys.argv[1]), sys.argv[2]
    root = pathlib.Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("package_test", root / "scripts" / "test_python_package.py")
    test = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(test)
    import peripherallink as pl
    failures, longest = [], 0.0
    for busy in (0, (os.cpu_count() or 2) + 1):
        burners = [multiprocessing.Process(target=burn, daemon=True) for _ in range(busy)]
        for burner in burners:
            burner.start()
        seen = 0
        for _ in range(times // 2):
            began = time.monotonic()
            try:
                test.check_a_timeout_covers_the_whole_call(pl)
            except AssertionError as error:
                failures.append((busy, str(error)[:200]))
                seen += 1
            longest = max(longest, time.monotonic() - began)
            if expect == "fails" and seen == 3:
                break
        for burner in burners:
            burner.kill()
    print(f"WRITE_LIMIT times={times} expect={expect} failures={len(failures)} longest_s={longest:.2f}", *failures[:6], sep="\n")
    return 0 if bool(failures) == (expect == "fails") else 1

if __name__ == "__main__":
    sys.exit(main())
