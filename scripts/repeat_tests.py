#!/usr/bin/env python3
"""
Repeatedly run PeripheralLink's script-driven CLI and Python package tests under
CPU load for a bounded wall-clock window, never starting a round that cannot
finish before the deadline.

Parts:
  serve-proxy  test_cli_serve.py + test_cli_record_proxy.py
  rest         all other scripts/test_cli_*.py
  python       scripts/test_python_package.py --heavy
  rest-python  rest + python

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

SERVE_PROXY_SCRIPTS = ("test_cli_serve.py", "test_cli_record_proxy.py")
REPO_ROOT_ARG_SCRIPTS = {"test_cli_errors.py", "test_cli_fault.py"}

DEFAULT_ESTIMATE_S = {
    "serve-proxy": 240.0,
    "python": 240.0,
    "rest-python": 180.0,
    "rest": 120.0,
}

BUSY_LOOP_CODE = "x = 0\nwhile True:\n    x = (x + 1) & 0xFFFFFFFF\n"


def discover_tests(
    part: str,
    repo_root: Path,
    cli_path: Path | None,
    wheel_path: Path | None,
) -> list[tuple[str, list[str]]]:
    scripts_dir = repo_root / "scripts"
    cli_scripts = sorted(p for p in scripts_dir.glob("test_cli_*.py") if p.is_file())
    by_name = {p.name: p for p in cli_scripts}

    def cli_cmd(script: Path) -> tuple[str, list[str]]:
        if cli_path is None:
            raise ValueError(f"--cli is required for part {part!r}")
        cmd = [sys.executable, str(script), str(cli_path)]
        if script.name in REPO_ROOT_ARG_SCRIPTS:
            cmd.append(str(repo_root))
        return script.name, cmd

    def python_cmd() -> tuple[str, list[str]]:
        if wheel_path is None:
            raise ValueError(f"--wheel is required for part {part!r}")
        script = scripts_dir / "test_python_package.py"
        return script.name, [sys.executable, str(script), "--wheel", str(wheel_path), "--heavy"]

    selected: list[tuple[str, list[str]]] = []
    if part == "serve-proxy":
        for name in SERVE_PROXY_SCRIPTS:
            if name not in by_name:
                raise FileNotFoundError(f"Missing expected test script: {scripts_dir / name}")
            selected.append(cli_cmd(by_name[name]))
    elif part == "rest":
        for p in cli_scripts:
            if p.name not in SERVE_PROXY_SCRIPTS:
                selected.append(cli_cmd(p))
    elif part == "python":
        selected.append(python_cmd())
    elif part == "rest-python":
        for p in cli_scripts:
            if p.name not in SERVE_PROXY_SCRIPTS:
                selected.append(cli_cmd(p))
        selected.append(python_cmd())
    else:
        raise ValueError(f"Unknown part: {part!r}")

    if not selected:
        raise RuntimeError(f"No tests discovered for part {part!r} in {scripts_dir}")
    return selected


def start_busy_loops(count: int) -> list[subprocess.Popen[bytes]]:
    procs: list[subprocess.Popen[bytes]] = []
    for _ in range(max(0, count)):
        procs.append(
            subprocess.Popen(
                [sys.executable, "-c", BUSY_LOOP_CODE],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
    return procs


def stop_busy_loops(procs: list[subprocess.Popen[bytes]]) -> None:
    for p in procs:
        if p.poll() is None:
            try:
                p.terminate()
            except OSError:
                pass
    deadline = time.monotonic() + 3.0
    for p in procs:
        if p.poll() is None:
            rem = max(0.0, deadline - time.monotonic())
            try:
                p.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                try:
                    p.kill()
                    p.wait(timeout=2.0)
                except OSError:
                    pass


def tail_lines(text: str, limit: int = 40) -> str:
    lines = text.splitlines()
    if len(lines) <= limit:
        return "\n".join(lines)
    return "\n".join(lines[-limit:])


def run_repeat_suite(
    tests: list[tuple[str, list[str]]],
    part: str,
    duration_minutes: float,
    max_rounds: int,
    workers: int,
    busy_loops: int,
    min_rounds: int,
    per_test_timeout_s: float,
    safety_floor_s: float,
    initial_estimate_s: float | None = None,
) -> dict:
    if workers < 1:
        raise ValueError("workers must be >= 1")
    if duration_minutes <= 0 and max_rounds <= 0:
        raise ValueError("duration_minutes or max_rounds must be > 0")

    effective_workers = min(workers, max_rounds) if max_rounds > 0 else workers
    duration_s = duration_minutes * 60.0
    default_est_s = (
        initial_estimate_s
        if initial_estimate_s is not None
        else DEFAULT_ESTIMATE_S.get(part, 120.0)
    )

    lock = threading.Lock()
    claimed_rounds = 0
    max_round_s = 0.0
    stats: dict[str, dict] = {
        name: {
            "rounds": 0,
            "passed": 0,
            "failed": 0,
            "durations_s": [],
            "failures": [],
        }
        for name, _ in tests
    }

    start_mono = time.monotonic()
    deadline = start_mono + duration_s if duration_s > 0 else float("inf")
    burners = start_busy_loops(busy_loops)

    def worker_fn(worker_id: int) -> None:
        nonlocal claimed_rounds, max_round_s
        # Slight stagger reduces artificial lockstep on ephemeral port probes.
        if effective_workers > 1 and worker_id > 0 and max_rounds == 0 and duration_s > 30.0:
            time.sleep(min(float(worker_id), 3.0))

        rotated = tests[worker_id % len(tests):] + tests[:worker_id % len(tests)]
        with tempfile.TemporaryDirectory(prefix=f"pl_repeat_w{worker_id}_") as wdir:
            worker_tmp = Path(wdir)
            base_env = os.environ.copy()
            base_env["PYTHONUTF8"] = "1"
            base_env["PIP_RETRIES"] = "5"
            base_env["PIP_DEFAULT_TIMEOUT"] = "30"
            base_env["TMPDIR"] = str(worker_tmp)
            base_env["TEMP"] = str(worker_tmp)
            base_env["TMP"] = str(worker_tmp)
            base_env.pop("PL_VIRTUAL_STATE", None)

            while True:
                with lock:
                    if max_rounds > 0 and claimed_rounds >= max_rounds:
                        return
                    now = time.monotonic()
                    if max_rounds == 0:
                        if max_round_s > 0.0:
                            reserve_s = max(max_round_s * 1.25, safety_floor_s)
                        else:
                            reserve_s = min(default_est_s, duration_s * 0.5)
                        if now + reserve_s > deadline:
                            return
                    claimed_rounds += 1
                    round_idx = claimed_rounds

                round_start = time.monotonic()
                for name, cmd in rotated:
                    run_dir = worker_tmp / f"r{round_idx}_{Path(name).stem}"
                    run_dir.mkdir(parents=True, exist_ok=True)
                    t0 = time.monotonic()
                    try:
                        proc = subprocess.run(
                            cmd,
                            cwd=str(run_dir),
                            env=base_env,
                            text=True,
                            capture_output=True,
                            timeout=per_test_timeout_s,
                        )
                        rc = proc.returncode
                        combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
                    except subprocess.TimeoutExpired as exc:
                        rc = -1
                        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
                        combined = f"TIMEOUT after {per_test_timeout_s}s\n{out}\n{err}"
                    elapsed_s = time.monotonic() - t0

                    with lock:
                        st = stats[name]
                        st["rounds"] += 1
                        st["durations_s"].append(round(elapsed_s, 3))
                        if rc == 0:
                            st["passed"] += 1
                        else:
                            st["failed"] += 1
                            if len(st["failures"]) < 10:
                                st["failures"].append({
                                    "worker": worker_id,
                                    "round": round_idx,
                                    "returncode": rc,
                                    "elapsed_s": round(elapsed_s, 2),
                                    "output_tail": tail_lines(combined, 40),
                                })

                round_elapsed = time.monotonic() - round_start
                with lock:
                    if round_elapsed > max_round_s:
                        max_round_s = round_elapsed

    try:
        threads = [
            threading.Thread(target=worker_fn, args=(i,), daemon=False)
            for i in range(effective_workers)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        stop_busy_loops(burners)

    total_elapsed_s = time.monotonic() - start_mono
    summary_tests: dict[str, dict] = {}
    total_failed = 0
    min_completed = None
    for name, _ in tests:
        st = stats[name]
        durs = st["durations_s"]
        rounds = st["rounds"]
        failed = st["failed"]
        total_failed += failed
        if min_completed is None or rounds < min_completed:
            min_completed = rounds
        summary_tests[name] = {
            "rounds": rounds,
            "passed": st["passed"],
            "failed": failed,
            "min_s": round(min(durs), 2) if durs else 0.0,
            "max_s": round(max(durs), 2) if durs else 0.0,
            "avg_s": round(sum(durs) / len(durs), 2) if durs else 0.0,
            "failures": st["failures"],
        }

    min_completed = min_completed or 0
    ok = (total_failed == 0) and (min_completed >= min_rounds)
    return {
        "part": part,
        "ok": ok,
        "workers": effective_workers,
        "busy_loops": busy_loops,
        "duration_minutes": duration_minutes,
        "max_rounds": max_rounds,
        "min_rounds": min_rounds,
        "elapsed_s": round(total_elapsed_s, 2),
        "max_round_s": round(max_round_s, 2),
        "min_completed_rounds": min_completed,
        "total_failed": total_failed,
        "tests": summary_tests,
    }


def print_report(report: dict) -> None:
    print(
        f"=== Repeat Test Summary (part={report['part']}, workers={report['workers']}, "
        f"busy_loops={report['busy_loops']}, elapsed={report['elapsed_s']}s, "
        f"max_round={report['max_round_s']}s) ==="
    )
    for name, st in report["tests"].items():
        print(
            f"  {name}: rounds={st['rounds']} passed={st['passed']} failed={st['failed']} "
            f"min_s={st['min_s']} max_s={st['max_s']} avg_s={st['avg_s']}"
        )
        for fail in st["failures"]:
            print(
                f"    FAIL worker={fail['worker']} round={fail['round']} "
                f"rc={fail['returncode']} elapsed_s={fail['elapsed_s']}"
            )
            for line in fail["output_tail"].splitlines():
                print(f"      | {line}")
    print(
        f"REPEAT_TESTS_SUMMARY part={report['part']} ok={str(report['ok']).lower()} "
        f"min_rounds_completed={report['min_completed_rounds']} "
        f"min_rounds_required={report['min_rounds']} total_failed={report['total_failed']}"
    )

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        lines = [
            f"### Repeat Tests: `{report['part']}`",
            "",
            "| Test | Rounds | Passed | Failed | Min (s) | Max (s) | Avg (s) |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for name, st in report["tests"].items():
            lines.append(
                f"| `{name}` | {st['rounds']} | {st['passed']} | {st['failed']} "
                f"| {st['min_s']} | {st['max_s']} | {st['avg_s']} |"
            )
        lines.append("")
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="pl_repeat_selftest_") as td:
        tmp = Path(td)
        ok_script = tmp / "ok_test.py"
        ok_script.write_text("import sys; print('ok'); sys.exit(0)\n", encoding="utf-8")
        fail_script = tmp / "fail_test.py"
        fail_script.write_text("import sys; print('boom', file=sys.stderr); sys.exit(1)\n", encoding="utf-8")
        slow_script = tmp / "slow_test.py"
        slow_script.write_text("import time; time.sleep(0.35)\n", encoding="utf-8")

        # 1. Passing suite with exact max_rounds and busy loops
        r1 = run_repeat_suite(
            tests=[("ok_test.py", [sys.executable, str(ok_script)])],
            part="self-test",
            duration_minutes=1.0,
            max_rounds=4,
            workers=2,
            busy_loops=1,
            min_rounds=4,
            per_test_timeout_s=30.0,
            safety_floor_s=0.1,
            initial_estimate_s=0.1,
        )
        assert r1["ok"] is True, r1
        assert r1["tests"]["ok_test.py"]["rounds"] == 4, r1
        assert r1["tests"]["ok_test.py"]["failed"] == 0, r1

        # 2. Failing script must fail the suite and record stderr
        r2 = run_repeat_suite(
            tests=[("fail_test.py", [sys.executable, str(fail_script)])],
            part="self-test",
            duration_minutes=1.0,
            max_rounds=2,
            workers=1,
            busy_loops=0,
            min_rounds=1,
            per_test_timeout_s=30.0,
            safety_floor_s=0.1,
            initial_estimate_s=0.1,
        )
        assert r2["ok"] is False, r2
        assert r2["tests"]["fail_test.py"]["failed"] == 2, r2
        assert "boom" in r2["tests"]["fail_test.py"]["failures"][0]["output_tail"], r2

        # 3. Time budget guard: 0.35s test in 0.6s window must stop after 1 round (not start round 2)
        r3 = run_repeat_suite(
            tests=[("slow_test.py", [sys.executable, str(slow_script)])],
            part="self-test",
            duration_minutes=0.6 / 60.0,
            max_rounds=0,
            workers=1,
            busy_loops=0,
            min_rounds=1,
            per_test_timeout_s=30.0,
            safety_floor_s=0.05,
            initial_estimate_s=0.1,
        )
        assert r3["ok"] is True, r3
        assert r3["tests"]["slow_test.py"]["rounds"] == 1, f"expected 1 round before deadline, got {r3}"

        # 4. min_rounds gate must fail if fewer rounds completed
        r4 = run_repeat_suite(
            tests=[("ok_test.py", [sys.executable, str(ok_script)])],
            part="self-test",
            duration_minutes=1.0,
            max_rounds=2,
            workers=1,
            busy_loops=0,
            min_rounds=5,
            per_test_timeout_s=30.0,
            safety_floor_s=0.1,
            initial_estimate_s=0.1,
        )
        assert r4["ok"] is False, r4

    print("REPEAT_TESTS_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Repeat PeripheralLink script-driven tests under load.")
    ap.add_argument("--part", choices=("serve-proxy", "rest", "python", "rest-python"))
    ap.add_argument("--cli", type=Path, help="Path to packaged pl-cli binary")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--wheel", type=Path, help="Path to packaged wheel file or folder")
    ap.add_argument("--duration-minutes", type=float, default=45.0)
    ap.add_argument("--max-rounds", type=int, default=0, help="0 = time-limited; >0 = exact total rounds")
    ap.add_argument("--workers", type=int, default=2 if os.name == "nt" else 4)
    ap.add_argument(
        "--busy-loops",
        default="auto",
        help="Number of CPU busy-loop processes ('auto' = os.cpu_count(), 0 = none)",
    )
    ap.add_argument("--min-rounds", type=int, default=0, help="Fail if any test completes fewer rounds than this")
    ap.add_argument("--per-test-timeout-s", type=float, default=600.0)
    ap.add_argument("--safety-floor-s", type=float, default=15.0)
    ap.add_argument("--json-out", type=Path, help="Write JSON report to this path")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.part:
        ap.error("--part is required unless --self-test is given")

    busy_loops = (os.cpu_count() or 2) if str(args.busy_loops).lower() == "auto" else int(args.busy_loops)
    cli_path = args.cli.resolve() if args.cli else None
    wheel_path = args.wheel.resolve() if args.wheel else None
    repo_root = args.repo_root.resolve()

    tests = discover_tests(args.part, repo_root, cli_path, wheel_path)
    report = run_repeat_suite(
        tests=tests,
        part=args.part,
        duration_minutes=args.duration_minutes,
        max_rounds=args.max_rounds,
        workers=args.workers,
        busy_loops=busy_loops,
        min_rounds=args.min_rounds,
        per_test_timeout_s=args.per_test_timeout_s,
        safety_floor_s=args.safety_floor_s,
    )
    print_report(report)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
