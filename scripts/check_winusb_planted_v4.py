#!/usr/bin/env python3
"""
Verify `test_windows_winusb_v4.exe --self-test-planted-v4` strictly rejects a
planted V4 label by exiting with code EXACTLY 1 AND emitting the expected
marker `WINUSB_PLANTED_V4_REJECTED`. Any crash code (e.g. 0xC0000005), abort
(exit 3), missing marker, or exit 0 fails this gate.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import subprocess
import sys

REQUIRED_EXIT_CODE = 1
REQUIRED_MARKER = "WINUSB_PLANTED_V4_REJECTED"


def verify_planted_v4_cmd(cmd: list[str], label: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"{label}: failed to execute ({exc})"
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    rc = proc.returncode
    has_marker = REQUIRED_MARKER in combined
    detail = f"{label}: rc={rc} has_marker={has_marker} output={combined.strip()!r}"
    if rc != REQUIRED_EXIT_CODE:
        return False, f"expected exit code {REQUIRED_EXIT_CODE}, got {rc} ({detail})"
    if not has_marker:
        return False, f"missing required marker {REQUIRED_MARKER!r} ({detail})"
    return True, detail


def run_crash_gate_self_test() -> int:
    cases = [
        (
            "crash_c0000005",
            [sys.executable, "-c", "import sys; sys.exit(0xC0000005)"],
        ),
        (
            "abort_rc3_with_marker",
            [sys.executable, "-c", f"import sys; sys.stderr.write('{REQUIRED_MARKER}\\n'); sys.exit(3)"],
        ),
        (
            "rc1_no_marker",
            [sys.executable, "-c", "import sys; sys.stderr.write('unrelated failure\\n'); sys.exit(1)"],
        ),
        (
            "rc0_with_marker",
            [sys.executable, "-c", f"import sys; sys.stderr.write('{REQUIRED_MARKER}\\n'); sys.exit(0)"],
        ),
    ]
    for label, cmd in cases:
        ok, detail = verify_planted_v4_cmd(cmd, label)
        if ok:
            print(f"CRASH-GATE SELF-TEST FAIL: {label} unexpectedly passed ({detail})", file=sys.stderr)
            return 1
    print(
        "WINUSB_PLANTED_V4_CRASH_GATE_SELF_TEST_OK "
        "(crash_c0000005=fail, abort_rc3_with_marker=fail, rc1_no_marker=fail, rc0_with_marker=fail)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Strict exit-code and marker gate for WinUSB planted-V4 self-test.")
    ap.add_argument("--exe", help="Path to test_windows_winusb_v4.exe")
    ap.add_argument("--self-test-crash-gate", action="store_true", help="Verify crash/abort/missing-marker cases fail")
    ap.add_argument("--only-self-test", action="store_true", help="Run only --self-test-crash-gate without --exe")
    args = ap.parse_args()

    if args.self_test_crash_gate or args.only_self_test:
        rc = run_crash_gate_self_test()
        if rc != 0:
            return rc
        if args.only_self_test:
            return 0

    if not args.exe:
        ap.error("--exe is required unless --only-self-test is passed")

    ok, detail = verify_planted_v4_cmd([args.exe, "--self-test-planted-v4"], "planted_v4")
    if not ok:
        print(f"ERROR: WinUSB planted-V4 gate failed: {detail}", file=sys.stderr)
        return 1
    print(f"WINUSB_PLANTED_V4_SELF_TEST_OK (rc={REQUIRED_EXIT_CODE}, marker={REQUIRED_MARKER})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
