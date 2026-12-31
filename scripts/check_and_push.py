#!/usr/bin/env python3
"""
Local pre-push gate for PeripheralLink: runs cheap checks and pushes only if
every check passes. Builds nothing.

Checks run in order (stopping at the first failure):
  1. Full-history hygiene scan with external private denylist (fails if 0 rules loaded)
  2. README version freshness check (--self-test and --online)
  3. C API & Extension ABI compatibility check against v0.14.0 (--require-clang + --self-test)
  4. Short CI job script self-tests
  5. Syntax-only check of each changed C++ source file (WSL g++ -std=c++23 -fsyntax-only,
     native g++ on Linux, or clang-cl /std:c++latest /Zs fallback on Windows)
  6. git push (unless --no-push)

Also supports:
  --scan-text <file>  Scan a PR body or release note file in an isolated temp folder
                      (--no-history, requires >0 external denylist rules) plus check
                      for control characters and UTF-8 mojibake.
  --self-test         Verify denylist-zero rejection, text scan, and syntax check gates.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ABI_BASELINE = "v0.14.0"
DENYLIST_RULE_COUNT_RE = re.compile(r"(\d+)\s+external denylist rule\(s\)")
MOJIBAKE_TOKENS = ("â€”", "â€“", "â€˜", "â€™", "â€œ", "â€", "Ã—", "\ufffd")
PROVIDER_DEFS = (
    "PL_ENABLE_SERIAL=1",
    "PL_ENABLE_ETHERNET=1",
    "PL_ENABLE_USB=1",
    "PL_ENABLE_PARALLEL=1",
    "PL_ENABLE_BLUETOOTH=1",
    "PL_ENABLE_WIFI=1",
)
SELF_TEST_SCRIPTS = (
    ("scripts/hygiene_scan.py", "--self-test"),
    ("scripts/check_release_notes.py", "--self-test"),
    ("scripts/generate_release_notes.py", "--self-test"),
    ("scripts/find_same_tree_ci_run.py", "--self-test"),
    ("scripts/new_provider.py", "--self-test"),
    ("scripts/package_vcpkg_ports.py", "--self-test"),
    ("scripts/test_vcpkg_port.py", "--self-test"),
    ("scripts/build_java_jar.py", "--self-test"),
    ("scripts/build_python_wheel.py", "--self-test"),
    ("scripts/changes_terminal_code.py", "--self-test"),
    ("scripts/clock_limits.py", "--self-test"),
    ("scripts/repeat_tests.py", "--self-test"),
    ("scripts/verify_guides.py", "--self-test"),
)


def run_step(
    label: str,
    cmd: list[str],
    cwd: Path = ROOT,
    env: dict[str, str] | None = None,
    timeout_s: float = 180.0,
) -> subprocess.CompletedProcess[str]:
    print(f"[check] {label}", flush=True)
    res = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout_s,
    )
    if res.returncode != 0:
        print(f"FAILED ({label}, exit {res.returncode}):", file=sys.stderr)
        if res.stdout.strip():
            print(res.stdout.strip()[-2000:], file=sys.stderr)
        if res.stderr.strip():
            print(res.stderr.strip()[-2000:], file=sys.stderr)
        raise SystemExit(res.returncode or 1)
    if res.stdout.strip():
        last_line = res.stdout.strip().splitlines()[-1]
        print(f"  ok: {last_line}", flush=True)
    return res


def parse_denylist_rule_count(stdout: str) -> int:
    m = DENYLIST_RULE_COUNT_RE.search(stdout)
    return int(m.group(1)) if m else 0


def run_hygiene(target: Path, denylist: str | None, no_history: bool = False) -> None:
    env = os.environ.copy()
    cmd = [sys.executable, str(ROOT / "scripts" / "hygiene_scan.py"), "--allowed-vid", "1209"]
    if no_history:
        cmd.append("--no-history")
    if denylist:
        cmd.extend(["--denylist", denylist])
    cmd.append(str(target))
    res = run_step("hygiene_scan.py", cmd, env=env)
    count = parse_denylist_rule_count(res.stdout)
    if count <= 0:
        print(
            "FAILED (hygiene_scan.py): 0 external denylist rule(s) loaded; "
            "set PL_HYGIENE_DENYLIST or pass --denylist.",
            file=sys.stderr,
        )
        raise SystemExit(1)


def check_text_encoding(path: Path) -> list[str]:
    raw = path.read_bytes()
    errs: list[str] = []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"invalid UTF-8: {exc}"]
    for idx, ch in enumerate(text):
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            errs.append(f"disallowed control character U+{code:04X} at offset {idx}")
            break
    for tok in MOJIBAKE_TOKENS:
        if tok in text:
            errs.append(f"suspected mis-encoded text token {tok!r}")
    return errs


def scan_text_file(path: Path, denylist: str | None) -> int:
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    enc_errs = check_text_encoding(path)
    if enc_errs:
        for e in enc_errs:
            print(f"ERROR ({path.name}): {e}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="pl_text_scan_") as td:
        staged = Path(td) / path.name
        shutil.copy2(path, staged)
        run_hygiene(Path(td), denylist=denylist, no_history=True)
    print(f"TEXT_SCAN_OK file={path.name}")
    return 0


def find_clang_exe() -> str | None:
    if os.name == "nt":
        default = Path(r"C:\Program Files\LLVM\bin\clang.exe")
        if default.is_file():
            return str(default)
    for name in ("clang-19", "clang"):
        found = shutil.which(name)
        if found:
            return found
    return None


def windows_to_wsl_path(p: Path) -> str:
    resolved = str(p.resolve())
    if len(resolved) >= 2 and resolved[1] == ":":
        drive = resolved[0].lower()
        rest = resolved[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return resolved.replace("\\", "/")


def check_no_competing_build_tools() -> None:
    if os.name != "nt":
        return
    res = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-Process cl,clang-cl,dotnet,testhost,ninja -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName",
        ],
        text=True,
        capture_output=True,
        timeout=15,
    )
    running = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if running:
        print(
            f"FAILED: another compiler/build tool is running on this laptop ({', '.join(sorted(set(running)))}); "
            "wait until it exits before running syntax checks.",
            file=sys.stderr,
        )
        raise SystemExit(1)


def detect_syntax_compiler(requested: str) -> str:
    if requested != "auto":
        return requested
    if os.name != "nt":
        if shutil.which("g++"):
            return "g++"
        if shutil.which("clang++"):
            return "clang++"
        raise RuntimeError("No C++ compiler (g++ or clang++) found for syntax check")

    # On Windows: prefer WSL Ubuntu g++ if responsive, otherwise LLVM clang-cl.exe.
    if shutil.which("wsl"):
        try:
            probe = subprocess.run(
                ["wsl", "-d", "Ubuntu", "--", "g++", "--version"],
                text=True,
                capture_output=True,
                timeout=5,
            )
            if probe.returncode == 0:
                return "wsl-g++"
        except (OSError, subprocess.TimeoutExpired):
            print("[check] note: WSL g++ unavailable or timed out; falling back to clang-cl")
    clang_cl = Path(r"C:\Program Files\LLVM\bin\clang-cl.exe")
    if clang_cl.is_file() or shutil.which("clang-cl"):
        return "clang-cl"
    raise RuntimeError("Neither responsive WSL g++ nor clang-cl.exe is available for syntax check")


def syntax_check_files(files: list[Path], requested_compiler: str) -> None:
    if not files:
        print("[check] syntax-only C++ check: no changed C++ files")
        return
    check_no_competing_build_tools()
    compiler = detect_syntax_compiler(requested_compiler)
    contract_inc = ROOT.parent / "PeripheralLink-Contract" / "include"

    for path in files:
        abs_path = path.resolve()
        if compiler in ("g++", "clang++"):
            cmd = [
                compiler,
                "-std=c++23",
                "-fsyntax-only",
                "-Wall",
                "-Wextra",
                f"-I{ROOT / 'include'}",
                f"-I{ROOT / 'src'}",
                f'-DPL_SOURCE_DIR="{ROOT.resolve().as_posix()}"',
            ]
            if contract_inc.is_dir():
                cmd.append(f"-I{contract_inc}")
            for d in PROVIDER_DEFS:
                cmd.append(f"-D{d}")
            cmd.append(str(abs_path))
        elif compiler == "wsl-g++":
            cmd = [
                "wsl",
                "-d",
                "Ubuntu",
                "--",
                "g++",
                "-std=c++23",
                "-fsyntax-only",
                "-Wall",
                "-Wextra",
                f"-I{windows_to_wsl_path(ROOT / 'include')}",
                f"-I{windows_to_wsl_path(ROOT / 'src')}",
                f'-DPL_SOURCE_DIR="{windows_to_wsl_path(ROOT)}"',
            ]
            if contract_inc.is_dir():
                cmd.append(f"-I{windows_to_wsl_path(contract_inc)}")
            for d in PROVIDER_DEFS:
                cmd.append(f"-D{d}")
            cmd.append(windows_to_wsl_path(abs_path))
        elif compiler == "clang-cl":
            # CMakeLists.txt defines it only for the library.
            is_library = abs_path.is_relative_to(ROOT / "src") and abs_path.relative_to(ROOT / "src").parts[0] not in ("cli", "mcp", "studio")
            exe = str(Path(r"C:\Program Files\LLVM\bin\clang-cl.exe")) if Path(r"C:\Program Files\LLVM\bin\clang-cl.exe").is_file() else "clang-cl"
            cmd = [
                exe,
                "/std:c++latest",
                "/Zs",
                "/EHsc",
                "/utf-8",
                "/W4",
                "/D_CRT_SECURE_NO_WARNINGS",
                *(["/DNOMINMAX"] if is_library else []),
                f'/DPL_SOURCE_DIR="{ROOT.resolve().as_posix()}"',
                f"/I{ROOT / 'include'}",
                f"/I{ROOT / 'src'}",
            ]
            if contract_inc.is_dir():
                cmd.append(f"/I{contract_inc}")
            for d in PROVIDER_DEFS:
                cmd.append(f"/D{d}")
            cmd.append(str(abs_path))
        else:
            raise ValueError(f"Unsupported syntax compiler: {compiler}")

        label = f"syntax ({compiler}): {abs_path.name}"
        run_step(label, cmd, timeout_s=90.0)


def should_syntax_check(rel_posix: str, compiler: str) -> bool:
    """Return True if a repository C++ file is compatible with the chosen syntax compiler."""
    norm = rel_posix.replace("\\", "/").lstrip("./")
    base = Path(norm).name.lower()
    if "fuzz/" in norm or "fuzz_targets/" in norm:
        return False
    if compiler == "clang-cl":
        if base.startswith(("test_linux_", "linux_", "test_posix_")):
            return False
        if "/linux/" in f"/{norm}":
            return False
    else:
        if norm.startswith(("src/gui/", "src/studio/")) or base.startswith(("win32_", "windows_")):
            return False
    return True


def changed_cpp_files(base_ref: str, compiler: str) -> list[Path]:
    res = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--name-only", "--diff-filter=ACMR", f"{base_ref}...HEAD"],
        text=True,
        capture_output=True,
        check=True,
    )
    out: list[Path] = []
    for line in res.stdout.splitlines():
        rel = line.strip()
        if not rel:
            continue
        p = ROOT / rel
        if p.suffix.lower() in (".cpp", ".cc", ".cxx") and p.is_file():
            if not should_syntax_check(rel, compiler):
                continue
            out.append(p)
    return out


def ensure_gh_token(env: dict[str, str]) -> dict[str, str]:
    merged = env.copy()
    if merged.get("GH_TOKEN"):
        return merged
    if shutil.which("gh"):
        res = subprocess.run(["gh", "auth", "token"], text=True, capture_output=True)
        if res.returncode == 0 and res.stdout.strip():
            merged["GH_TOKEN"] = res.stdout.strip()
    return merged


def run_self_test(requested_compiler: str) -> int:
    # 1. Denylist count parser & zero-rule refusal
    assert parse_denylist_rule_count("HYGIENE SCAN PASSED across 1 repo(s) (working tree; 0 external denylist rule(s)).") == 0
    assert parse_denylist_rule_count("HYGIENE SCAN PASSED across 1 repo(s) (working tree; 2 external denylist rule(s)).") == 2

    with tempfile.TemporaryDirectory(prefix="pl_cap_selftest_") as td:
        tmp = Path(td)
        clean_dir = tmp / "clean"
        clean_dir.mkdir()
        (clean_dir / "note.md").write_text("Clean note text.\n", encoding="utf-8", newline="\n")
        deny = tmp / "deny.txt"
        deny.write_text("ForbiddenTestToken123\tTest rule\n", encoding="utf-8", newline="\n")

        # Zero rules must fail
        try:
            old_env = os.environ.pop("PL_HYGIENE_DENYLIST", None)
            try:
                run_hygiene(clean_dir, denylist=None, no_history=True)
                print("SELF-TEST FAIL: 0 external denylist rules unexpectedly passed", file=sys.stderr)
                return 1
            except SystemExit as exc:
                assert exc.code != 0
            finally:
                if old_env is not None:
                    os.environ["PL_HYGIENE_DENYLIST"] = old_env
        except AssertionError:
            print("SELF-TEST FAIL: zero-rule exit code was 0", file=sys.stderr)
            return 1

        # Non-empty denylist passes on clean text and fails on bad token
        assert scan_text_file(clean_dir / "note.md", str(deny)) == 0
        bad_mojibake = tmp / "bad_mojibake.md"
        bad_mojibake.write_text("broken em-dash \u00e2\u20ac\u201d here\n", encoding="utf-8")
        assert check_text_encoding(bad_mojibake), "expected mojibake detection"
        bad_ctrl = tmp / "bad_ctrl.md"
        bad_ctrl.write_bytes(b"hello\x07world\n")
        assert check_text_encoding(bad_ctrl), "expected control character detection"

        # Platform-specific source filtering
        assert not should_syntax_check("tests/test_linux_usbfs_gadget_v4.cpp", "clang-cl")
        assert should_syntax_check("tests/test_linux_usbfs_gadget_v4.cpp", "g++")
        assert should_syntax_check("tests/test_linux_usbfs_gadget_v4.cpp", "wsl-g++")
        assert not should_syntax_check("src/studio/main.cpp", "g++")
        assert should_syntax_check("src/studio/main.cpp", "clang-cl")
        assert not should_syntax_check("tests/fuzz_targets/fuzz_recording_rules.cpp", "g++")
        assert should_syntax_check("src/core/session.cpp", "clang-cl")

        # Syntax check: valid C++23 file using PL_SOURCE_DIR passes, broken C++ file fails
        good_cpp = tmp / "good.cpp"
        good_cpp.write_text("#include <expected>\n#include <string_view>\nconstexpr std::string_view kDir = PL_SOURCE_DIR;\nint f(int x) { return x + static_cast<int>(kDir.size()); }\n", encoding="utf-8")
        bad_cpp = tmp / "bad.cpp"
        bad_cpp.write_text("int broken( { return ;\n", encoding="utf-8")
        syntax_check_files([good_cpp], requested_compiler)
        try:
            syntax_check_files([bad_cpp], requested_compiler)
            print("SELF-TEST FAIL: broken C++ file passed syntax check", file=sys.stderr)
            return 1
        except SystemExit as exc:
            assert exc.code != 0

    print("CHECK_AND_PUSH_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Run cheap pre-push checks and push only if all pass.")
    ap.add_argument("--denylist", help="External hygiene denylist file (or set PL_HYGIENE_DENYLIST)")
    ap.add_argument("--base", default="origin/main", help="Base ref for changed C++ files (default: origin/main)")
    ap.add_argument(
        "--syntax-compiler",
        choices=("auto", "wsl-g++", "clang-cl", "g++", "clang++"),
        default="auto",
    )
    ap.add_argument("--no-push", action="store_true", help="Run all checks without calling git push")
    ap.add_argument("--scan-text", type=Path, help="Scan a standalone PR body or release note file and exit")
    ap.add_argument("--self-test", action="store_true", help="Run built-in gate self-test")
    ap.add_argument("push_args", nargs="*", help="Optional arguments forwarded to git push")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test(args.syntax_compiler)

    if args.scan_text:
        return scan_text_file(args.scan_text, args.denylist)

    env = ensure_gh_token(os.environ)

    # 1. Hygiene scan with external denylist (>0 rules required)
    run_hygiene(ROOT, denylist=args.denylist, no_history=False)

    # 2. README version freshness
    run_step("check_version_freshness.py --self-test", [sys.executable, str(ROOT / "scripts/check_version_freshness.py"), "--self-test"], env=env)
    run_step(
        "check_version_freshness.py --online",
        [sys.executable, str(ROOT / "scripts/check_version_freshness.py"), "--readme", "README.md", "--repo-root", ".", "--online"],
        env=env,
    )

    # 3. ABI compatibility against v0.14.0
    check_no_competing_build_tools()
    clang_exe = find_clang_exe()
    abi_base = [
        sys.executable,
        str(ROOT / "scripts/check_abi_compat.py"),
        "--repo-root",
        ".",
        "--baseline-ref",
        ABI_BASELINE,
        "--require-clang",
    ]
    if clang_exe:
        abi_base.extend(["--compiler", clang_exe])
    run_step(f"check_abi_compat.py vs {ABI_BASELINE}", abi_base, env=env)
    run_step(f"check_abi_compat.py --self-test vs {ABI_BASELINE}", abi_base + ["--self-test"], env=env)

    # 4. Short CI job self-tests
    for script_rel, flag in SELF_TEST_SCRIPTS:
        run_step(f"{Path(script_rel).name} {flag}", [sys.executable, str(ROOT / script_rel), flag], env=env)

    # 5. Syntax-only check of changed C++ files
    compiler = detect_syntax_compiler(args.syntax_compiler)
    cpp_files = changed_cpp_files(args.base, compiler)
    syntax_check_files(cpp_files, compiler)

    if args.no_push:
        print("CHECK_AND_PUSH_OK (no-push)")
        return 0

    # Refuse pushing with dirty tracked files
    dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "-uno"], text=True, capture_output=True, check=True)
    if dirty.stdout.strip():
        print("FAILED: tracked files have uncommitted changes; commit before pushing:\n" + dirty.stdout, file=sys.stderr)
        return 1

    push_cmd = ["git", "-C", str(ROOT), "push"] + (args.push_args if args.push_args else ["-u", "origin", "HEAD"])
    run_step("git push", push_cmd, env=env)
    print("CHECK_AND_PUSH_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
