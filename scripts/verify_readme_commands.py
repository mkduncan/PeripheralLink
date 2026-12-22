#!/usr/bin/env python3
"""
Extract and execute the exact quickstart commands and C++/C/Java examples from
PeripheralLink's README.md against an unpacked release archive (served over a
local loopback HTTP server or fetched from live GitHub Releases).

Required README HTML markers immediately preceding fenced code blocks:
  <!-- pl-quickstart:bash -->
  <!-- pl-quickstart:powershell -->
  <!-- pl-example:cpp-cmake -->
  <!-- pl-example:cpp-main -->
  <!-- pl-example:c-cmake -->
  <!-- pl-example:c-main -->
  <!-- pl-example:java-src -->
  <!-- pl-example:java-bash -->
  <!-- pl-example:java-powershell -->

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

REQUIRED_MARKERS = (
    "pl-quickstart:bash",
    "pl-quickstart:powershell",
    "pl-example:cpp-cmake",
    "pl-example:cpp-main",
    "pl-example:cpp-build-bash",
    "pl-example:cpp-build-powershell",
    "pl-example:c-cmake",
    "pl-example:c-main",
    "pl-example:c-build-bash",
    "pl-example:c-build-powershell",
    "pl-example:java-src",
    "pl-example:java-bash",
    "pl-example:java-powershell",
)

REQUIRED_QUICKSTART_TOKENS = (
    "SHA256SUMS",
    "doctor",
    "discover",
    "send",
    "record",
    "replay",
    "fault",
)

EXPECTED_OUTPUT_MARKERS = (
    "PeripheralLink doctor: OK",
    "PL-REF-LP1",
    "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1",
    "Recorded 6",
    "Replay PASSED byte-for-byte",
    '"reply": "PL-REF-L"',
)

EXPECTED_ID_REPLY = "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1"

FENCE_RE = re.compile(
    r"<!--\s*([a-z0-9:_-]+)\s*-->\s*\r?\n```[^\r\n]*\r?\n(.*?)\r?\n```",
    re.DOTALL | re.IGNORECASE,
)


def extract_blocks(readme_path: Path) -> tuple[dict[str, str], list[str]]:
    if not readme_path.is_file():
        return {}, [f"README not found: {readme_path}"]
    text = readme_path.read_text(encoding="utf-8")
    blocks: dict[str, str] = {}
    errs: list[str] = []
    for m in FENCE_RE.finditer(text):
        key = m.group(1).strip().lower()
        body = m.group(2)
        if key in blocks:
            errs.append(f"duplicate README marker: {key}")
            continue
        blocks[key] = body
    for req in REQUIRED_MARKERS:
        if req not in blocks or not blocks[req].strip():
            errs.append(f"missing or empty required README block: <!-- {req} -->")
    return blocks, errs


def _check_quickstart_tokens(label: str, script: str) -> list[str]:
    errs: list[str] = []
    for tok in REQUIRED_QUICKSTART_TOKENS:
        if tok.lower() not in script.lower():
            errs.append(f"[{label}] quickstart block missing required stage token: {tok}")
    if "curl" not in script.lower() and "invoke-webrequest" not in script.lower():
        errs.append(f"[{label}] quickstart block missing download command (curl or Invoke-WebRequest)")
    return errs


def _prepare_served_dir(serve_dir: Path, tmp_dir: Path, archive_name: str | None) -> tuple[Path, list[str]]:
    if not serve_dir.is_dir():
        return serve_dir, [f"--serve-dir not found: {serve_dir}"]
    if not archive_name:
        return serve_dir, []
    # Map dry-run branch archive filename to the served archive while keeping SHA256SUMS.txt real.
    staged = tmp_dir / "served"
    staged.mkdir(parents=True, exist_ok=True)
    src_archive = serve_dir / archive_name
    if not src_archive.is_file():
        return staged, [f"specified --archive-name not found in --serve-dir: {src_archive}"]
    sums_lines: list[str] = []
    for item in sorted(serve_dir.iterdir()):
        if not item.is_file() or item.name == "SHA256SUMS.txt":
            continue
        dst = staged / item.name
        shutil.copy2(item, dst)
        digest = hashlib.sha256(dst.read_bytes()).hexdigest()
        sums_lines.append(f"{digest}  {item.name}")
    # Also alias the canonical versioned name if README asks for it? Caller supplies exact served name.
    (staged / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8", newline="\n")
    return staged, []


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass


def _start_local_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, str]:
    handler = functools.partial(_QuietHandler, directory=str(directory))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    return srv, thr, f"http://127.0.0.1:{port}"


def _find_unpacked_sdk_root(work_dir: Path, is_windows: bool) -> Path | None:
    cli_name = "pl-cli.exe" if is_windows else "pl-cli"
    for cand in sorted(work_dir.rglob(cli_name)):
        if cand.parent.name == "bin":
            return cand.parent.parent
    return None


def _select_linux_cmake_env() -> dict[str, str]:
    env = os.environ.copy()
    with tempfile.TemporaryDirectory(prefix="pl_rm_cxx23_") as td:
        probe = Path(td) / "probe.cpp"
        probe.write_text("#include <expected>\nint main(){return 0;}\n", encoding="utf-8")
        default_cxx = shutil.which("c++")
        if default_cxx:
            p = subprocess.run([default_cxx, "-std=c++23", "-fsyntax-only", str(probe)], capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                return env
        for ver in ("13", "12"):
            cxx = shutil.which(f"g++-{ver}")
            cc = shutil.which(f"gcc-{ver}")
            if cxx and cc:
                p = subprocess.run([cxx, "-std=c++23", "-fsyntax-only", str(probe)], capture_output=True, text=True, timeout=15)
                if p.returncode == 0:
                    env["CC"] = cc
                    env["CXX"] = cxx
                    return env
    return env


def _build_and_run_cmake_example(
    label: str,
    cmake_txt: str,
    main_name: str,
    main_txt: str,
    build_script: str,
    sdk_root: Path,
    work_dir: Path,
    is_windows: bool,
    env: dict[str, str],
) -> list[str]:
    src = work_dir / f"ex_{label}"
    src.mkdir(parents=True, exist_ok=True)
    (src / "CMakeLists.txt").write_text(cmake_txt, encoding="utf-8")
    (src / main_name).write_text(main_txt, encoding="utf-8")

    ex_env = env.copy()
    ex_env["PL_SDK_DIR"] = str(sdk_root)
    if is_windows:
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            return [f"[{label}] neither pwsh nor powershell found"]
        ps_script = (
            "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n"
            "$ErrorActionPreference = 'Stop'\n"
            + build_script
            + "\n"
        )
        cmd = [pwsh, "-NoProfile", "-Command", ps_script]
    else:
        cmd = ["bash", "-euo", "pipefail", "-c", build_script]
    runp = subprocess.run(cmd, cwd=str(src), env=ex_env, text=True, capture_output=True, timeout=180)
    got = runp.stdout.strip()
    if runp.returncode != 0 or EXPECTED_ID_REPLY not in got:
        return [
            f"[{label}] verbatim README build/run failed rc={runp.returncode} "
            f"stdout={got!r} expected~={EXPECTED_ID_REPLY!r} stderr={runp.stderr.strip()!r}"
        ]
    return []


def _run_java_example(
    blocks: dict[str, str],
    sdk_root: Path,
    work_dir: Path,
    is_windows: bool,
    env: dict[str, str],
) -> list[str]:
    java_dir = work_dir / "ex_java"
    java_dir.mkdir(parents=True, exist_ok=True)
    src = blocks["pl-example:java-src"]
    cm = re.search(r"public\s+class\s+([A-Za-z0-9_]+)", src)
    if not cm:
        return ["[java] could not find public class name in pl-example:java-src"]
    cls_name = cm.group(1)
    (java_dir / f"{cls_name}.java").write_text(src, encoding="utf-8")

    j_env = env.copy()
    j_env["PL_SDK_DIR"] = str(sdk_root)
    jh = j_env.get("JAVA_HOME")
    if jh:
        bin_dir = str(Path(jh) / "bin")
        j_env["PATH"] = bin_dir + os.pathsep + j_env.get("PATH", "")
    if is_windows:
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            return ["[java] neither pwsh nor powershell found"]
        ps_script = "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n$ErrorActionPreference = 'Stop'\n" + blocks["pl-example:java-powershell"] + "\n"
        cmd = [pwsh, "-NoProfile", "-Command", ps_script]
    else:
        cmd = ["bash", "-euo", "pipefail", "-c", blocks["pl-example:java-bash"]]
    p = subprocess.run(cmd, cwd=str(java_dir), env=j_env, text=True, capture_output=True, timeout=60)
    if p.returncode != 0 or EXPECTED_ID_REPLY not in p.stdout:
        return [f"[java] example failed rc={p.returncode} stdout={p.stdout.strip()!r} stderr={p.stderr.strip()!r}"]
    return []


def verify_readme(
    readme_path: Path,
    platform: str,
    serve_dir: Path | None = None,
    archive_name: str | None = None,
    live_release: bool = False,
) -> tuple[bool, list[str]]:
    blocks, errs = extract_blocks(readme_path)
    if errs:
        return False, errs

    is_windows = platform.lower().startswith("windows")
    qs_key = "pl-quickstart:powershell" if is_windows else "pl-quickstart:bash"
    errs.extend(_check_quickstart_tokens(qs_key, blocks[qs_key]))
    if errs:
        return False, errs

    srv: http.server.ThreadingHTTPServer | None = None
    srv_thr: threading.Thread | None = None
    with tempfile.TemporaryDirectory(prefix="pl_readme_verify_") as td:
        tmp = Path(td)
        work_dir = tmp / "work"
        work_dir.mkdir()
        env = _select_linux_cmake_env() if platform.lower().startswith("linux") else os.environ.copy()

        if not live_release:
            if serve_dir is None:
                return False, ["either --serve-dir or --live-release is required"]
            served_path, serr = _prepare_served_dir(serve_dir, tmp, archive_name)
            if serr:
                return False, serr
            srv, srv_thr, base_url = _start_local_server(served_path)
            env["PL_RELEASE_URL"] = base_url
        if archive_name:
            env["PL_ARCHIVE_NAME"] = archive_name

        try:
            qs_script = blocks[qs_key]
            if is_windows:
                pwsh = shutil.which("pwsh") or shutil.which("powershell")
                if not pwsh:
                    return False, ["neither pwsh nor powershell found"]
                full_ps = "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n$ErrorActionPreference = 'Stop'\n" + qs_script + "\n"
                proc = subprocess.run([pwsh, "-NoProfile", "-Command", full_ps], cwd=str(work_dir), env=env, text=True, capture_output=True, timeout=90)
            else:
                proc = subprocess.run(["bash", "-euo", "pipefail", "-c", qs_script], cwd=str(work_dir), env=env, text=True, capture_output=True, timeout=90)
            if proc.returncode != 0:
                return False, [
                    f"quickstart failed rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
                ]
            combined = proc.stdout + "\n" + proc.stderr
            for marker in EXPECTED_OUTPUT_MARKERS:
                if marker not in combined:
                    errs.append(f"quickstart output missing expected marker {marker!r}")
            if errs:
                return False, errs

            sdk_root = _find_unpacked_sdk_root(work_dir, is_windows=is_windows)
            if sdk_root is None:
                return False, ["could not locate unpacked SDK root (bin/pl-cli) after quickstart"]

            cpp_build_key = "pl-example:cpp-build-powershell" if is_windows else "pl-example:cpp-build-bash"
            c_build_key = "pl-example:c-build-powershell" if is_windows else "pl-example:c-build-bash"
            errs.extend(_build_and_run_cmake_example(
                "cpp", blocks["pl-example:cpp-cmake"], "main.cpp", blocks["pl-example:cpp-main"], blocks[cpp_build_key], sdk_root, work_dir, is_windows, env
            ))
            errs.extend(_build_and_run_cmake_example(
                "c", blocks["pl-example:c-cmake"], "main.c", blocks["pl-example:c-main"], blocks[c_build_key], sdk_root, work_dir, is_windows, env
            ))
            errs.extend(_run_java_example(blocks, sdk_root, work_dir, is_windows, env))
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, [f"verify_readme exception: {exc}"]
        finally:
            if srv is not None:
                srv.shutdown()
                srv.server_close()
            if srv_thr is not None:
                srv_thr.join(timeout=3.0)

    return len(errs) == 0, errs


def run_self_test(
    readme_path: Path,
    platform: str,
    serve_dir: Path,
    archive_name: str | None = None,
) -> int:
    # 1. Clean README must PASS
    ok_clean, errs_clean = verify_readme(readme_path, platform, serve_dir=serve_dir, archive_name=archive_name)
    if not ok_clean:
        print(f"SELF-TEST FAIL: clean README failed: {errs_clean}", file=sys.stderr)
        return 1

    orig = readme_path.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="pl_readme_selftest_") as td:
        tmp = Path(td)

        # 2. Mutated command (@ID? -> @INVALID_CMD?) must FAIL across both bash & powershell blocks
        mut1 = orig.replace('"@ID?"', '"@INVALID_CMD?"')
        if mut1 == orig:
            print("SELF-TEST FAIL: could not mutate @ID? in README", file=sys.stderr)
            return 1
        r1 = tmp / "README_bad_cmd.md"
        r1.write_text(mut1, encoding="utf-8")
        ok1, _ = verify_readme(r1, platform, serve_dir=serve_dir, archive_name=archive_name)
        if ok1:
            print("SELF-TEST FAIL: README with mutated @INVALID_CMD? unexpectedly passed", file=sys.stderr)
            return 1

        # 3. Mutated fault limit (--limit-bytes 8 -> --limit-bytes 4) must FAIL output comparison
        mut2 = orig.replace("--limit-bytes 8", "--limit-bytes 4")
        if mut2 == orig:
            print("SELF-TEST FAIL: could not mutate --limit-bytes 8 in README", file=sys.stderr)
            return 1
        r2 = tmp / "README_bad_fault.md"
        r2.write_text(mut2, encoding="utf-8")
        ok2, _ = verify_readme(r2, platform, serve_dir=serve_dir, archive_name=archive_name)
        if ok2:
            print("SELF-TEST FAIL: README with mutated --limit-bytes 4 unexpectedly passed", file=sys.stderr)
            return 1

        # 4. Mutated build block (broken executable name) must FAIL verbatim execution
        mut3 = (
            orig.replace("./build/pl_cpp_consumer", "./build/pl_cpp_missing_exe")
            .replace(".\\build\\Release\\pl_cpp_consumer.exe", ".\\build\\Release\\pl_cpp_missing_exe.exe")
            .replace(".\\build\\pl_cpp_consumer.exe", ".\\build\\pl_cpp_missing_exe.exe")
        )
        if mut3 == orig:
            print("SELF-TEST FAIL: could not mutate cpp build block in README", file=sys.stderr)
            return 1
        r3 = tmp / "README_bad_build.md"
        r3.write_text(mut3, encoding="utf-8")
        ok3, _ = verify_readme(r3, platform, serve_dir=serve_dir, archive_name=archive_name)
        if ok3:
            print("SELF-TEST FAIL: README with mutated cpp build block unexpectedly passed", file=sys.stderr)
            return 1

    print(f"README_COMMANDS_SELF_TEST_OK platform={platform} (clean=pass, bad_cmd=fail, bad_fault_limit=fail, bad_build_cmd=fail)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract and verify exact PeripheralLink README quickstart commands & examples.")
    ap.add_argument("--readme", required=True, help="Path to README.md")
    ap.add_argument("--platform", required=True, help="Platform label (e.g., linux-x64, windows-x64, macos-arm64)")
    ap.add_argument("--serve-dir", help="Local directory containing release archive(s) and SHA256SUMS.txt")
    ap.add_argument("--archive-name", help="Optional archive filename override (e.g., for dry-run branch tags)")
    ap.add_argument("--live-release", action="store_true", help="Run download commands verbatim against live GitHub Releases")
    ap.add_argument("--self-test", action="store_true", help="Run clean + mutated-README self-test")
    args = ap.parse_args()

    if args.self_test:
        if not args.serve_dir:
            ap.error("--self-test requires --serve-dir")
        return run_self_test(Path(args.readme), args.platform, Path(args.serve_dir), args.archive_name)

    ok, errs = verify_readme(
        Path(args.readme),
        args.platform,
        serve_dir=Path(args.serve_dir) if args.serve_dir else None,
        archive_name=args.archive_name,
        live_release=args.live_release,
    )
    if not ok:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    print(f"README_COMMANDS_VERIFY_OK platform={args.platform} quickstart=ok cpp=ok c=ok java=ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
