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

The blocks of docs/guides/ run after those of the README, with the same unpacked SDK (see verify_guides.py).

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
import signal
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from verify_guides import GUIDES, run_guides, wrong_command_is_noticed

REQUIRED_MARKERS = (
    "pl-quickstart:bash",
    "pl-quickstart:powershell",
    "pl-recorded:path-bash",
    "pl-recorded:path-powershell",
    "pl-recorded:simulate",
    "pl-recorded:record-proxy",
    "pl-recorded:send",
    "pl-recorded:serve-loop",
    "pl-recorded:serve-fault",
    "pl-recorded:learn-bash",
    "pl-recorded:learn-powershell",
    "pl-recorded:diff",
    "pl-recorded:any-order-serve",
    "pl-recorded:any-order-send",
    "pl-recorded:ask-serve",
    "pl-recorded:ask-send",
    "pl-recorded:times-serve",
    "pl-recorded:terminal-bash",
    "pl-recorded:terminal-powershell",
    "pl-recorded:terminal-serve",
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


def _shell_cmd(script: str, is_windows: bool, allow_last_exit: bool = False) -> list[str]:
    if is_windows:
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            raise RuntimeError("neither pwsh nor powershell found")
        if allow_last_exit:
            lines = [ln for ln in script.splitlines() if ln.strip()]
            head = "\n".join(lines[:-1])
            last = lines[-1] if lines else ""
            full_ps = (
                "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n"
                "$ErrorActionPreference = 'Stop'\n"
                + (head + "\n" if head else "")
                + "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $false }\n"
                + last + "\n"
                + "exit $LASTEXITCODE\n"
            )
        else:
            full_ps = (
                "if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $true }\n"
                "$ErrorActionPreference = 'Stop'\n"
                + script
                + "\n"
            )
        return [pwsh, "-NoProfile", "-Command", full_ps]
    return ["bash", "-euo", "pipefail", "-c", script]


def _wait_tcp_port(host: str, port: int, timeout_s: float = 10.0) -> bool:
    import socket
    import time

    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.05)
    return False


def _start_bg(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.Popen[str]:
    kwargs: dict[str, object] = {
        "cwd": str(cwd),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)  # type: ignore[arg-type]


def _drain_for_marker(
    proc: subprocess.Popen[str], marker: str, timeout_s: float = 10.0
) -> tuple[bool, list[str], threading.Thread]:
    lines: list[str] = []
    ready = threading.Event()

    def _reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)
            if marker in line:
                ready.set()

    thr = threading.Thread(target=_reader, daemon=True)
    thr.start()
    ok = ready.wait(timeout=timeout_s)
    return ok, lines, thr


def _stop_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    else:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            proc.kill()
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _run_recorded_device_blocks(
    blocks: dict[str, str],
    sdk_root: Path,
    work_dir: Path,
    is_windows: bool,
    env: dict[str, str],
) -> list[str]:
    """Run all marked blocks from 'A Recorded Device in Place of the Real One' to 'Talk to a Device Yourself' verbatim."""
    import time

    path_setup = blocks["pl-recorded:path-powershell" if is_windows else "pl-recorded:path-bash"].strip()
    sim_cmd = blocks["pl-recorded:simulate"].strip()
    proxy_cmd = blocks["pl-recorded:record-proxy"].strip()
    send_cmd = blocks["pl-recorded:send"].strip()
    serve_cmd = blocks["pl-recorded:serve-loop"].strip()
    fault_cmd = blocks["pl-recorded:serve-fault"].strip()
    learn_script = blocks["pl-recorded:learn-powershell" if is_windows else "pl-recorded:learn-bash"].strip()
    diff_script = blocks["pl-recorded:diff"].strip()

    rec_env = env.copy()
    rec_env["PL_VIRTUAL_STATE"] = str(work_dir / "virtual-state.json")

    def with_path(body: str, allow_last_exit: bool = False) -> list[str]:
        return _shell_cmd(f"{path_setup}\n{body}", is_windows, allow_last_exit=allow_last_exit)

    # 1. Start simulated printer (9100), record via proxy (9200), send @ID? through proxy, wait for recording file.
    sim_proc = _start_bg(with_path(sim_cmd), work_dir, rec_env)
    proxy_proc = None
    try:
        if not _wait_tcp_port("127.0.0.1", 9100, timeout_s=10.0):
            return ["[recorded] pl-cli simulate did not open 127.0.0.1:9100 in time"]
        proxy_proc = _start_bg(with_path(proxy_cmd), work_dir, rec_env)
        p_ok, p_lines, p_thr = _drain_for_marker(proxy_proc, "RECORD_READY", timeout_s=10.0)
        if not p_ok:
            return [f"[recorded] pl-cli record --proxy did not emit RECORD_READY: {''.join(p_lines)!r}"]
        send_p = subprocess.run(with_path(send_cmd), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=20)
        if send_p.returncode != 0 or EXPECTED_ID_REPLY not in send_p.stdout:
            return [f"[recorded] send through proxy failed rc={send_p.returncode} out={send_p.stdout!r} err={send_p.stderr!r}"]
        proxy_proc.wait(timeout=15)
        p_thr.join(timeout=3)
        if proxy_proc.returncode != 0 or not (work_dir / "device.jsonl").is_file():
            return [f"[recorded] record --proxy failed rc={proxy_proc.returncode} out={''.join(p_lines)!r}"]
    finally:
        if proxy_proc is not None:
            _stop_proc(proxy_proc)
        _stop_proc(sim_proc)
        time.sleep(0.1)

    # 2. Serve device.jsonl --loop on 127.0.0.1:9200 and run verbatim send block twice.
    serve_proc = _start_bg(with_path(serve_cmd), work_dir, rec_env)
    try:
        s_ok, s_lines, _ = _drain_for_marker(serve_proc, "SERVE_READY", timeout_s=10.0)
        if not s_ok:
            return [f"[recorded] pl-cli serve --loop did not emit SERVE_READY: {''.join(s_lines)!r}"]
        for attempt in (1, 2):
            sp = subprocess.run(with_path(send_cmd), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=20)
            if sp.returncode != 0 or EXPECTED_ID_REPLY not in sp.stdout:
                return [f"[recorded] serve --loop client {attempt} failed rc={sp.returncode} out={sp.stdout!r} err={sp.stderr!r}"]
    finally:
        _stop_proc(serve_proc)
        time.sleep(0.1)

    # 3. Serve device.jsonl --loop --fault accept_never_reply --max-activations 1: first send exits 1, second succeeds.
    fault_proc = _start_bg(with_path(fault_cmd), work_dir, rec_env)
    try:
        f_ok, f_lines, _ = _drain_for_marker(fault_proc, "SERVE_READY", timeout_s=10.0)
        if not f_ok:
            return [f"[recorded] pl-cli serve --fault did not emit SERVE_READY: {''.join(f_lines)!r}"]
        s1 = subprocess.run(with_path(send_cmd, allow_last_exit=True), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=20)
        if s1.returncode != 1:
            return [f"[recorded] serve --fault first send expected exit 1, got {s1.returncode} out={s1.stdout!r} err={s1.stderr!r}"]
        s2 = subprocess.run(with_path(send_cmd), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=20)
        if s2.returncode != 0 or EXPECTED_ID_REPLY not in s2.stdout:
            return [f"[recorded] serve --fault second send failed rc={s2.returncode} out={s2.stdout!r} err={s2.stderr!r}"]
    finally:
        _stop_proc(fault_proc)

    # 4. Learn the rules from three recordings: the fourth is equal, and new firmware is the one difference.
    diff_dir = work_dir / "ex_diff"
    diff_dir.mkdir(parents=True, exist_ok=True)
    diff_env = rec_env.copy()
    diff_env["PATH"] = str(sdk_root / "bin") + os.pathsep + diff_env.get("PATH", "")
    lp, dp = (
        subprocess.run(
            _shell_cmd(script, is_windows, allow_last_exit=True),
            cwd=str(diff_dir),
            env=diff_env,
            text=True,
            capture_output=True,
            timeout=90,
        )
        for script in (learn_script, diff_script)
    )
    if lp.returncode != 0 or "in 3 recordings:" not in lp.stdout or "No rule for:" in lp.stdout:
        return [f"[recorded-learn] got {lp.returncode} out={lp.stdout!r} err={lp.stderr!r}"]
    if dp.returncode != 3:
        return [f"[recorded-diff] expected exit 3 for the new firmware, got {dp.returncode} out={dp.stdout!r} err={dp.stderr!r}"]
    if "Recordings differ (1 difference(s))" not in dp.stdout or "exchange 1 reply differs" not in dp.stdout:
        return [f"[recorded-diff] unexpected diff output: {dp.stdout!r}"]

    # 5. The same requests in another order, each from a client of its own.
    any_proc = _start_bg(_shell_cmd(blocks["pl-recorded:any-order-serve"].strip(), is_windows), diff_dir, diff_env)
    try:
        a_ok, a_lines, _ = _drain_for_marker(any_proc, "SERVE_READY", timeout_s=10.0)
        if not a_ok:
            return [f"[recorded-any-order] pl-cli serve did not emit SERVE_READY: {''.join(a_lines)!r}"]
        ap = subprocess.run(
            _shell_cmd(blocks["pl-recorded:any-order-send"].strip(), is_windows),
            cwd=str(diff_dir), env=diff_env, text=True, capture_output=True, timeout=60,
        )
        if ap.returncode != 0 or ap.stdout.count("PAPER=OK") != 2 or ap.stdout.count("OK PRINTED 1") != 1:
            return [f"[recorded-any-order] got {ap.returncode} out={ap.stdout!r} err={ap.stderr!r}"]
    finally:
        _stop_proc(any_proc)

    # 6. A request that was not recorded: the printer answers it once, and the recording from then on.
    sim_proc = _start_bg(with_path(sim_cmd), work_dir, rec_env)
    ask_proc = None
    try:
        if not _wait_tcp_port("127.0.0.1", 9100, timeout_s=10.0):
            return ["[recorded-ask] pl-cli simulate did not open 127.0.0.1:9100 in time"]
        ask_proc = _start_bg(with_path(blocks["pl-recorded:ask-serve"].strip()), work_dir, rec_env)
        k_ok, k_lines, _ = _drain_for_marker(ask_proc, "SERVE_READY", timeout_s=10.0)
        if not k_ok:
            return [f"[recorded-ask] pl-cli serve did not emit SERVE_READY: {''.join(k_lines)!r}"]
        for source in ("answered by the device, added as exchange 2", "from the recording, exchange 2"):
            kp = subprocess.run(with_path(blocks["pl-recorded:ask-send"].strip()), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=20)
            until = time.monotonic() + 15
            while source not in "".join(k_lines) and time.monotonic() < until:
                time.sleep(0.05)
            if kp.returncode != 0 or "PAPER=OK" not in kp.stdout or source not in "".join(k_lines):
                return [f"[recorded-ask] not {source!r}: rc={kp.returncode} out={kp.stdout!r} err={kp.stderr!r} serve={''.join(k_lines)!r}"]
            _stop_proc(sim_proc)
    finally:
        if ask_proc is not None:
            _stop_proc(ask_proc)
        _stop_proc(sim_proc)

    # 7. A session with the terminal, which the printer answers, and then its recording. And the times of a recording.
    sim_proc = _start_bg(with_path(sim_cmd), work_dir, rec_env)
    try:
        if not _wait_tcp_port("127.0.0.1", 9100, timeout_s=10.0):
            return ["[terminal] pl-cli simulate did not open 127.0.0.1:9100 in time"]
        typed = blocks["pl-recorded:terminal-powershell" if is_windows else "pl-recorded:terminal-bash"].strip()
        tp = subprocess.run(with_path(typed), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=30)
        if tp.returncode != 0 or EXPECTED_ID_REPLY not in tp.stdout or "PAPER=OK" not in tp.stdout or not (work_dir / "typed.jsonl").is_file():
            return [f"[terminal] got {tp.returncode} out={tp.stdout!r} err={tp.stderr!r}"]
    finally:
        _stop_proc(sim_proc)
        time.sleep(0.1)
    for marker in ("pl-recorded:terminal-serve", "pl-recorded:times-serve"):
        serve_proc = _start_bg(with_path(blocks[marker].strip()), work_dir, rec_env)
        try:
            s_ok, s_lines, _ = _drain_for_marker(serve_proc, "SERVE_READY", timeout_s=10.0)
            if not s_ok:
                return [f"[{marker}] pl-cli serve did not emit SERVE_READY: {''.join(s_lines)!r}"]
            sp = subprocess.run(with_path(send_cmd), cwd=str(work_dir), env=rec_env, text=True, capture_output=True, timeout=20)
            if sp.returncode != 0 or EXPECTED_ID_REPLY not in sp.stdout:
                return [f"[{marker}] got {sp.returncode} out={sp.stdout!r} err={sp.stderr!r} serve={''.join(s_lines)!r}"]
        finally:
            _stop_proc(serve_proc)
            time.sleep(0.1)
    return []


def verify_readme(
    readme_path: Path,
    platform: str,
    serve_dir: Path | None = None,
    archive_name: str | None = None,
    live_release: bool = False,
    guides: Path | None = None,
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
            errs.extend(_run_recorded_device_blocks(blocks, sdk_root, work_dir, is_windows, env))
            if guides is not None and not errs:
                errs, counts = run_guides(guides, sdk_root, is_windows, env, _shell_cmd)
                if not errs and not wrong_command_is_noticed(guides, sdk_root, is_windows, env, _shell_cmd):
                    errs = ["[guides] a guide with a command that does not exist passed"]
                print(f"GUIDE_COMMANDS platform={platform} " + " ".join(f"{k}={v}" for k, v in counts.items()), flush=True)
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
        guides=GUIDES,
    )
    if not ok:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    print(f"README_COMMANDS_VERIFY_OK platform={args.platform} quickstart=ok cpp=ok c=ok java=ok recorded=ok diff=ok guides=ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
