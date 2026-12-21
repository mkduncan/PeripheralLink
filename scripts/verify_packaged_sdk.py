#!/usr/bin/env python3
"""
Verify an unpacked PeripheralLink SDK release archive by running the packaged
`pl-cli` binary directly from the extracted archive directory against:
  1. All 4 shipped JSON device profiles (`doctor`)
  2. In-process simulator (`send sim-tcp:... @ID?`, `@STAT?`, `verify`)
  3. Record and replay (`record` -> `replay`, byte-exact)
  4. Loopback TCP server (`simulate`), independent Python socket oracle, and
     packaged `pl-cli` TCP client round trip

Also provides `--self-test` to confirm clean archives pass while missing or
corrupt profile archives fail.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

REQUIRED_PROFILES = (
    "profiles/reference-label-printer.json",
    "profiles/generic-raw-tcp.json",
    "profiles/generic-serial.json",
    "profiles/generic-usb-printer.json",
)

REQUIRED_JSON_FILES = (
    "schemas/device-profile.schema.json",
    "schemas/device-definition.schema.json",
    "schemas/fault-scenario.schema.json",
    "models/reference-label-printer.json",
    "models/device-model-library.json",
    "siblings.lock",
)

REQUIRED_HEADERS = (
    "include/pl/c_api.h",
    "include/pl/extension_abi.h",
    "include/pl_contract/pl_contract_wire.h",
    "include/pl_contract/pl_contract_defs.h",
)

REQUIRED_META = (
    "LICENSE",
    "CHANGELOG.md",
)

JAVA_SRC_DIR = "bindings/java/src/io/github/mkduncan/peripherallink"
REQUIRED_JAVA_SOURCES = (
    f"{JAVA_SRC_DIR}/NativeBridge.java",
    f"{JAVA_SRC_DIR}/PeripheralLink.java",
    f"{JAVA_SRC_DIR}/PeripheralLinkException.java",
    f"{JAVA_SRC_DIR}/PeripheralLinkJavaTest.java",
)


def _jni_rel_for_platform(platform: str) -> str:
    p = platform.lower()
    if p.startswith("windows"):
        return "bin/peripherallink_jni.dll"
    if p.startswith("macos") or p.startswith("darwin"):
        return "lib/libperipherallink_jni.dylib"
    return "lib/libperipherallink_jni.so"


def _find_java_tool(tool: str) -> str | None:
    exe = f"{tool}.exe" if sys.platform == "win32" else tool
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        cand = Path(java_home) / "bin" / exe
        if cand.is_file():
            return str(cand)
    return shutil.which(tool)


def _verify_packaged_mcp(mcp_path: Path, cwd: Path) -> list[str]:
    errs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pl_pkg_mcp_") as td:
        audit_path = Path(td) / "audit.jsonl"
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "pl_send_command",
                "arguments": {"uri": "sim-tcp:192.0.2.10:9100", "command": "@ID?", "idempotent": True},
            }},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "pl_send_command",
                "arguments": {"uri": "tcp:127.0.0.1:631", "command": "@ID?", "idempotent": True},
            }},
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        try:
            proc = subprocess.run(
                [str(mcp_path), "--quota", "8", "--audit-log", str(audit_path)],
                cwd=str(cwd),
                input=stdin_payload,
                text=True,
                capture_output=True,
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [f"packaged pl-mcp-server failed to run: {exc}"]
        if proc.returncode != 0:
            return [f"packaged pl-mcp-server exited rc={proc.returncode} stderr={proc.stderr.strip()!r}"]
        try:
            lines = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
        except json.JSONDecodeError as exc:
            return [f"packaged pl-mcp-server emitted invalid JSON: {exc}"]
        if len(lines) != 4:
            return [f"packaged pl-mcp-server expected 4 responses, got {len(lines)}"]
        server_name = lines[0].get("result", {}).get("serverInfo", {}).get("name")
        if server_name != "peripherallink-mcp":
            errs.append(f"unexpected MCP serverInfo.name: {server_name!r}")
        tools = lines[1].get("result", {}).get("tools", [])
        tool_names = {t.get("name", "") for t in tools if isinstance(t, dict)}
        req_tools = {"pl_list_providers", "pl_discover_devices", "pl_send_command", "pl_run_scenario", "pl_inject_fault"}
        if len(tools) < 5 or not req_tools.issubset(tool_names):
            errs.append(f"packaged MCP tools/list missing required tools: got {sorted(tool_names)}")
        for tn in tool_names:
            if "probe" in tn.lower() or "scan" in tn.lower():
                errs.append(f"packaged MCP tools/list exposed disallowed probe/scan tool: {tn}")
        r3 = lines[2].get("result", {})
        if r3.get("isError") is True:
            errs.append(f"packaged MCP virtual send failed: {r3}")
        else:
            try:
                body = json.loads(r3["content"][0]["text"])
                if "PL-REF-LP1" not in body.get("untrusted_device_output", "") or "UNTRUSTED_DEVICE_DATA" not in body.get("trust_boundary", ""):
                    errs.append(f"packaged MCP virtual send missing expected reply/boundary: {body}")
            except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
                errs.append(f"packaged MCP virtual send malformed payload: {exc}")
        r4 = lines[3].get("result", {})
        if r4.get("isError") is not True:
            errs.append(f"packaged MCP physical send was not blocked: {r4}")
    return errs


def _verify_packaged_jni(extract_dir: Path, jni_rel: str) -> list[str]:
    javac = _find_java_tool("javac")
    java = _find_java_tool("java")
    if not javac or not java:
        return ["javac/java not found (set JAVA_HOME or install JDK 8+ to verify packaged JNI library)"]
    jni_path = extract_dir / jni_rel
    java_files = [str(extract_dir / rel) for rel in REQUIRED_JAVA_SOURCES]
    with tempfile.TemporaryDirectory(prefix="pl_pkg_jni_") as td:
        classes_dir = Path(td) / "classes"
        classes_dir.mkdir(parents=True, exist_ok=True)
        try:
            comp = subprocess.run(
                [javac, "--release", "8", "-d", str(classes_dir)] + java_files,
                cwd=str(extract_dir),
                text=True,
                capture_output=True,
                timeout=30,
            )
            if comp.returncode != 0:
                return [f"javac failed compiling packaged Java bindings rc={comp.returncode} stderr={comp.stderr.strip()!r}"]
            runp = subprocess.run(
                [java, "-cp", str(classes_dir), "io.github.mkduncan.peripherallink.PeripheralLinkJavaTest", str(jni_path)],
                cwd=str(extract_dir),
                text=True,
                capture_output=True,
                timeout=30,
            )
            if runp.returncode != 0 or "JAVA_JNI_8PLUS_TEST_PASSED" not in runp.stdout:
                return [f"packaged JNI test failed rc={runp.returncode} stdout={runp.stdout.strip()!r} stderr={runp.stderr.strip()!r}"]
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [f"packaged JNI verification exception: {exc}"]
    return []


def _is_safe_relpath(name: str) -> bool:
    if not name or name.startswith("/") or name.startswith("\\"):
        return False
    # Reject Windows drive letters like C:\ or C:/
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        return False
    norm = name.replace("\\", "/")
    parts = norm.split("/")
    return all(part != ".." for part in parts)


def _extract_archive(archive_path: Path, dest_dir: Path) -> list[str]:
    errs: list[str] = []
    lower_name = archive_path.name.lower()
    if lower_name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if not _is_safe_relpath(info.filename):
                    errs.append(f"unsafe zip entry path: {info.filename!r}")
                    return errs
            zf.extractall(dest_dir)
    elif lower_name.endswith(".tar.gz") or lower_name.endswith(".tgz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                # Strip leading "./" created by `tar -C stage .`
                mname = member.name
                if mname == ".":
                    continue
                if mname.startswith("./"):
                    mname = mname[2:]
                if not _is_safe_relpath(mname):
                    errs.append(f"unsafe tar entry path: {member.name!r}")
                    return errs
            if hasattr(tarfile, "data_filter"):
                tf.extractall(dest_dir, filter="data")
            else:
                tf.extractall(dest_dir)
    else:
        errs.append(f"unsupported archive extension: {archive_path.name}")
    return errs


def _run_cli_json(cli_path: Path, cwd: Path, args: list[str], timeout_s: int = 20) -> tuple[int, dict | None, str]:
    proc = subprocess.run(
        [str(cli_path)] + args,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        timeout=timeout_s,
    )
    parsed: dict | None = None
    if proc.stdout.strip():
        try:
            obj = json.loads(proc.stdout)
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            parsed = None
    detail = f"rc={proc.returncode} stdout={proc.stdout.strip()!r} stderr={proc.stderr.strip()!r}"
    return proc.returncode, parsed, detail


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _recv_line(sock: socket.socket, timeout_s: float = 1.5) -> str:
    sock.settimeout(timeout_s)
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf.extend(chunk)
        if b"\n" in buf:
            break
    return buf.decode("utf-8", errors="replace")


def verify_archive(archive_path: Path, platform: str) -> tuple[bool, list[str]]:
    errs: list[str] = []
    if not archive_path.is_file():
        return False, [f"archive not found: {archive_path}"]

    is_windows = platform.lower().startswith("windows")
    cli_rel = "bin/pl-cli.exe" if is_windows else "bin/pl-cli"
    mcp_rel = "bin/pl-mcp-server.exe" if is_windows else "bin/pl-mcp-server"
    jni_rel = _jni_rel_for_platform(platform)

    with tempfile.TemporaryDirectory(prefix="pl_pkg_verify_") as tmp_str:
        extract_dir = Path(tmp_str)
        ext_errs = _extract_archive(archive_path, extract_dir)
        if ext_errs:
            return False, ext_errs

        # 1. Verify required files exist and JSON files parse cleanly
        cli_path = extract_dir / cli_rel
        if not cli_path.is_file():
            errs.append(f"missing packaged CLI binary: {cli_rel}")
        elif not is_windows and not os.access(cli_path, os.X_OK):
            errs.append(f"packaged CLI binary is not executable: {cli_rel}")

        mcp_path = extract_dir / mcp_rel
        if not mcp_path.is_file():
            errs.append(f"missing packaged MCP server binary: {mcp_rel}")
        elif not is_windows and not os.access(mcp_path, os.X_OK):
            errs.append(f"packaged MCP server binary is not executable: {mcp_rel}")

        jni_path = extract_dir / jni_rel
        if not jni_path.is_file():
            errs.append(f"missing packaged JNI library: {jni_rel}")

        for rel in REQUIRED_JAVA_SOURCES:
            if not (extract_dir / rel).is_file():
                errs.append(f"missing required Java source: {rel}")

        for rel in REQUIRED_PROFILES:
            p = extract_dir / rel
            if not p.is_file():
                errs.append(f"missing required profile: {rel}")

        for rel in REQUIRED_JSON_FILES:
            p = extract_dir / rel
            if not p.is_file():
                errs.append(f"missing required JSON file: {rel}")
            else:
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if not isinstance(data, dict) or not data:
                        errs.append(f"JSON file must be a non-empty object: {rel}")
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    errs.append(f"invalid JSON file {rel}: {exc}")

        for rel in REQUIRED_HEADERS:
            if not (extract_dir / rel).is_file():
                errs.append(f"missing required header: {rel}")

        for rel in REQUIRED_META:
            if not (extract_dir / rel).is_file():
                errs.append(f"missing required metadata file: {rel}")

        if errs:
            return False, errs

        # 2. Load every shipped profile via packaged pl-cli doctor
        for rel_prof in REQUIRED_PROFILES:
            try:
                rc, obj, detail = _run_cli_json(
                    cli_path, extract_dir, ["--json", "--profile-file", rel_prof, "doctor"]
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                errs.append(f"doctor failed to run with {rel_prof}: {exc}")
                return False, errs
            if rc != 0 or obj is None or obj.get("ok") is not True:
                errs.append(f"doctor failed for {rel_prof}: {detail}")
                continue
            if int(obj.get("providers_registered", 0)) < 6:
                errs.append(f"doctor reported <6 providers for {rel_prof}: {detail}")
            if int(obj.get("profiles_loaded", 0)) < 4:
                errs.append(f"doctor reported <4 profiles for {rel_prof}: {detail}")

        if errs:
            return False, errs

        # 3. Simulator replies & conformance verify via packaged pl-cli
        ref_prof = "profiles/reference-label-printer.json"
        for query, expected_sub in (("@ID?", "PL-REF-LP1"), ("@STAT?", "STATE=READY")):
            try:
                rc, obj, detail = _run_cli_json(
                    cli_path,
                    extract_dir,
                    ["--json", "--profile-file", ref_prof, "send", "sim-tcp:192.0.2.10:9100", query],
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                errs.append(f"simulator send {query} exception: {exc}")
                return False, errs
            if rc != 0 or obj is None or obj.get("ok") is not True or expected_sub not in str(obj.get("reply", "")):
                errs.append(f"simulator send {query} failed (expected {expected_sub!r}): {detail}")

        try:
            rc, obj, detail = _run_cli_json(
                cli_path, extract_dir, ["--json", "--profile-file", ref_prof, "verify"]
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            errs.append(f"verify exception: {exc}")
            return False, errs
        suites = obj.get("suites") if isinstance(obj, dict) else None
        if rc != 0 or obj is None or obj.get("ok") is not True or not isinstance(suites, list) or len(suites) < 6:
            errs.append(f"conformance verify failed (expected >=6 suites): {detail}")

        if errs:
            return False, errs

        # 4. Packaged pl-cli record & replay against simulator
        with tempfile.TemporaryDirectory(prefix="pl_pkg_rec_") as rec_tmp:
            rec_file = Path(rec_tmp) / "session.jsonl"
            try:
                rc, obj, detail = _run_cli_json(
                    cli_path,
                    extract_dir,
                    ["--json", "record", str(rec_file), "sim-tcp:192.0.2.10:9100"],
                )
                if rc != 0 or obj is None or obj.get("ok") is not True or obj.get("commands") != 6:
                    errs.append(f"packaged record failed: {detail}")
                else:
                    rc2, obj2, detail2 = _run_cli_json(
                        cli_path,
                        extract_dir,
                        ["--json", "replay", str(rec_file)],
                    )
                    if (
                        rc2 != 0
                        or obj2 is None
                        or obj2.get("ok") is not True
                        or obj2.get("byte_exact") is not True
                        or obj2.get("exchanges_replayed") != 6
                    ):
                        errs.append(f"packaged replay failed: {detail2}")
            except (OSError, subprocess.TimeoutExpired) as exc:
                errs.append(f"packaged record/replay exception: {exc}")

        if errs:
            return False, errs

        # 5. Packaged pl-cli TCP simulate + independent Python oracle + packaged pl-cli TCP client
        port = _pick_free_port()
        proc = subprocess.Popen(
            [str(cli_path), "simulate", str(port), "5000"],
            cwd=str(extract_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        oracle_ok = False
        cli_tcp_ok = False
        try:
            sock: socket.socket | None = None
            for _ in range(40):
                if proc.poll() is not None:
                    out_b, err_b = proc.communicate(timeout=2)
                    errs.append(
                        f"packaged simulate exited early rc={proc.returncode} "
                        f"stdout={out_b!r} stderr={err_b!r}"
                    )
                    return False, errs
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                    break
                except OSError:
                    time.sleep(0.05)
            if sock is None:
                errs.append(f"independent Python TCP oracle could not connect to 127.0.0.1:{port}")
                return False, errs

            with sock:
                for cmd_bytes, exp in (
                    (b"@ID?\r\n", "PL-REF-LP1"),
                    (b"@SET media.darkness=27\r\n", "OK media.darkness=27"),
                    (b"@GET media.darkness\r\n", "media.darkness=27"),
                    (b"@PRINT 3\r\n", "OK PRINTED 3"),
                ):
                    sock.sendall(cmd_bytes)
                    reply = _recv_line(sock, timeout_s=1.5)
                    if exp not in reply:
                        errs.append(f"TCP oracle mismatch for {cmd_bytes!r}: got {reply!r}, expected {exp!r}")
                        break
                else:
                    oracle_ok = True

            if oracle_ok:
                last_detail = ""
                for _ in range(6):
                    rc, obj, detail = _run_cli_json(
                        cli_path,
                        extract_dir,
                        [
                            "--json",
                            "--profile-file",
                            ref_prof,
                            "send",
                            f"tcp:127.0.0.1:{port}",
                            "@GET media.darkness",
                        ],
                    )
                    last_detail = detail
                    if rc == 0 and obj is not None and obj.get("ok") is True and "media.darkness=27" in str(obj.get("reply", "")):
                        cli_tcp_ok = True
                        break
                    time.sleep(0.1)
                if not cli_tcp_ok:
                    errs.append(f"packaged pl-cli TCP client round trip failed: {last_detail}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            errs.append(f"TCP oracle/client exception: {exc}")
        finally:
            if proc.poll() is None:
                if oracle_ok and cli_tcp_ok:
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.terminate()
                        proc.wait(timeout=5)
                        errs.append("packaged simulate did not exit within 15s")
                else:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
            else:
                # Reap pipes cleanly
                try:
                    proc.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    pass

        if oracle_ok and cli_tcp_ok and proc.returncode != 0:
            errs.append(f"packaged simulate exited with non-zero rc={proc.returncode}")

        if errs:
            return False, errs

        # 6. Packaged pl-mcp-server initialize, tools/list, virtual fence & physical block
        errs.extend(_verify_packaged_mcp(mcp_path, extract_dir))
        if errs:
            return False, errs

        # 7. Compile packaged Java sources (--release 8) and load unpacked JNI library
        errs.extend(_verify_packaged_jni(extract_dir, jni_rel))

    return len(errs) == 0, errs


def _write_archive_from_stage(stage_dir: Path, archive_path: Path, use_zip: bool) -> None:
    if use_zip:
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(stage_dir.rglob("*")):
                if item.is_file():
                    arc = item.relative_to(stage_dir).as_posix()
                    zf.write(item, arcname=arc)
    else:
        with tarfile.open(archive_path, "w:gz") as tf:
            for item in sorted(stage_dir.rglob("*")):
                if item.is_file():
                    arc = "./" + item.relative_to(stage_dir).as_posix()
                    tf.add(item, arcname=arc)


def _populate_stage(
    stage_dir: Path,
    cli_path: Path,
    mcp_path: Path,
    jni_path: Path,
    repo_root: Path,
    contract_root: Path,
    platform: str,
) -> None:
    is_windows = platform.lower().startswith("windows")
    cli_dst = stage_dir / ("bin/pl-cli.exe" if is_windows else "bin/pl-cli")
    cli_dst.parent.mkdir(parents=True, exist_ok=True)
    cli_dst.write_bytes(cli_path.read_bytes())
    if not is_windows:
        os.chmod(cli_dst, 0o755)

    mcp_dst = stage_dir / ("bin/pl-mcp-server.exe" if is_windows else "bin/pl-mcp-server")
    mcp_dst.parent.mkdir(parents=True, exist_ok=True)
    mcp_dst.write_bytes(mcp_path.read_bytes())
    if not is_windows:
        os.chmod(mcp_dst, 0o755)

    jni_dst = stage_dir / _jni_rel_for_platform(platform)
    jni_dst.parent.mkdir(parents=True, exist_ok=True)
    jni_dst.write_bytes(jni_path.read_bytes())
    if not is_windows:
        os.chmod(jni_dst, 0o755)

    for rel in REQUIRED_PROFILES + REQUIRED_JAVA_SOURCES + (
        "schemas/device-profile.schema.json",
        "schemas/device-definition.schema.json",
        "schemas/fault-scenario.schema.json",
        "models/reference-label-printer.json",
        "models/device-model-library.json",
        "LICENSE",
        "CHANGELOG.md",
        "siblings.lock",
        "include/pl/c_api.h",
        "include/pl/extension_abi.h",
    ):
        src = repo_root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Self-test source missing: {src}")
        dst = stage_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())

    for rel in (
        "include/pl_contract/pl_contract_wire.h",
        "include/pl_contract/pl_contract_defs.h",
    ):
        src = contract_root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Self-test contract header missing: {src}")
        dst = stage_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())


def run_self_test(cli_path: Path, mcp_path: Path, jni_path: Path, repo_root: Path, contract_root: Path) -> int:
    if sys.platform == "win32":
        platform = "windows-x64"
        use_zip = True
        ext = ".zip"
    elif sys.platform == "darwin":
        platform = "macos-arm64"
        use_zip = False
        ext = ".tar.gz"
    else:
        platform = "linux-x64"
        use_zip = False
        ext = ".tar.gz"

    for label, p in (("CLI", cli_path), ("MCP", mcp_path), ("JNI", jni_path)):
        if not p.is_file():
            print(f"ERROR: self-test {label} binary not found: {p}", file=sys.stderr)
            return 2

    with tempfile.TemporaryDirectory(prefix="pl_pkg_selftest_") as tmp_str:
        tmp = Path(tmp_str)

        # 1. Clean archive must PASS
        clean_stage = tmp / "clean"
        _populate_stage(clean_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform)
        clean_arc = tmp / f"clean{ext}"
        _write_archive_from_stage(clean_stage, clean_arc, use_zip=use_zip)
        ok_clean, errs_clean = verify_archive(clean_arc, platform)
        if not ok_clean:
            print(f"SELF-TEST FAIL: clean archive failed: {errs_clean}", file=sys.stderr)
            return 1

        # 2. Missing profile must FAIL naming reference-label-printer.json
        miss_stage = tmp / "missing_profile"
        _populate_stage(miss_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform)
        (miss_stage / "profiles/reference-label-printer.json").unlink()
        miss_arc = tmp / f"missing_profile{ext}"
        _write_archive_from_stage(miss_stage, miss_arc, use_zip=use_zip)
        ok_miss, errs_miss = verify_archive(miss_arc, platform)
        if ok_miss:
            print("SELF-TEST FAIL: missing-profile archive unexpectedly passed", file=sys.stderr)
            return 1
        if not any("reference-label-printer.json" in e for e in errs_miss):
            print(f"SELF-TEST FAIL: missing-profile error did not name file: {errs_miss}", file=sys.stderr)
            return 1

        # 3. Corrupt profile must FAIL
        corrupt_stage = tmp / "corrupt_profile"
        _populate_stage(corrupt_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform)
        (corrupt_stage / "profiles/generic-serial.json").write_text("{corrupt", encoding="utf-8")
        corrupt_arc = tmp / f"corrupt_profile{ext}"
        _write_archive_from_stage(corrupt_stage, corrupt_arc, use_zip=use_zip)
        ok_corrupt, _errs_corrupt = verify_archive(corrupt_arc, platform)
        if ok_corrupt:
            print("SELF-TEST FAIL: corrupt-profile archive unexpectedly passed", file=sys.stderr)
            return 1

        # 4. Missing pl-mcp-server must FAIL naming pl-mcp-server
        miss_mcp_stage = tmp / "missing_mcp"
        _populate_stage(miss_mcp_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform)
        (miss_mcp_stage / ("bin/pl-mcp-server.exe" if use_zip else "bin/pl-mcp-server")).unlink()
        miss_mcp_arc = tmp / f"missing_mcp{ext}"
        _write_archive_from_stage(miss_mcp_stage, miss_mcp_arc, use_zip=use_zip)
        ok_mm, errs_mm = verify_archive(miss_mcp_arc, platform)
        if ok_mm or not any("pl-mcp-server" in e for e in errs_mm):
            print(f"SELF-TEST FAIL: missing-mcp check failed: ok={ok_mm} errs={errs_mm}", file=sys.stderr)
            return 1

        # 5. Missing peripherallink_jni must FAIL naming peripherallink_jni
        miss_jni_stage = tmp / "missing_jni"
        _populate_stage(miss_jni_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform)
        (miss_jni_stage / _jni_rel_for_platform(platform)).unlink()
        miss_jni_arc = tmp / f"missing_jni{ext}"
        _write_archive_from_stage(miss_jni_stage, miss_jni_arc, use_zip=use_zip)
        ok_mj, errs_mj = verify_archive(miss_jni_arc, platform)
        if ok_mj or not any("peripherallink_jni" in e for e in errs_mj):
            print(f"SELF-TEST FAIL: missing-jni check failed: ok={ok_mj} errs={errs_mj}", file=sys.stderr)
            return 1

    print("PACKAGED_ARCHIVE_SELF_TEST_OK (clean=pass, missing_profile=fail, corrupt_profile=fail, missing_mcp=fail, missing_jni=fail)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify packaged PeripheralLink SDK release archive.")
    parser.add_argument("--archive", help="Path to .zip or .tar.gz release archive")
    parser.add_argument("--platform", help="Target platform (e.g., windows-x64, linux-x64, macos-arm64)")
    parser.add_argument("--self-test", action="store_true", help="Run clean + planted-fault archive self-test")
    parser.add_argument("--cli", help="Path to built pl-cli binary (required with --self-test)")
    parser.add_argument("--mcp", help="Path to built pl-mcp-server binary (required with --self-test)")
    parser.add_argument("--jni", help="Path to built peripherallink_jni shared library (required with --self-test)")
    parser.add_argument("--repo-root", help="Path to PeripheralLink repo root (required with --self-test)")
    parser.add_argument("--contract-root", help="Path to PeripheralLink-Contract repo root (required with --self-test)")
    args = parser.parse_args()

    if args.self_test:
        if not args.cli or not args.mcp or not args.jni or not args.repo_root or not args.contract_root:
            parser.error("--self-test requires --cli, --mcp, --jni, --repo-root, and --contract-root")
        return run_self_test(Path(args.cli), Path(args.mcp), Path(args.jni), Path(args.repo_root), Path(args.contract_root))

    if not args.archive or not args.platform:
        parser.error("--archive and --platform are required unless --self-test is passed")

    ok, errs = verify_archive(Path(args.archive), args.platform)
    if not ok:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    print(
        f"PACKAGED_ARCHIVE_VERIFY_OK platform={args.platform} "
        "profiles=4 simulator_ok=true tcp_oracle_ok=true cli_tcp_roundtrip_ok=true "
        "record_replay_ok=true mcp_tools_list_ok=true jni_load_ok=true"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
