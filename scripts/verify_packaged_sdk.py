#!/usr/bin/env python3
"""
Verify an unpacked PeripheralLink SDK release archive by running the packaged
`pl-cli` binary directly from the extracted archive directory against:
  1. All 4 shipped JSON device profiles (`doctor`)
  2. In-process simulator (`send sim-tcp:... @ID?`, `@STAT?`, `verify`)
  3. Record and replay (`record` -> `replay`, byte-exact)
  4. Loopback TCP server (`simulate`), independent Python socket oracle, and
     packaged `pl-cli` TCP client round trip

  5. All 23 fault scenarios (`fault schema`/`list`/`inject`/`clear`, two-step + one-shot)
  6. Replay byte mismatch (`exchange 2, byte offset 4`, exit 3) + digest tamper (exit 3)
  7. UDP `--peer` non-peer refusal (exit 2, 0 bytes leaked) + `?accept_any_peer=1` opt-in
  8. RFC 2217 record & replay using unpacked plugin archive (`--plugin-archive`)
  9. `serve --loop`: twenty clients one after another over TCP, UDP, and (POSIX) PTY
 10. `record --proxy`: an independent program and device exchange 1,000 requests unchanged, and `serve` then answers the program
 11. Packaged `pl-mcp-server`, Java JNI, and standalone C++/C `find_package` consumers

Also provides `--self-test` to confirm clean archives pass while missing or
corrupt archives fail.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import test_cli_record_proxy
import test_cli_any_order
import test_cli_framing
import test_cli_long_recordings
import test_cli_recorded_times
import test_cli_terminal
import test_cli_ask_device
import test_cli_growing
import test_cli_rules
import test_cli_send
import test_cli_serve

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

REQUIRED_SCRIPTS = (
    "scripts/new_provider.py",
)

DEFAULT_MAX_TOOLS_BYTES = 5866666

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


def _plugin_rel_for_platform(platform: str) -> str:
    p = platform.lower()
    if p.startswith("windows"):
        return "bin/pl_provider_rfc2217.dll"
    if p.startswith("macos") or p.startswith("darwin"):
        return "lib/pl_provider_rfc2217.dylib"
    return "lib/pl_provider_rfc2217.so"


def _compute_session_hashes(raw_lines: list[str]) -> tuple[str, str]:
    body = "".join(line + "\n" for line in raw_lines[:-1]).encode("utf-8")
    entries_sha = hashlib.sha256(body).hexdigest()
    h = hashlib.sha256()
    for line in raw_lines[1:-1]:
        e = json.loads(line)
        payload = bytes.fromhex(e["payload_hex"])
        h.update(struct.pack(">BI", int(e["direction"]), len(payload)))
        h.update(payload)
    return entries_sha, h.hexdigest()


def _run_cli_proc(cli_path: Path, cwd: Path, args: list[str], timeout_s: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(cli_path)] + args,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        timeout=timeout_s,
    )


def _has_not_implemented(proc: subprocess.CompletedProcess[str]) -> bool:
    combined = (proc.stdout + "\n" + proc.stderr).lower()
    return "not_implemented" in combined or "not yet implemented" in combined


def _verify_packaged_faults_23(cli_path: Path, extract_dir: Path) -> list[str]:
    schema_path = extract_dir / "schemas" / "fault-scenario.schema.json"
    if not schema_path.is_file():
        return ["missing schemas/fault-scenario.schema.json"]
    try:
        schema_disk = json.loads(schema_path.read_text(encoding="utf-8"))
        expected_scenarios = schema_disk["x-scenarios"]
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return [f"invalid fault-scenario.schema.json: {exc}"]
    if not isinstance(expected_scenarios, dict) or len(expected_scenarios) != 23:
        return [f"expected 23 scenarios in fault-scenario.schema.json, got {len(expected_scenarios) if isinstance(expected_scenarios, dict) else type(expected_scenarios).__name__}"]

    def _check_json_ok(args: list[str], label: str) -> tuple[subprocess.CompletedProcess[str] | None, dict | None, str | None]:
        try:
            proc = _run_cli_proc(cli_path, extract_dir, args)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, None, f"[{label}] exception: {exc}"
        if _has_not_implemented(proc):
            return proc, None, f"[{label}] unexpectedly answered not implemented: stdout={proc.stdout.strip()!r} stderr={proc.stderr.strip()!r}"
        obj: dict | None = None
        if proc.stdout.strip():
            try:
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, dict):
                    obj = parsed
            except json.JSONDecodeError as exc:
                return proc, None, f"[{label}] invalid JSON output: {exc} stdout={proc.stdout.strip()!r}"
        return proc, obj, None

    r_sch, schema_cli, err = _check_json_ok(["--json", "fault", "schema"], "fault schema")
    if err or r_sch is None or r_sch.returncode != 0 or schema_cli != schema_disk:
        return [err or f"fault schema mismatch or nonzero rc={r_sch.returncode if r_sch else 'none'} stderr={r_sch.stderr.strip() if r_sch else ''!r}"]

    r_lst, j_lst, err = _check_json_ok(["--json", "fault", "list"], "fault list")
    if err or r_lst is None or r_lst.returncode != 0 or j_lst is None:
        return [err or f"fault list failed rc={r_lst.returncode if r_lst else 'none'} stderr={r_lst.stderr.strip() if r_lst else ''!r}"]
    listed_names = {s["scenario"] for s in j_lst.get("scenarios", []) if isinstance(s, dict) and "scenario" in s}
    if listed_names != set(expected_scenarios.keys()):
        return [f"fault list scenario mismatch: {sorted(listed_names ^ set(expected_scenarios.keys()))}"]

    tcp_uri = "sim-tcp:192.0.2.10:9100"
    serial_uri = "sim-serial:COM1"
    usb_uri = "sim-usb:usbprint:ref-lp1"
    par_uri = "sim-parallel:LPT1"
    ble_uri = "sim-ble:02:50:4C:00:00:01"
    wifi_uri = "sim-wifi:wlan0"

    r_bt, j_bt, err = _check_json_ok(["--json", "send", tcp_uri, "@ID?"], "baseline tcp")
    if err or r_bt is None or r_bt.returncode != 0 or j_bt is None or "PL-REF-LP1" not in str(j_bt.get("reply", "")):
        return [err or f"unexpected tcp baseline: rc={r_bt.returncode if r_bt else 'none'} out={j_bt!r}"]
    base_tcp = str(j_bt["reply"])
    if len(base_tcp) <= 12:
        return [f"unexpectedly short tcp baseline: {base_tcp!r}"]

    for label, args, needle in (
        ("baseline serial", ["--json", "send", serial_uri, "@ID?"], "PL-REF-LP1"),
        ("baseline usb", ["--json", "send", usb_uri, "@ID?"], "PL-REF-LP1"),
        ("baseline parallel", ["--json", "send", par_uri, "@ID?"], None),
        ("baseline ble", ["--json", "provision", ble_uri, "status"], None),
        ("baseline wifi", ["--json", "provision", wifi_uri, "associate", "LabTestNet-5G"], None),
    ):
        rp, jp, e = _check_json_ok(args, label)
        if e or rp is None or rp.returncode != 0 or jp is None:
            return [e or f"[{label}] failed rc={rp.returncode if rp else 'none'} out={jp!r}"]
        if needle and needle not in str(jp.get("reply", "")):
            return [f"[{label}] missing {needle!r} in reply: {jp!r}"]

    verified: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="pl_pkg_fault_") as td:
        state_file = Path(td) / "fault_state.json"

        error_cases = [
            ("device_absent", tcp_uri, "NOT_FOUND", False, "@ID?", None, "tcp"),
            ("surprise_removal", tcp_uri, "DEVICE_REMOVED", False, "@ID?", None, "tcp"),
            ("port_held_by_other_process", serial_uri, "BUSY", False, "@ID?", None, "serial"),
            ("permission_denied", tcp_uri, "PERMISSION_DENIED", False, "@ID?", None, "tcp"),
            ("timeout", tcp_uri, "TIMEOUT", False, "@ID?", None, "tcp"),
            ("usb_stall", usb_uri, "STALLED", False, "@ID?", None, "usb"),
            ("floating_cts_deadlock", serial_uri, "FLOW_DEADLOCK", False, "@ID?", None, "serial"),
            ("parallel_stuck_busy", par_uri, "BUSY", False, "@ID?", None, "parallel"),
            ("connection_refused", tcp_uri, "DISCONNECTED", False, "@ID?", None, "tcp"),
            ("single_connection_busy", tcp_uri, "BUSY", False, "@ID?", None, "tcp"),
            ("address_changed", tcp_uri, "DISCONNECTED", False, "@ID?", None, "tcp"),
            ("pairing_rejected", ble_uri, "SECURITY", True, "status", None, "bluetooth"),
            ("stale_bond", ble_uri, "SECURITY", True, "status", None, "bluetooth"),
            ("wifi_assoc_failed", wifi_uri, "SECURITY", True, "associate", "LabTestNet-5G", "wifi"),
            ("provisioning_timeout", ble_uri, "TIMEOUT", True, "status", None, "bluetooth"),
        ]
        for sc, uri, code, is_mgmt, cmd, aarg, tr in error_cases:
            state_file.unlink(missing_ok=True)
            inj_args = ["--json", "--fault-state", str(state_file), "fault", "inject", sc]
            if tr:
                inj_args += ["--target-transport", tr]
            ri, ji, e = _check_json_ok(inj_args, f"{sc} 2-step inject")
            if e or ri is None or ri.returncode != 0 or ji is None or ji.get("ok") is not True or ji.get("scenario") != sc:
                return [e or f"[{sc} 2-step inject] failed rc={ri.returncode if ri else 'none'} out={ji!r}"]

            if is_mgmt:
                op_args = ["--json", "--fault-state", str(state_file), "provision", uri, cmd]
                if aarg:
                    op_args.append(aarg)
            else:
                op_args = ["--json", "--fault-state", str(state_file), "send", uri, cmd]
            ro, jo, e = _check_json_ok(op_args, f"{sc} 2-step op")
            if e or ro is None or ro.returncode != 1 or jo is None:
                return [e or f"[{sc} 2-step op] expected rc=1, got {ro.returncode if ro else 'none'} out={jo!r}"]
            if jo.get("ok") is not False or jo.get("error_code") != code or len(jo.get("fault_activations", [])) < 1:
                return [f"[{sc} 2-step op] unexpected payload (expected error_code={code}): {jo!r}"]

            rc_, jc, e = _check_json_ok(["--json", "--fault-state", str(state_file), "fault", "clear"], f"{sc} clear")
            if e or rc_ is None or rc_.returncode != 0 or jc is None or jc.get("active_rules") != 0:
                return [e or f"[{sc} clear] failed: rc={rc_.returncode if rc_ else 'none'} out={jc!r}"]

            os_args = ["--json", "fault", "inject", sc, "--uri", uri]
            if tr:
                os_args += ["--target-transport", tr]
            if is_mgmt:
                os_args += ["--action", cmd]
                if aarg:
                    os_args += ["--action-arg", aarg]
            else:
                os_args += ["--command", cmd]
            rs, js, e = _check_json_ok(os_args, f"{sc} one-shot")
            if e or rs is None or rs.returncode != 0 or js is None:
                return [e or f"[{sc} one-shot] failed rc={rs.returncode if rs else 'none'} out={js!r}"]
            if (
                js.get("ok") is not True
                or js.get("operation_ok") is not False
                or js.get("error_code") != code
                or len(js.get("fault_activations", [])) < 1
            ):
                return [f"[{sc} one-shot] unexpected payload (expected error_code={code}): {js!r}"]
            verified.add(sc)

        def _run_modify_case(sc: str, extra_args: list[str], check_fn, timeout_ms: str | None = None) -> str | None:
            state_file.unlink(missing_ok=True)
            ri, ji, e = _check_json_ok(
                ["--json", "--fault-state", str(state_file), "fault", "inject", sc] + extra_args,
                f"{sc} 2-step inject",
            )
            if e or ri is None or ri.returncode != 0 or ji is None or ji.get("ok") is not True:
                return e or f"[{sc} 2-step inject] failed rc={ri.returncode if ri else 'none'} out={ji!r}"

            op_args = ["--json", "--fault-state", str(state_file)]
            if timeout_ms:
                op_args += ["--timeout", timeout_ms]
            op_args += ["send", tcp_uri, "@ID?"]
            ro, jo, e = _check_json_ok(op_args, f"{sc} 2-step op")
            replies = sc != "accept_never_reply"
            if e or ro is None or ro.returncode != (0 if replies else 1) or jo is None or jo.get("ok") is not replies:
                return e or f"[{sc} 2-step op] failed rc={ro.returncode if ro else 'none'} out={jo!r}"
            ce = check_fn(jo, f"{sc} 2-step")
            if ce:
                return ce

            rc_, jc, e = _check_json_ok(["--json", "--fault-state", str(state_file), "fault", "clear"], f"{sc} clear")
            if e or rc_ is None or rc_.returncode != 0 or jc is None or jc.get("active_rules") != 0:
                return e or f"[{sc} clear] failed rc={rc_.returncode if rc_ else 'none'} out={jc!r}"

            os_args = ["--json"]
            if timeout_ms:
                os_args += ["--timeout", timeout_ms]
            os_args += ["fault", "inject", sc, "--uri", tcp_uri, "--command", "@ID?"] + extra_args
            rs, js, e = _check_json_ok(os_args, f"{sc} one-shot")
            if e or rs is None or rs.returncode != 0 or js is None or js.get("ok") is not True or js.get("operation_ok") is not True:
                return e or f"[{sc} one-shot] failed rc={rs.returncode if rs else 'none'} out={js!r}"
            return check_fn(js, f"{sc} one-shot")

        def _chk_byte_corruption(j: dict, label: str) -> str | None:
            rep = str(j.get("reply", ""))
            if rep == base_tcp or len(rep) != len(base_tcp) or rep[0] != chr(ord(base_tcp[0]) ^ 1):
                return f"[{label}] expected bit-0 flip on byte 0: got {rep!r} vs {base_tcp!r}"
            if len(j.get("fault_activations", [])) < 1:
                return f"[{label}] missing fault_activations"
            return None

        def _chk_truncated(j: dict, label: str) -> str | None:
            rep = str(j.get("reply", ""))
            if len(rep) != 8 or len(rep) >= len(base_tcp) or not base_tcp.startswith(rep):
                return f"[{label}] expected 8-byte prefix of baseline, got {rep!r}"
            if len(j.get("fault_activations", [])) < 1:
                return f"[{label}] missing fault_activations"
            return None

        def _chk_no_reply(j: dict, label: str) -> str | None:
            if j.get("reply") != "" or j.get("termination") != "no_reply" or len(j.get("fault_activations", [])) < 1:
                return f"[{label}] expected empty no_reply with activation, got {j!r}"
            return None

        def _chk_malformed(j: dict, label: str) -> str | None:
            if j.get("reply") != "MALFORMED_FRAME:BAD_CRC" or len(j.get("fault_activations", [])) < 1:
                return f"[{label}] expected MALFORMED_FRAME:BAD_CRC with activation, got {j!r}"
            return None

        def _chk_delayed(j: dict, label: str) -> str | None:
            if j.get("reply") != base_tcp or int(j.get("elapsed_ms", 0)) < 80 or len(j.get("fault_activations", [])) < 1:
                return f"[{label}] expected intact reply with >=80ms delay & activation, got {j!r}"
            return None

        def _chk_packet_loss(j: dict, label: str) -> str | None:
            if j.get("reply") != base_tcp or int(j.get("elapsed_ms", 0)) < 80 or len(j.get("fault_activations", [])) < 1:
                return f"[{label}] expected intact reply with >=80ms retransmit delay & activation, got {j!r}"
            return None

        def _chk_partial_read(j: dict, label: str) -> str | None:
            if j.get("reply") != base_tcp or len(j.get("fault_activations", [])) < 2:
                return f"[{label}] expected intact reply with >=2 partial_read activations, got {j!r}"
            return None

        def _chk_partial_write(j: dict, label: str) -> str | None:
            if j.get("reply") != base_tcp or len(j.get("fault_activations", [])) < 1:
                return f"[{label}] expected intact reply with >=1 partial_write activation, got {j!r}"
            return None

        for sc, extra, fn, to_ms in (
            ("byte_corruption", ["--target-transport", "tcp"], _chk_byte_corruption, None),
            ("truncated_reply", ["--target-transport", "tcp", "--limit-bytes", "8"], _chk_truncated, None),
            ("accept_never_reply", ["--target-transport", "tcp"], _chk_no_reply, "400"),
            ("malformed_frame", ["--target-transport", "tcp"], _chk_malformed, None),
            ("delayed_completion", ["--target-transport", "tcp", "--delay-ms", "120"], _chk_delayed, None),
            ("packet_loss", ["--target-transport", "tcp", "--delay-ms", "120"], _chk_packet_loss, None),
            ("partial_read", ["--target-transport", "tcp", "--limit-bytes", "4"], _chk_partial_read, None),
            ("partial_write", ["--target-transport", "tcp", "--limit-bytes", "2"], _chk_partial_write, None),
        ):
            ce = _run_modify_case(sc, extra, fn, timeout_ms=to_ms)
            if ce:
                return [ce]
            if sc == "delayed_completion":
                state_file.unlink(missing_ok=True)
                ri, ji, e = _check_json_ok(
                    ["--json", "--fault-state", str(state_file), "fault", "inject", "delayed_completion", "--target-transport", "tcp", "--delay-ms", "300"],
                    "delayed_completion deadline inject",
                )
                if e or ri is None or ri.returncode != 0:
                    return [e or f"delayed_completion deadline inject failed: {ji!r}"]
                rt, jt, e = _check_json_ok(
                    ["--json", "--fault-state", str(state_file), "--timeout", "80", "send", tcp_uri, "@ID?"],
                    "delayed_completion deadline op",
                )
                if e or rt is None or rt.returncode != 1 or jt is None or jt.get("error_code") != "TIMEOUT":
                    return [e or f"delayed_completion exceeding deadline expected TIMEOUT/rc=1, got rc={rt.returncode if rt else 'none'} out={jt!r}"]
            verified.add(sc)

        if len(verified) != 23 or verified != set(expected_scenarios.keys()):
            return [f"unverified fault scenarios: {sorted(set(expected_scenarios.keys()) - verified)}"]

        # Physical URI refusal check
        rp_ref, _, e = _check_json_ok(
            ["--json", "fault", "inject", "byte_corruption", "--uri", "tcp:127.0.0.1:9100", "--command", "@ID?"],
            "fault physical URI refusal",
        )
        if e or rp_ref is None or rp_ref.returncode != 2:
            return [e or f"expected exit 2 refusing physical URI in fault inject, got rc={rp_ref.returncode if rp_ref else 'none'}"]

    return []


def _verify_packaged_replay_mismatch(cli_path: Path, extract_dir: Path) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="pl_pkg_mismatch_") as td:
        tmp = Path(td)
        rec_file = tmp / "session.jsonl"
        try:
            rc, obj, detail = _run_cli_json(cli_path, extract_dir, ["--json", "record", str(rec_file), "sim-tcp:192.0.2.10:9100"])
            if rc != 0 or obj is None or obj.get("ok") is not True:
                return [f"replay-mismatch record failed: {detail}"]
            raw = rec_file.read_bytes().decode("utf-8")
            if "\r\n" in raw or not raw.endswith("\n"):
                return ["replay-mismatch recording is not LF-only JSONL"]
            lines = raw[:-1].split("\n")
            if len(lines) < 6:
                return [f"replay-mismatch recording unexpectedly short: {len(lines)} lines"]

            # Live reply mismatch at exchange 2, byte offset 4 with valid recomputed SHA-256 digests
            edited_lines = list(lines)
            rx2 = json.loads(edited_lines[4])
            orig = bytearray(bytes.fromhex(rx2["payload_hex"]))
            if len(orig) <= 4:
                return [f"exchange 2 reply too short for offset 4 test: {orig!r}"]
            orig[4] ^= 0x01
            rx2["payload_hex"] = bytes(orig).hex()
            edited_lines[4] = json.dumps(rx2, separators=(",", ":"))
            new_esha, new_psha = _compute_session_hashes(edited_lines)
            ftr = json.loads(edited_lines[-1])
            ftr["entries_sha256"] = new_esha
            ftr["payload_sha256"] = new_psha
            edited_lines[-1] = json.dumps(ftr, separators=(",", ":"))
            edited_file = tmp / "edited_ex2_off4.jsonl"
            edited_file.write_bytes(("\n".join(edited_lines) + "\n").encode("utf-8"))

            r_h = _run_cli_proc(cli_path, extract_dir, ["replay", str(edited_file)])
            if r_h.returncode != 3 or "exchange 2, byte offset 4" not in r_h.stdout:
                return [f"human replay mismatch failed: rc={r_h.returncode} stdout={r_h.stdout!r} stderr={r_h.stderr!r}"]

            rc_j, j_mm, detail_j = _run_cli_json(cli_path, extract_dir, ["--json", "replay", str(edited_file)])
            if (
                rc_j != 3
                or j_mm is None
                or j_mm.get("ok") is not False
                or j_mm.get("tampered") is True
                or j_mm.get("byte_exact") is not False
                or j_mm.get("mismatch_exchange") != 2
                or j_mm.get("mismatch_byte_offset") != 4
                or "exchange 2, byte offset 4" not in str(j_mm.get("error", ""))
            ):
                return [f"json replay mismatch failed: {detail_j}"]

            # Digest tamper without recomputing digests -> exit 3, tampered=true
            tamper_lines = list(lines)
            rx1 = json.loads(tamper_lines[2])
            ph = rx1["payload_hex"]
            rx1["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
            tamper_lines[2] = json.dumps(rx1, separators=(",", ":"))
            tamper_file = tmp / "tampered_digest.jsonl"
            tamper_file.write_bytes(("\n".join(tamper_lines) + "\n").encode("utf-8"))
            rc_t, j_t, detail_t = _run_cli_json(cli_path, extract_dir, ["--json", "replay", str(tamper_file)])
            if rc_t != 3 or j_t is None or j_t.get("ok") is not False or j_t.get("tampered") is not True:
                return [f"digest tamper check failed: {detail_t}"]
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, json.JSONDecodeError) as exc:
            return [f"replay mismatch check exception: {exc}"]
    return []


def _verify_packaged_udp_peer_refusal(cli_path: Path, extract_dir: Path) -> list[str]:
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        srv_sock.bind(("127.0.0.1", 0))
        other_sock.bind(("127.0.0.1", 0))
        srv_peer = f"127.0.0.1:{srv_sock.getsockname()[1]}"
        other_peer = f"127.0.0.1:{other_sock.getsockname()[1]}"
        other_sock.settimeout(0.25)

        r_h = _run_cli_proc(cli_path, extract_dir, ["--peer", other_peer, "send", f"udp:{srv_peer}", "PING"])
        if r_h.returncode != 2 or other_peer not in r_h.stdout or srv_peer not in r_h.stdout or "accept_any_peer" not in r_h.stdout:
            return [f"human UDP --peer refusal failed: rc={r_h.returncode} stdout={r_h.stdout!r} stderr={r_h.stderr!r}"]

        rc_j, j_err, detail_j = _run_cli_json(
            cli_path, extract_dir, ["--json", "--peer", other_peer, "send", f"udp:{srv_peer}", "PING"]
        )
        err_txt = str(j_err.get("error", "")) if j_err else ""
        if (
            rc_j != 2
            or j_err is None
            or j_err.get("ok") is not False
            or other_peer not in err_txt
            or srv_peer not in err_txt
            or "accept_any_peer" not in err_txt
        ):
            return [f"json UDP --peer refusal failed: {detail_j}"]

        try:
            leaked, _ = other_sock.recvfrom(256)
            return [f"refused UDP send_to leaked datagram to non-peer socket: {leaked!r}"]
        except socket.timeout:
            pass

        received: list[bytes] = []

        def _respond_once() -> None:
            other_sock.settimeout(2.0)
            try:
                data, addr = other_sock.recvfrom(256)
                received.append(data)
                other_sock.sendto(b"PONG", addr)
            except OSError:
                pass

        t = threading.Thread(target=_respond_once, daemon=True)
        t.start()
        rc_ok, j_ok, detail_ok = _run_cli_json(
            cli_path,
            extract_dir,
            ["--json", "--timeout", "1000", "--peer", other_peer, "send", f"udp:{srv_peer}?accept_any_peer=1", "PING"],
        )
        t.join(timeout=3.0)
        if rc_ok != 0 or j_ok is None or j_ok.get("ok") is not True or j_ok.get("reply") != "PONG" or received != [b"PING"]:
            return [f"UDP accept_any_peer=1 opt-in failed: {detail_ok} received={received!r}"]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"UDP --peer refusal check exception: {exc}"]
    finally:
        srv_sock.close()
        other_sock.close()
    return []


def _rfc2217_handle_cmd(raw_line: str, state: dict[str, str]) -> str:
    if raw_line == "@RESET":
        state["darkness"] = "10"
        return "OK RESET\r\n"
    if raw_line == "@ID?":
        return "PL-REF-LP1,PKG-RFC2217,0.16.0\r\n"
    if raw_line.startswith("@SET media.darkness="):
        val = raw_line.split("=", 1)[1].strip()
        state["darkness"] = val
        return f"OK media.darkness={val}\r\n"
    if raw_line == "@GET media.darkness":
        return f"media.darkness={state['darkness']}\r\n"
    if raw_line == "@STAT?":
        return f"STATE=READY DARKNESS={state['darkness']}\r\n"
    return f"ECHO {raw_line}\r\n"


def _start_rfc2217_loopback_server():
    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
    OPT_BINARY, OPT_SGA, OPT_COM_PORT = 0, 3, 44

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.1)
    port = int(srv.getsockname()[1])

    stop_ev = threading.Event()
    state: dict[str, str] = {"darkness": "10"}
    observed: list[tuple[str, bytes]] = []
    obs_lock = threading.Lock()
    stats: dict[str, int] = {"com_port_subnegs": 0}

    def _esc(data: bytes) -> bytes:
        return data.replace(b"\xff", b"\xff\xff")

    def _handle_client(conn: socket.socket) -> None:
        conn.settimeout(0.1)
        try:
            conn.sendall(bytes([
                IAC, WILL, OPT_COM_PORT,
                IAC, DO, OPT_COM_PORT,
                IAC, WILL, OPT_BINARY,
                IAC, DO, OPT_BINARY,
                IAC, WILL, OPT_SGA,
            ]))
            sent_will: set[int] = {OPT_COM_PORT, OPT_BINARY, OPT_SGA}
            sent_do: set[int] = {OPT_COM_PORT, OPT_BINARY}
            pstate = 0
            pending_cmd = 0
            sb_buf = bytearray()
            line_buf = bytearray()
            while not stop_ev.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                for b in chunk:
                    if pstate == 0:
                        if b == IAC:
                            pstate = 1
                        else:
                            line_buf.append(b)
                    elif pstate == 1:
                        if b == IAC:
                            line_buf.append(IAC)
                            pstate = 0
                        elif b in (DO, DONT, WILL, WONT):
                            pending_cmd = b
                            pstate = 2
                        elif b == SB:
                            sb_buf.clear()
                            pstate = 3
                        else:
                            pstate = 0
                    elif pstate == 2:
                        if pending_cmd == DO and b in (OPT_COM_PORT, OPT_BINARY, OPT_SGA) and b not in sent_will:
                            conn.sendall(bytes([IAC, WILL, b]))
                            sent_will.add(b)
                        elif pending_cmd == WILL and b in (OPT_COM_PORT, OPT_BINARY, OPT_SGA) and b not in sent_do:
                            conn.sendall(bytes([IAC, DO, b]))
                            sent_do.add(b)
                        pstate = 0
                    elif pstate == 3:
                        if b == IAC:
                            pstate = 4
                        else:
                            sb_buf.append(b)
                    elif pstate == 4:
                        if b == IAC:
                            sb_buf.append(IAC)
                            pstate = 3
                        elif b == SE:
                            if len(sb_buf) >= 2 and sb_buf[0] == OPT_COM_PORT:
                                subcmd = sb_buf[1]
                                payload = bytes(sb_buf[2:])
                                if subcmd in (1, 2, 3, 4, 5):
                                    with obs_lock:
                                        stats["com_port_subnegs"] += 1
                                    conn.sendall(bytes([IAC, SB, OPT_COM_PORT, subcmd + 100]) + _esc(payload) + bytes([IAC, SE]))
                            pstate = 0
                        else:
                            pstate = 0
                while b"\n" in line_buf:
                    idx = line_buf.index(b"\n")
                    raw_line = bytes(line_buf[:idx]).rstrip(b"\r").decode("utf-8", errors="replace")
                    del line_buf[: idx + 1]
                    reply_bytes = _rfc2217_handle_cmd(raw_line, state).encode("utf-8")
                    with obs_lock:
                        observed.append((raw_line, reply_bytes))
                    conn.sendall(_esc(reply_bytes))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop() -> None:
        try:
            while not stop_ev.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                _handle_client(conn)
        finally:
            try:
                srv.close()
            except OSError:
                pass

    thr = threading.Thread(target=_accept_loop, daemon=True)
    thr.start()
    return port, stop_ev, thr, state, observed, obs_lock, stats


def _verify_packaged_rfc2217_record_replay(
    cli_path: Path,
    extract_dir: Path,
    plugin_archive: Path,
    platform: str,
) -> tuple[list[str], int]:
    if not plugin_archive.is_file():
        return [f"RFC 2217 plugin archive not found: {plugin_archive}"], 0

    plugin_rel = _plugin_rel_for_platform(platform)
    with tempfile.TemporaryDirectory(prefix="pl_pkg_rfc_") as ptmp_str:
        ptmp = Path(ptmp_str)
        pdir = ptmp / "plugin"
        pdir.mkdir()
        ext_errs = _extract_archive(plugin_archive, pdir)
        if ext_errs:
            return ext_errs, 0
        plugin_lib = pdir / plugin_rel
        if not plugin_lib.is_file():
            return [f"missing RFC 2217 plugin library in unpacked archive: {plugin_rel}"], 0

        port, stop_ev, thr, state, observed, obs_lock, stats = _start_rfc2217_loopback_server()
        try:
            uri = f"rfc2217:127.0.0.1:{port}@115200,8N1,none"
            cmds = ["@ID?", "@SET media.darkness=19", "@GET media.darkness", "@STAT?", "@RESET"]
            exp_state = {"darkness": "10"}
            expected_pairs = [
                ((c + "\r\n").encode("utf-8"), _rfc2217_handle_cmd(c, exp_state).encode("utf-8"))
                for c in cmds
            ]
            cmd_file = ptmp / "commands.txt"
            cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8", newline="\n")
            rec_file = ptmp / "rfc2217_session.jsonl"
            pargs = ["--plugin", str(plugin_lib)]

            def _reset() -> None:
                state["darkness"] = "10"
                with obs_lock:
                    observed.clear()

            # 1. Record
            _reset()
            rc_r, j_r, detail_r = _run_cli_json(
                cli_path, extract_dir, ["--json"] + pargs + ["--commands", str(cmd_file), "record", str(rec_file), uri]
            )
            if rc_r != 0 or j_r is None or j_r.get("ok") is not True:
                return [f"packaged RFC 2217 record failed: {detail_r}"], 0
            raw_bytes = rec_file.read_bytes()
            if b"\r\n" in raw_bytes or not raw_bytes.endswith(b"\n"):
                return ["packaged RFC 2217 recording is not LF-only JSONL"], 0
            lines = raw_bytes.decode("utf-8")[:-1].split("\n")
            if len(lines) != 2 * len(cmds) + 2:
                return [f"packaged RFC 2217 expected {2 * len(cmds) + 2} lines, got {len(lines)}"], 0
            hdr = json.loads(lines[0])
            entries = [json.loads(l) for l in lines[1:-1]]
            ftr = json.loads(lines[-1])
            exp_esha, exp_psha = _compute_session_hashes(lines)
            if (
                hdr.get("record_type") != "pl_session_header"
                or ftr.get("record_type") != "pl_session_footer"
                or ftr.get("entry_count") != 2 * len(cmds)
                or ftr.get("entries_sha256") != exp_esha
                or ftr.get("payload_sha256") != exp_psha
            ):
                return ["packaged RFC 2217 recording header/footer/digest verification failed"], 0
            for i, (exp_tx, exp_rx) in enumerate(expected_pairs):
                if bytes.fromhex(entries[2 * i]["payload_hex"]) != exp_tx or bytes.fromhex(entries[2 * i + 1]["payload_hex"]) != exp_rx:
                    return [f"packaged RFC 2217 disk exchange {i + 1} mismatch"], 0
            with obs_lock:
                rec_obs = list(observed)
            if len(rec_obs) != len(cmds):
                return [f"packaged RFC 2217 expected {len(cmds)} wire exchanges on record, got {len(rec_obs)}"], 0

            # 2. Clean replay
            _reset()
            rc_p, j_p, detail_p = _run_cli_json(cli_path, extract_dir, ["--json"] + pargs + ["replay", str(rec_file), uri])
            if rc_p != 0 or j_p is None or j_p.get("ok") is not True or j_p.get("byte_exact") is not True or j_p.get("exchanges_replayed") != len(cmds):
                return [f"packaged RFC 2217 replay failed: {detail_p}"], 0
            with obs_lock:
                rep_obs = list(observed)
            if len(rep_obs) != len(cmds):
                return [f"packaged RFC 2217 expected {len(cmds)} wire exchanges on replay, got {len(rep_obs)}"], 0
            for i, (obs_cmd, obs_rx) in enumerate(rep_obs):
                if (obs_cmd + "\r\n").encode("utf-8") != expected_pairs[i][0] or obs_rx != expected_pairs[i][1]:
                    return [f"packaged RFC 2217 replay wire mismatch at exchange {i + 1}"], 0

            # 3. Edited reply with recomputed digests -> live mismatch exit 3
            edited_lines = list(lines)
            rx0 = json.loads(edited_lines[2])
            orig = bytearray(bytes.fromhex(rx0["payload_hex"]))
            orig[3] ^= 0x01
            rx0["payload_hex"] = bytes(orig).hex()
            edited_lines[2] = json.dumps(rx0, separators=(",", ":"))
            ne, np_ = _compute_session_hashes(edited_lines)
            fm = json.loads(edited_lines[-1])
            fm["entries_sha256"] = ne
            fm["payload_sha256"] = np_
            edited_lines[-1] = json.dumps(fm, separators=(",", ":"))
            edited_file = ptmp / "rfc_edited.jsonl"
            edited_file.write_bytes(("\n".join(edited_lines) + "\n").encode("utf-8"))

            _reset()
            r_mh = _run_cli_proc(cli_path, extract_dir, pargs + ["replay", str(edited_file), uri])
            if r_mh.returncode != 3 or "exchange 1, byte offset 3" not in r_mh.stdout:
                return [f"packaged RFC 2217 human mismatch failed: rc={r_mh.returncode} stdout={r_mh.stdout!r}"], 0
            _reset()
            rc_mj, j_mj, detail_mj = _run_cli_json(cli_path, extract_dir, ["--json"] + pargs + ["replay", str(edited_file), uri])
            with obs_lock:
                mm_obs = list(observed)
            if (
                rc_mj != 3
                or j_mj is None
                or j_mj.get("ok") is not False
                or j_mj.get("tampered") is True
                or j_mj.get("byte_exact") is not False
                or j_mj.get("mismatch_exchange") != 1
                or j_mj.get("mismatch_byte_offset") != 3
                or "exchange 1, byte offset 3" not in str(j_mj.get("error", ""))
                or len(mm_obs) < 1
            ):
                return [f"packaged RFC 2217 json mismatch failed: {detail_mj} obs={len(mm_obs)}"], 0

            # 4. Digest tamper without recomputing digests -> exit 3 before wire
            tamper_lines = list(lines)
            rx_dt = json.loads(tamper_lines[2])
            ph = rx_dt["payload_hex"]
            rx_dt["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
            tamper_lines[2] = json.dumps(rx_dt, separators=(",", ":"))
            tamper_file = ptmp / "rfc_tampered.jsonl"
            tamper_file.write_bytes(("\n".join(tamper_lines) + "\n").encode("utf-8"))
            _reset()
            rc_dt, j_dt, detail_dt = _run_cli_json(cli_path, extract_dir, ["--json"] + pargs + ["replay", str(tamper_file), uri])
            with obs_lock:
                dt_obs = list(observed)
            if rc_dt != 3 or j_dt is None or j_dt.get("ok") is not False or j_dt.get("tampered") is not True or len(dt_obs) != 0:
                return [f"packaged RFC 2217 digest tamper failed: {detail_dt} obs={len(dt_obs)}"], 0

            with obs_lock:
                subnegs = stats["com_port_subnegs"]
            if subnegs < 4:
                return [f"packaged RFC 2217 expected >=4 COM-PORT subnegotiations, got {subnegs}"], subnegs
            test_cli_send.check_plugin(str(cli_path), str(plugin_lib))
            return [], subnegs
        except (AssertionError, OSError, subprocess.TimeoutExpired, ValueError, KeyError, json.JSONDecodeError) as exc:
            return [f"packaged RFC 2217 check exception: {exc}"], 0
        finally:
            stop_ev.set()
            thr.join(timeout=3.0)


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


# The ctest suites whose checks verify_archive and verify_tools_archive repeat on the packaged pl-cli.
SHARED_SUITES = (
    "cli_serve_recording", "cli_record_proxy", "cli_send", "cli_recording_rules",
    "cli_growing_fields", "cli_any_order", "cli_ask_device", "cli_terminal", "cli_framing",
    "cli_recorded_times", "cli_long_recordings",
)
_cli_tested_by_ctest = ""  # SHA-256 of the pl-cli that passed them in this CI job; empty without --tested-by


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_ctest_result(junit: Path, cli_path: Path) -> list[str]:
    """Remember pl-cli as tested if ctest ran all shared suites on it, after it was built, and all passed."""
    global _cli_tested_by_ctest
    if junit.stat().st_mtime < cli_path.stat().st_mtime:
        return [f"{junit} is older than {cli_path}"]
    cases = {c.get("name"): c for c in ET.parse(junit).getroot().iter("testcase")}
    errs = [f"{junit}: no such suite: {name}" for name in SHARED_SUITES if name not in cases]
    errs += [
        f"{junit}: {name} did not pass"
        for name in SHARED_SUITES
        if name in cases and (cases[name].get("status") != "run" or cases[name].find("failure") is not None)
    ]
    if not errs:
        _cli_tested_by_ctest = _sha256(cli_path)
    return errs


def _self_test_tested_by(tmp: Path) -> bool:
    global _cli_tested_by_ctest
    before = _cli_tested_by_ctest
    cli, other, junit = tmp / "cli", tmp / "other-cli", tmp / "junit.xml"
    cli.write_bytes(b"one")
    other.write_bytes(b"two")
    passed = "".join(f'<testcase name="{name}" status="run"/>' for name in SHARED_SUITES)
    failed = passed.replace('name="cli_send" status="run"/>', 'name="cli_send" status="fail"><failure message=""/></testcase>')
    try:
        results = []
        for cases in (passed, failed, passed.replace("cli_ask_device", "cli_ask"), passed):
            _cli_tested_by_ctest = ""
            junit.write_text(f"<testsuite>{cases}</testsuite>", encoding="utf-8")
            if len(results) == 3:
                os.utime(junit, (1, 1))  # a result from before the program was built
            results.append(not _read_ctest_result(junit, cli) and _suites_passed_in_ctest(cli, "self-test") and not _suites_passed_in_ctest(other, "self-test"))
        return results == [True, False, False, False]
    finally:
        _cli_tested_by_ctest = before


def _suites_passed_in_ctest(cli_path: Path, archive: str) -> bool:
    if not _cli_tested_by_ctest or _sha256(cli_path) != _cli_tested_by_ctest:
        return False
    print(f"PACKAGED_SUITES_PASSED_IN_CTEST archive={archive} suites={','.join(SHARED_SUITES)} cli_sha256={_cli_tested_by_ctest}", flush=True)
    return True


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


EXPECTED_ID_REPLY = "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1"

CMAKE_CPP_CONSUMER_CMAKELISTS = """\
cmake_minimum_required(VERSION 3.24)
project(pl_cpp_consumer LANGUAGES CXX)
find_package(PeripheralLink CONFIG REQUIRED)
add_executable(pl_cpp_consumer main.cpp)
target_link_libraries(pl_cpp_consumer PRIVATE PeripheralLink::SDK)
"""

CMAKE_CPP_CONSUMER_MAIN = """\
#include <iostream>
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

int main() {
    pl::DiagnosticsBus diag(64);
    auto hub = pl::SimulationHub::create_default();
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_ethernet_provider_descriptor(hub))) return 1;
    auto dev = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
    if (!dev || !(*dev)->open(pl::Deadline::from_ms(2000))) return 2;
    pl::DeviceSession s(**dev, pl::ProfileSessionConfig{}, &diag);
    auto r = s.send_command("@ID?", true, pl::Deadline::from_ms(2000));
    (void)(*dev)->close();
    if (!r) return 3;
    std::cout << r->reply << "\\n";
    return r->reply == "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1" ? 0 : 4;
}
"""

CMAKE_CPP_MT_GENEX_CMAKELISTS = """\
cmake_minimum_required(VERSION 3.24)
project(pl_cpp_consumer LANGUAGES CXX)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
find_package(PeripheralLink CONFIG REQUIRED)
add_executable(pl_cpp_consumer main.cpp)
target_link_libraries(pl_cpp_consumer PRIVATE PeripheralLink::SDK)
"""

CMAKE_C_CONSUMER_CMAKELISTS = """\
cmake_minimum_required(VERSION 3.24)
project(pl_c_consumer)
find_package(PeripheralLink CONFIG REQUIRED)
add_executable(pl_c_consumer main.c)
target_link_libraries(pl_c_consumer PRIVATE PeripheralLink::peripherallink)
"""

CMAKE_C_CONSUMER_MAIN = """\
#include <stdio.h>
#include <string.h>
#include "pl/c_api.h"

int main(void) {
    const char *exp = "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1";
    pl_context_t ctx = NULL;
    pl_device_t dev = NULL;
    pl_session_t sess = NULL;
    char reply[256];
    size_t len = sizeof(reply);
    if (pl_context_create(&ctx) != PL_OK) return 1;
    if (pl_connect_uri(ctx, "sim-tcp:192.0.2.10:9100", 2000, &dev) != PL_OK) return 2;
    if (pl_session_create(ctx, dev, "pl-ref-lp1", &sess) != PL_OK) return 3;
    if (pl_session_command(sess, "@ID?", true, reply, &len, 2000) != PL_OK) return 4;
    pl_session_destroy(sess);
    pl_device_close(dev);
    pl_context_destroy(ctx);
    puts(reply);
    return (len == strlen(exp) && memcmp(reply, exp, len) == 0) ? 0 : 5;
}
"""


def _select_linux_cmake_env() -> dict[str, str] | None:
    """Use untouched env if default c++ supports <expected> with -std=c++23; else pick gcc-13/12."""
    with tempfile.TemporaryDirectory(prefix="pl_cxx23_probe_") as td:
        probe = Path(td) / "probe.cpp"
        probe.write_text("#include <expected>\nint main(){return 0;}\n", encoding="utf-8")
        default_cxx = shutil.which("c++")
        if default_cxx:
            try:
                p = subprocess.run(
                    [default_cxx, "-std=c++23", "-fsyntax-only", str(probe)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if p.returncode == 0:
                    return None
            except (OSError, subprocess.TimeoutExpired):
                pass
        for ver in ("13", "12"):
            cxx = shutil.which(f"g++-{ver}")
            cc = shutil.which(f"gcc-{ver}")
            if cxx and cc:
                try:
                    p = subprocess.run(
                        [cxx, "-std=c++23", "-fsyntax-only", str(probe)],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if p.returncode == 0:
                        env = os.environ.copy()
                        env["CC"] = cc
                        env["CXX"] = cxx
                        return env
                except (OSError, subprocess.TimeoutExpired):
                    pass
    return None


def _run_cmake_consumer(
    label: str,
    src_dir: Path,
    bld_dir: Path,
    extract_dir: Path,
    exe_name: str,
    is_windows: bool,
    env: dict[str, str] | None,
    extra_cfg: list[str] | None = None,
    expect_win_crt: str | None = None,
    build_config: str = "Release",
) -> list[str]:
    cfg_cmd = ["cmake", "-S", str(src_dir), "-B", str(bld_dir), f"-DCMAKE_PREFIX_PATH={extract_dir}"]
    if extra_cfg:
        cfg_cmd.extend(extra_cfg)
    try:
        cfg = subprocess.run(cfg_cmd, cwd=str(bld_dir.parent), env=env, text=True, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"CMake {label} configure exception: {exc}"]
    if cfg.returncode != 0:
        return [
            f"CMake {label} configure failed (find_package) rc={cfg.returncode} "
            f"stderr={cfg.stderr.strip()!r} stdout={cfg.stdout.strip()!r}"
        ]

    bld_cmd = ["cmake", "--build", str(bld_dir)]
    if is_windows:
        bld_cmd.extend(["--config", build_config])
    bld_cmd.extend(["--parallel", "4"])
    try:
        bld = subprocess.run(bld_cmd, cwd=str(bld_dir.parent), env=env, text=True, capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"CMake {label} build exception: {exc}"]
    if bld.returncode != 0:
        return [
            f"CMake {label} build failed rc={bld.returncode} "
            f"stderr={bld.stderr.strip()!r} stdout={bld.stdout.strip()!r}"
        ]

    candidates = (
        [bld_dir / build_config / f"{exe_name}.exe", bld_dir / f"{exe_name}.exe"]
        if is_windows
        else [bld_dir / exe_name]
    )
    exe_path = next((c for c in candidates if c.is_file()), None)
    if exe_path is None:
        return [f"CMake {label} binary not found in {[str(c) for c in candidates]}"]

    if is_windows and expect_win_crt:
        raw = exe_path.read_bytes().lower()
        has_vcr = b"vcruntime140.dll" in raw
        has_vcrd = b"vcruntime140d.dll" in raw
        has_msvcp = b"msvcp140.dll" in raw
        has_msvcpd = b"msvcp140d.dll" in raw
        if expect_win_crt == "MD" and (not has_vcr or has_vcrd):
            return [f"CMake {label} expected dynamic /MD CRT (vcruntime140.dll, not d) in {exe_path.name}"]
        if expect_win_crt == "MT" and (has_vcr or has_vcrd or has_msvcp or has_msvcpd):
            return [f"CMake {label} expected static /MT CRT (no vcruntime140/msvcp140) in {exe_path.name}"]
        if expect_win_crt == "MDD" and not has_vcrd:
            return [f"CMake {label} expected dynamic Debug /MDd CRT (vcruntime140d.dll) in {exe_path.name}"]
        if expect_win_crt == "MTD" and (has_vcr or has_vcrd or has_msvcp or has_msvcpd):
            return [f"CMake {label} expected static Debug /MTd CRT (no vcruntime140/msvcp140) in {exe_path.name}"]

    try:
        runp = subprocess.run([str(exe_path)], cwd=str(bld_dir.parent), text=True, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [f"CMake {label} run exception: {exc}"]
    got = runp.stdout.rstrip("\r\n")
    if runp.returncode != 0 or got != EXPECTED_ID_REPLY:
        return [
            f"CMake {label} output mismatch rc={runp.returncode} "
            f"got={got!r} expected={EXPECTED_ID_REPLY!r} stderr={runp.stderr.strip()!r}"
        ]
    return []


def _verify_packaged_cmake_consumers(extract_dir: Path, platform: str, require_win_mt: bool) -> list[str]:
    is_windows = platform.lower().startswith("windows")
    is_linux = platform.lower().startswith("linux")
    env = _select_linux_cmake_env() if is_linux else None
    errs: list[str] = []

    with tempfile.TemporaryDirectory(prefix="pl_pkg_cmake_") as td:
        root = Path(td)
        # 1. C++ default consumer
        cpp_src = root / "cpp_app"
        cpp_src.mkdir()
        (cpp_src / "CMakeLists.txt").write_text(CMAKE_CPP_CONSUMER_CMAKELISTS, encoding="utf-8")
        (cpp_src / "main.cpp").write_text(CMAKE_CPP_CONSUMER_MAIN, encoding="utf-8")
        errs.extend(
            _run_cmake_consumer(
                "cpp-default",
                cpp_src,
                root / "bld_cpp_default",
                extract_dir,
                "pl_cpp_consumer",
                is_windows=is_windows,
                env=env,
                expect_win_crt="MD" if is_windows else None,
            )
        )
        if errs:
            return errs

        # 2. C default consumer (c_api.h)
        c_src = root / "c_app"
        c_src.mkdir()
        (c_src / "CMakeLists.txt").write_text(CMAKE_C_CONSUMER_CMAKELISTS, encoding="utf-8")
        (c_src / "main.c").write_text(CMAKE_C_CONSUMER_MAIN, encoding="utf-8")
        errs.extend(
            _run_cmake_consumer(
                "c-default",
                c_src,
                root / "bld_c_default",
                extract_dir,
                "pl_c_consumer",
                is_windows=is_windows,
                env=env,
                expect_win_crt="MD" if is_windows else None,
            )
        )
        if errs:
            return errs

        # 3. Windows /MT consumer verification (explicit MultiThreaded & genex runtime setting)
        if is_windows and require_win_mt:
            errs.extend(
                _run_cmake_consumer(
                    "cpp-mt",
                    cpp_src,
                    root / "bld_cpp_mt",
                    extract_dir,
                    "pl_cpp_consumer",
                    is_windows=True,
                    env=env,
                    extra_cfg=["-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded"],
                    expect_win_crt="MT",
                )
            )
            if errs:
                return errs
            errs.extend(
                _run_cmake_consumer(
                    "c-mt",
                    c_src,
                    root / "bld_c_mt",
                    extract_dir,
                    "pl_c_consumer",
                    is_windows=True,
                    env=env,
                    extra_cfg=["-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded"],
                    expect_win_crt="MT",
                )
            )
            if errs:
                return errs
            cpp_mt_genex = root / "cpp_app_mt_genex"
            cpp_mt_genex.mkdir()
            (cpp_mt_genex / "CMakeLists.txt").write_text(CMAKE_CPP_MT_GENEX_CMAKELISTS, encoding="utf-8")
            (cpp_mt_genex / "main.cpp").write_text(CMAKE_CPP_CONSUMER_MAIN, encoding="utf-8")
            errs.extend(
                _run_cmake_consumer(
                    "cpp-mt-genex",
                    cpp_mt_genex,
                    root / "bld_cpp_mt_genex",
                    extract_dir,
                    "pl_cpp_consumer",
                    is_windows=True,
                    env=env,
                    expect_win_crt="MT",
                )
            )
            if errs:
                return errs
            # 4. Windows Debug consumer verification (/MDd default and /MTd genex)
            errs.extend(
                _run_cmake_consumer(
                    "cpp-debug-mdd",
                    cpp_src,
                    root / "bld_cpp_debug_mdd",
                    extract_dir,
                    "pl_cpp_consumer",
                    is_windows=True,
                    env=env,
                    expect_win_crt="MDD",
                    build_config="Debug",
                )
            )
            if errs:
                return errs
            errs.extend(
                _run_cmake_consumer(
                    "c-debug-mdd",
                    c_src,
                    root / "bld_c_debug_mdd",
                    extract_dir,
                    "pl_c_consumer",
                    is_windows=True,
                    env=env,
                    expect_win_crt="MDD",
                    build_config="Debug",
                )
            )
            if errs:
                return errs
            errs.extend(
                _run_cmake_consumer(
                    "cpp-debug-mtd-genex",
                    cpp_mt_genex,
                    root / "bld_cpp_debug_mtd_genex",
                    extract_dir,
                    "pl_cpp_consumer",
                    is_windows=True,
                    env=env,
                    expect_win_crt="MTD",
                    build_config="Debug",
                )
            )
    return errs


def _verify_packaged_named_virtuals(cli_path: Path, extract_dir: Path) -> list[str]:
    errs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pl_pkg_virt_") as td:
        vstate = Path(td) / "devices.json"

        def _vrun(args: list[str]) -> subprocess.CompletedProcess[str]:
            return _run_cli_proc(cli_path, extract_dir, ["--json", "--virtual-state", str(vstate)] + args)

        r_a = _vrun(["virtual", "create", "sim-tcp:192.0.2.10:9100", "--name", "pkg-a", "--serial", "PL-PKGA", "--set", "media.darkness=28"])
        if r_a.returncode != 0:
            return [f"named virtual create pkg-a failed: rc={r_a.returncode} out={r_a.stdout} err={r_a.stderr}"]
        r_b = _vrun(["virtual", "create", "sim-tcp:192.0.2.20:9100", "--name", "pkg-b", "--serial", "PL-PKGB", "--set", "media.darkness=12", "--paper-out"])
        if r_b.returncode != 0:
            return [f"named virtual create pkg-b failed: rc={r_b.returncode} out={r_b.stdout} err={r_b.stderr}"]

        try:
            id_a = json.loads(_vrun(["send", "pkg-a", "@ID?"]).stdout)
            id_b = json.loads(_vrun(["send", "pkg-b", "@ID?"]).stdout)
            dk_a = json.loads(_vrun(["send", "pkg-a", "@GET media.darkness"]).stdout)
            dk_b = json.loads(_vrun(["send", "pkg-b", "@GET media.darkness"]).stdout)
        except json.JSONDecodeError as exc:
            return [f"named virtual send returned invalid JSON: {exc}"]
        if not id_a.get("ok") or "SN=PL-PKGA" not in id_a.get("reply", ""):
            errs.append(f"named virtual pkg-a @ID? mismatch: {id_a}")
        if not id_b.get("ok") or "SN=PL-PKGB" not in id_b.get("reply", ""):
            errs.append(f"named virtual pkg-b @ID? mismatch: {id_b}")
        if dk_a.get("reply") != "media.darkness=28" or dk_b.get("reply") != "media.darkness=12":
            errs.append(f"named virtual settings mismatch: a={dk_a} b={dk_b}")

        r_fi = _vrun(["fault", "inject", "device_absent", "--device", "pkg-a"])
        if r_fi.returncode != 0:
            errs.append(f"named virtual fault inject failed: rc={r_fi.returncode} out={r_fi.stdout}")
        else:
            r_ca = _vrun(["connect", "pkg-a"])
            try:
                j_ca = json.loads(r_ca.stdout)
            except json.JSONDecodeError:
                j_ca = {}
            if r_ca.returncode != 1 or j_ca.get("error_code") != "NOT_FOUND":
                errs.append(f"expected device_absent on pkg-a (exit 1 NOT_FOUND): rc={r_ca.returncode} out={r_ca.stdout}")
            r_sb = _vrun(["send", "pkg-b", "@ID?"])
            try:
                j_sb = json.loads(r_sb.stdout)
            except json.JSONDecodeError:
                j_sb = {}
            if r_sb.returncode != 0 or not j_sb.get("ok") or j_sb.get("fault_activations") != []:
                errs.append(f"pkg-b unexpectedly affected by pkg-a fault: rc={r_sb.returncode} out={r_sb.stdout}")

        r_rm = _vrun(["virtual", "remove", "pkg-b"])
        if r_rm.returncode != 0:
            errs.append(f"named virtual remove pkg-b failed: rc={r_rm.returncode} out={r_rm.stdout}")
        else:
            r_gone = _vrun(["send", "pkg-b", "@ID?"])
            try:
                j_gone = json.loads(r_gone.stdout)
            except json.JSONDecodeError:
                j_gone = {}
            if r_gone.returncode != 1 or j_gone.get("error_code") != "NOT_FOUND" or "not found" not in j_gone.get("error", "").lower():
                errs.append(f"expected removed pkg-b NOT_FOUND (exit 1): rc={r_gone.returncode} out={r_gone.stdout}")
    return errs


def verify_archive(
    archive_path: Path,
    platform: str,
    require_win_mt: bool = True,
    plugin_archive: Path | None = None,
    require_plugin: bool = True,
    emit_markers: bool = False,
) -> tuple[bool, list[str]]:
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

        for rel in REQUIRED_SCRIPTS:
            if not (extract_dir / rel).is_file():
                errs.append(f"missing required script: {rel}")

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

        # 6. Packaged pl-cli fault injection (all 23 scenarios, two-step + one-shot)
        errs.extend(_verify_packaged_faults_23(cli_path, extract_dir))
        if errs:
            return False, errs
        if emit_markers:
            print(f"PACKAGED_FAULTS_23_OK platform={platform} scenarios=23", flush=True)

        # 7. Packaged pl-cli replay byte mismatch + digest tamper
        errs.extend(_verify_packaged_replay_mismatch(cli_path, extract_dir))
        if errs:
            return False, errs
        if emit_markers:
            print(
                f'PACKAGED_REPLAY_MISMATCH_OK platform={platform} exit=3 location="exchange 2, byte offset 4" tamper_exit=3',
                flush=True,
            )

        # 8. Packaged pl-cli UDP --peer non-peer refusal + accept_any_peer opt-in
        errs.extend(_verify_packaged_udp_peer_refusal(cli_path, extract_dir))
        if errs:
            return False, errs
        if emit_markers:
            print(
                f"PACKAGED_UDP_PEER_REFUSAL_OK platform={platform} refused_exit=2 leaked_bytes=0 opt_in_exit=0",
                flush=True,
            )

        # 9. Packaged pl-cli + unpacked RFC 2217 plugin record/replay
        if plugin_archive is not None:
            rfc_errs, subnegs = _verify_packaged_rfc2217_record_replay(cli_path, extract_dir, plugin_archive, platform)
            errs.extend(rfc_errs)
            if errs:
                return False, errs
            if emit_markers:
                print(
                    f"PACKAGED_RFC2217_RECORD_REPLAY_OK platform={platform} commands=5 subnegs={subnegs} byte_exact=true mismatch_exit=3 tamper_exit=3",
                    flush=True,
                )
        elif require_plugin:
            return False, ["missing required --plugin-archive for packaged RFC 2217 verification"]

        # 10. Packaged pl-mcp-server initialize, tools/list, virtual fence & physical block
        errs.extend(_verify_packaged_mcp(mcp_path, extract_dir))
        if errs:
            return False, errs

        # 11. Compile packaged Java sources (--release 8) and load unpacked JNI library
        errs.extend(_verify_packaged_jni(extract_dir, jni_rel))
        if errs:
            return False, errs

        # 12. Build & run standalone C++ and C consumers via find_package(PeripheralLink CONFIG REQUIRED)
        # Do not pre-check PeripheralLinkConfig.cmake existence so missing config fails at find_package.
        errs.extend(_verify_packaged_cmake_consumers(extract_dir, platform, require_win_mt=require_win_mt))
        if errs:
            return False, errs

        # 13. Packaged pl-cli named virtual devices (create/send/fault/remove)
        errs.extend(_verify_packaged_named_virtuals(cli_path, extract_dir))
        if not errs and emit_markers:
            print(
                f"PACKAGED_VERIFY_NAMED_VIRTUAL_OK platform={platform} printers=2 fault_isolated=true removed_not_found=true",
                flush=True,
            )
        if errs:
            return False, errs

        # 14. Packaged pl-cli serve <recording> (TCP on all OSes, PTY on POSIX, NDJSON, non-sim, stalled timeout, tampered refusal, mismatch exchange)
        errs.extend(_verify_packaged_serve_recording(cli_path, extract_dir, platform))
        if not errs and emit_markers:
            mode_note = "tcp_and_pty=true pty_slow_reply_ok=true" if os.name == "posix" else "tcp=true pty_exit4=true"
            print(
                f"PACKAGED_SERVE_RECORDING_OK platform={platform} {mode_note} "
                "udp_boundaries_ok=true udp_second_sender_ignored=true udp_stray_first_ignored=true udp_repeat_answered=true "
                "nonsim_ok=true ndjson_ok=true stalled_timeout_ok=true tampered_refused=true mismatch_exchange=2",
                flush=True,
            )
        if errs:
            return False, errs

        if not _suites_passed_in_ctest(cli_path, "sdk"):
            errs.extend(_verify_packaged_serve_loop_and_proxy(cli_path, platform))
            if errs:
                return False, errs

            errs.extend(_verify_packaged_send(cli_path, platform))
            if errs:
                return False, errs

            rules_errs, rules_transports = _verify_packaged_recording_rules(cli_path)
            errs.extend(rules_errs)
            if not errs and emit_markers:
                print(
                    f"PACKAGED_RECORDING_RULES_OK platform={platform} "
                    f"transports={','.join(rules_transports)} diff_200=1_changed_silent_rules",
                    flush=True,
                )
            if errs:
                return False, errs

        # 15. Packaged plugin author's kit (new_provider.py -> build against unpacked SDK -> load -> verify -> planted violation fails)
        kit_errs, kit_passed = _verify_packaged_plugin_kit(cli_path, extract_dir, platform)
        errs.extend(kit_errs)
        if not errs and emit_markers:
            print(
                f"PACKAGED_PLUGIN_KIT_OK platform={platform} provider=kitdemo "
                f"passed={kit_passed} planted_violation_exit=3 failed_check=rejects_double_open",
                flush=True,
            )

    return len(errs) == 0, errs


def _verify_packaged_plugin_kit(cli_path: Path, extract_dir: Path, platform: str) -> tuple[list[str], int]:
    is_windows = platform.lower().startswith("windows")
    if is_windows:
        lib_name = "pl_provider_kitdemo.dll"
    elif platform.lower().startswith("macos") or platform.lower().startswith("darwin"):
        lib_name = "pl_provider_kitdemo.dylib"
    else:
        lib_name = "pl_provider_kitdemo.so"

    gen_script = extract_dir / "scripts" / "new_provider.py"
    if not gen_script.is_file():
        return ["missing scripts/new_provider.py in unpacked archive"], 0

    with tempfile.TemporaryDirectory(prefix="pl_pkg_kit_") as td:
        tmp = Path(td)
        try:
            gen = subprocess.run(
                [sys.executable, str(gen_script), "kitdemo", "--scheme", "kitdemo", "--out-dir", str(tmp)],
                cwd=str(tmp),
                text=True,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [f"plugin kit generator exception: {exc}"], 0
        if gen.returncode != 0:
            return [f"plugin kit generator failed rc={gen.returncode} stderr={gen.stderr.strip()!r}"], 0

        proj_dir = tmp / "PeripheralLink-Provider-Kitdemo"
        src_cpp = proj_dir / "src" / "kitdemo_provider.cpp"
        if not src_cpp.is_file():
            return [f"plugin kit generator did not produce {src_cpp}"], 0

        def _build_kit(label: str) -> tuple[Path | None, str | None]:
            bld_dir = tmp / f"build-{label}"
            if bld_dir.exists():
                shutil.rmtree(bld_dir)
            try:
                cfg = subprocess.run(
                    ["cmake", "-S", str(proj_dir), "-B", str(bld_dir), f"-DCMAKE_PREFIX_PATH={extract_dir}"],
                    cwd=str(tmp),
                    text=True,
                    capture_output=True,
                    timeout=60,
                )
                if cfg.returncode != 0:
                    return None, f"plugin kit {label} cmake configure failed rc={cfg.returncode} stderr={cfg.stderr.strip()!r} stdout={cfg.stdout.strip()!r}"
                bld_cmd = ["cmake", "--build", str(bld_dir)]
                if is_windows:
                    bld_cmd.extend(["--config", "Release"])
                bld_cmd.extend(["--parallel", "4"])
                bld = subprocess.run(
                    bld_cmd,
                    cwd=str(tmp),
                    text=True,
                    capture_output=True,
                    timeout=120,
                )
                if bld.returncode != 0:
                    return None, f"plugin kit {label} build failed rc={bld.returncode} stderr={bld.stderr.strip()!r} stdout={bld.stdout.strip()!r}"
            except (OSError, subprocess.TimeoutExpired) as exc:
                return None, f"plugin kit {label} build exception: {exc}"
            cands = [bld_dir / "Release" / lib_name, bld_dir / lib_name]
            lib_path = next((c for c in cands if c.is_file()), None)
            if lib_path is None:
                lib_path = next(bld_dir.rglob(lib_name), None)
            if lib_path is None:
                return None, f"plugin kit {label} built library {lib_name} not found under {bld_dir}"
            return lib_path, None

        lib_path, b_err = _build_kit("clean")
        if b_err or lib_path is None:
            return [b_err or "plugin kit clean build failed"], 0

        try:
            rc_l, j_l, detail_l = _run_cli_json(cli_path, extract_dir, ["--plugin", str(lib_path), "--json", "list"])
            if rc_l != 0 or j_l is None:
                return [f"plugin kit list failed: {detail_l}"], 0
            provs = j_l.get("providers") if isinstance(j_l.get("providers"), list) else []
            if not any(isinstance(p, dict) and p.get("transport_kind") == "kitdemo" for p in provs):
                return [f"plugin kit list missing kitdemo provider: {j_l!r}"], 0

            for uri in ("kitdemo:unit0", "sim-kitdemo:unit0"):
                rc_s, j_s, detail_s = _run_cli_json(
                    cli_path, extract_dir, ["--plugin", str(lib_path), "--json", "send", uri, "@ID?"]
                )
                if rc_s != 0 or j_s is None or j_s.get("ok") is not True or "PL-EXT-KITDEMO" not in str(j_s.get("reply", "")):
                    return [f"plugin kit send {uri} failed: {detail_s}"], 0

            rc_v, j_v, detail_v = _run_cli_json(cli_path, extract_dir, ["--plugin", str(lib_path), "--json", "verify"])
            if rc_v != 0 or j_v is None or j_v.get("ok") is not True:
                return [f"plugin kit verify failed: {detail_v}"], 0
            suites = j_v.get("suites") if isinstance(j_v.get("suites"), list) else []
            kit_suite = next((s for s in suites if isinstance(s, dict) and s.get("transport_kind") == "kitdemo"), None)
            if kit_suite is None:
                return [f"plugin kit verify missing kitdemo suite: {detail_v}"], 0
            passed_cnt = int(kit_suite.get("passed", 0))
            failed_cnt = int(kit_suite.get("failed", -1))
            if failed_cnt != 0 or passed_cnt < 10:
                return [f"plugin kit verify unexpected counts passed={passed_cnt} failed={failed_cnt}: {kit_suite!r}"], 0

            # Foreign provider URI must be rejected instead of testing built-in ethernet under kitdemo
            rc_f, j_f, detail_f = _run_cli_json(
                cli_path, extract_dir, ["--plugin", str(lib_path), "--json", "verify", "sim-tcp:192.0.2.10:9100"]
            )
            if rc_f != 3 or j_f is None or j_f.get("ok") is not False:
                return [f"plugin kit foreign-URI verify expected exit 3 ok=false, got: {detail_f}"], 0
            f_suites = j_f.get("suites") if isinstance(j_f.get("suites"), list) else []
            f_suite = next((s for s in f_suites if isinstance(s, dict) and s.get("transport_kind") == "kitdemo"), None)
            if f_suite is None or int(f_suite.get("failed", 0)) < 1:
                return [f"plugin kit foreign-URI verify missing failed kitdemo suite: {detail_f}"], 0
            f_checks = f_suite.get("checks") if isinstance(f_suite.get("checks"), list) else []
            uri_chk = next((c for c in f_checks if isinstance(c, dict) and c.get("check") == "uri_matches_provider"), None)
            if uri_chk is None or uri_chk.get("passed") is not False:
                return [f"plugin kit foreign-URI verify did not fail uri_matches_provider: {f_suite!r}"], 0

            # Plant contract violation: allow double open (remove PL_ERR_ALREADY_OPEN guard)
            orig_txt = src_cpp.read_text(encoding="utf-8")
            target = "if (inst->open) return PL_ERR_ALREADY_OPEN;"
            if target not in orig_txt:
                return [f"plugin kit planted-violation target not found in {src_cpp}"], 0
            src_cpp.write_text(orig_txt.replace(target, "/* planted violation: allow double open */", 1), encoding="utf-8")

            lib_bad, b_bad_err = _build_kit("planted-violation")
            if b_bad_err or lib_bad is None:
                return [b_bad_err or "plugin kit planted-violation rebuild failed"], 0
            if lib_bad.resolve() == lib_path.resolve():
                return [f"plugin kit planted-violation library path reused clean build: {lib_bad}"], 0
            sha_clean = hashlib.sha256(lib_path.read_bytes()).hexdigest()
            sha_bad = hashlib.sha256(lib_bad.read_bytes()).hexdigest()
            if sha_bad == sha_clean:
                return [f"plugin kit planted-violation binary identical to clean build (sha256={sha_clean})"], 0

            rc_b, j_b, detail_b = _run_cli_json(cli_path, extract_dir, ["--plugin", str(lib_bad), "--json", "verify"])
            if rc_b != 3 or j_b is None or j_b.get("ok") is not False:
                return [f"plugin kit planted violation expected exit 3 ok=false, got: {detail_b}"], 0
            b_suites = j_b.get("suites") if isinstance(j_b.get("suites"), list) else []
            b_suite = next((s for s in b_suites if isinstance(s, dict) and s.get("transport_kind") == "kitdemo"), None)
            if b_suite is None or int(b_suite.get("failed", 0)) < 1:
                return [f"plugin kit planted violation missing failed kitdemo suite: {detail_b}"], 0
            b_checks = b_suite.get("checks") if isinstance(b_suite.get("checks"), list) else []
            dbl = next((c for c in b_checks if isinstance(c, dict) and c.get("check") == "rejects_double_open"), None)
            if dbl is None or dbl.get("passed") is not False:
                return [f"plugin kit planted violation did not fail rejects_double_open: {b_suite!r}"], 0
            return [], passed_cnt
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [f"plugin kit verification exception: {exc}"], 0


def verify_tools_archive(
    archive_path: Path,
    platform: str,
    max_bytes: int = DEFAULT_MAX_TOOLS_BYTES,
    emit_markers: bool = False,
) -> tuple[bool, list[str]]:
    errs: list[str] = []
    if not archive_path.is_file():
        return False, [f"tools archive not found: {archive_path}"]
    size_bytes = archive_path.stat().st_size
    if size_bytes >= max_bytes:
        return False, [f"tools archive size {size_bytes} B is not strictly under max_bytes={max_bytes} B"]

    is_windows = platform.lower().startswith("windows")
    cli_rel = "bin/pl-cli.exe" if is_windows else "bin/pl-cli"
    mcp_rel = "bin/pl-mcp-server.exe" if is_windows else "bin/pl-mcp-server"
    jni_rel = _jni_rel_for_platform(platform)

    with tempfile.TemporaryDirectory(prefix="pl_tools_verify_") as tmp_str:
        extract_dir = Path(tmp_str)
        ext_errs = _extract_archive(archive_path, extract_dir)
        if ext_errs:
            return False, ext_errs

        # Tools-only archive must not bundle static libs or headers
        if (extract_dir / "lib").exists():
            errs.append("tools archive must not contain lib/ directory")
        if (extract_dir / "include").exists():
            errs.append("tools archive must not contain include/ directory")

        cli_path = extract_dir / cli_rel
        mcp_path = extract_dir / mcp_rel
        jni_path = extract_dir / jni_rel
        if not cli_path.is_file():
            errs.append(f"missing packaged CLI binary in tools archive: {cli_rel}")
        if not mcp_path.is_file():
            errs.append(f"missing packaged MCP server binary in tools archive: {mcp_rel}")
        if not jni_path.is_file():
            errs.append(f"missing packaged JNI library in tools archive: {jni_rel}")
        for rel in REQUIRED_JAVA_SOURCES + REQUIRED_PROFILES + REQUIRED_JSON_FILES + REQUIRED_META:
            if not (extract_dir / rel).is_file():
                errs.append(f"missing required file in tools archive: {rel}")
        if errs:
            return False, errs

        # Run CLI doctor across all 4 profiles, send, verify, record+replay, serve
        for rel_prof in REQUIRED_PROFILES:
            try:
                rc, obj, detail = _run_cli_json(cli_path, extract_dir, ["--json", "--profile-file", rel_prof, "doctor"])
            except (OSError, subprocess.TimeoutExpired) as exc:
                return False, [f"tools archive doctor exception for {rel_prof}: {exc}"]
            if rc != 0 or obj is None or obj.get("ok") is not True:
                return False, [f"tools archive doctor failed for {rel_prof}: {detail}"]

        ref_prof = "profiles/reference-label-printer.json"
        for query, expected_sub in (("@ID?", "PL-REF-LP1"), ("@STAT?", "STATE=READY")):
            try:
                rc, obj, detail = _run_cli_json(
                    cli_path, extract_dir, ["--json", "--profile-file", ref_prof, "send", "sim-tcp:192.0.2.10:9100", query]
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                return False, [f"tools archive send {query} exception: {exc}"]
            if rc != 0 or obj is None or obj.get("ok") is not True or expected_sub not in str(obj.get("reply", "")):
                return False, [f"tools archive send {query} failed: {detail}"]

        try:
            rc_v, j_v, detail_v = _run_cli_json(cli_path, extract_dir, ["--json", "--profile-file", ref_prof, "verify"])
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, [f"tools archive verify exception: {exc}"]
        if rc_v != 0 or j_v is None or j_v.get("ok") is not True:
            return False, [f"tools archive verify failed: {detail_v}"]

        with tempfile.TemporaryDirectory(prefix="pl_tools_rec_") as rec_tmp:
            rec_file = Path(rec_tmp) / "session.jsonl"
            try:
                rc1, j1, d1 = _run_cli_json(cli_path, extract_dir, ["--json", "record", str(rec_file), "sim-tcp:192.0.2.10:9100"])
                rc2, j2, d2 = _run_cli_json(cli_path, extract_dir, ["--json", "replay", str(rec_file)])
            except (OSError, subprocess.TimeoutExpired) as exc:
                return False, [f"tools archive record/replay exception: {exc}"]
            if rc1 != 0 or j1 is None or j1.get("ok") is not True or rc2 != 0 or j2 is None or j2.get("byte_exact") is not True:
                return False, [f"tools archive record/replay failed: {d1} | {d2}"]

        errs.extend(_verify_packaged_serve_recording(cli_path, extract_dir, platform))
        if not errs and not _suites_passed_in_ctest(cli_path, "tools"):
            errs.extend(_verify_packaged_serve_loop_and_proxy(cli_path, platform))
            if not errs:
                errs.extend(_verify_packaged_send(cli_path, platform))
            if not errs:
                r_errs, _ = _verify_packaged_recording_rules(cli_path)
                errs.extend(r_errs)
        if errs:
            return False, errs

        errs.extend(_verify_packaged_mcp(mcp_path, extract_dir))
        if errs:
            return False, errs

        errs.extend(_verify_packaged_jni(extract_dir, jni_rel))
        if errs:
            return False, errs

        if emit_markers:
            print(
                f"PACKAGED_TOOLS_ARCHIVE_OK platform={platform} bytes={size_bytes} "
                f"max_bytes={max_bytes} cli_ok=true mcp_ok=true jni_ok=true",
                flush=True,
            )
    return True, []


def _verify_packaged_recording_rules(cli_path: Path) -> tuple[list[str], list[str]]:
    try:
        with tempfile.TemporaryDirectory(prefix="pl_pkg_rules_") as td:
            transports = test_cli_rules.verify_packaged_rules(str(cli_path), Path(td))
            test_cli_growing.verify_growing_fields(str(cli_path), Path(td))
            test_cli_any_order.verify_any_order(str(cli_path), Path(td))
            test_cli_ask_device.verify_ask_device(str(cli_path), Path(td))
            test_cli_terminal.run([str(cli_path)])
            test_cli_framing.verify_framing(str(cli_path))
            test_cli_recorded_times.verify_recorded_times(str(cli_path))
            test_cli_long_recordings.run([str(cli_path)])
            return [], transports
    except (AssertionError, OSError, subprocess.TimeoutExpired, ValueError, KeyError) as exc:
        return [f"packaged recording rules/diff verification failed: {exc}"], []


def _verify_packaged_serve_recording(cli_path: Path, cwd: Path, platform: str) -> list[str]:
    errs: list[str] = []

    def _parse_ndjson(raw: str, expected_count: int) -> tuple[list[dict] | None, str | None]:
        lines = raw.splitlines()
        if len(lines) != expected_count:
            return None, f"expected {expected_count} NDJSON lines, got {len(lines)}: {raw!r}"
        objs: list[dict] = []
        for idx, line in enumerate(lines, start=1):
            if not line.strip():
                return None, f"empty NDJSON line {idx}"
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                return None, f"invalid JSON on NDJSON line {idx}: {exc}: {line!r}"
            if not isinstance(obj, dict):
                return None, f"NDJSON line {idx} is not an object: {line!r}"
            objs.append(obj)
        return objs, None

    def _write_bulk_recording(path: Path, tx: bytes, rx: bytes) -> None:
        hdr = {
            "record_type": "pl_session_header",
            "format_version": 1,
            "target_uri": "tcp:127.0.0.1:9100",
            "profile_id": "custom-bulk-test",
            "sim_seed": 0,
            "sdk_version": "0.16.0",
        }
        e_tx = {
            "seq": 1,
            "timestamp_ns": 1000,
            "correlation_id": "stall-1",
            "device_id": "custom-bulk",
            "transport": "tcp:127.0.0.1:9100",
            "direction": 0,
            "summary": "tx",
            "payload_hex": tx.hex(),
            "redacted": False,
        }
        e_rx = {
            "seq": 2,
            "timestamp_ns": 2000,
            "correlation_id": "stall-1",
            "device_id": "custom-bulk",
            "transport": "tcp:127.0.0.1:9100",
            "direction": 1,
            "summary": "rx",
            "payload_hex": rx.hex(),
            "redacted": False,
        }
        body = (
            "\n".join(json.dumps(o, separators=(",", ":")) for o in (hdr, e_tx, e_rx)) + "\n"
        ).encode("utf-8")
        entries_sha = hashlib.sha256(body).hexdigest()
        ph = hashlib.sha256()
        for direction, payload in ((0, tx), (1, rx)):
            ph.update(struct.pack(">BI", direction, len(payload)))
            ph.update(payload)
        ftr = {
            "record_type": "pl_session_footer",
            "entry_count": 2,
            "entries_sha256": entries_sha,
            "payload_sha256": ph.hexdigest(),
        }
        path.write_bytes(body + (json.dumps(ftr, separators=(",", ":")) + "\n").encode("utf-8"))

    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def _read_fd_exact(fd: int, n: int, timeout_s: float = 5.0) -> bytes:
        got = bytearray()
        dl = time.monotonic() + timeout_s
        while len(got) < n:
            rem = dl - time.monotonic()
            if rem <= 0:
                break
            rd, _, _ = select.select([fd], [], [], rem)
            if not rd:
                break
            ch = os.read(fd, n - len(got))
            if not ch:
                break
            got.extend(ch)
        return bytes(got)

    def _configure_raw_pty(fd: int) -> None:
        import termios

        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = (attrs[2] & ~termios.CSIZE) | termios.CS8 | termios.CLOCAL | termios.CREAD
        attrs[3] = 0
        attrs[6][termios.VMIN] = 1
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)

    def _load_pairs(path: Path) -> list[tuple[bytes, bytes]]:
        ls = path.read_text(encoding="utf-8").splitlines()
        es = [json.loads(l) for l in ls[1:-1]]
        out: list[tuple[bytes, bytes]] = []
        for i in range(0, len(es), 2):
            out.append((bytes.fromhex(es[i]["payload_hex"]), bytes.fromhex(es[i + 1]["payload_hex"])))
        return out

    with tempfile.TemporaryDirectory(prefix="pl_pkg_serve_") as td:
        tmp = Path(td)
        # 0. Missing args under --json emits single-line NDJSON error (exit 2)
        mres = subprocess.run(
            [str(cli_path), "--json", "serve"], cwd=str(cwd), text=True, capture_output=True, timeout=10
        )
        m_objs, m_err = _parse_ndjson(mres.stdout, 1)
        if mres.returncode != 2 or m_err or m_objs is None or m_objs[0].get("ok") is not False:
            return [f"packaged serve: missing args check failed rc={mres.returncode} err={m_err} out={mres.stdout!r}"]

        rec = tmp / "session.jsonl"
        rc_r, j_r, detail_r = _run_cli_json(cli_path, cwd, ["--json", "record", str(rec), "sim-tcp:192.0.2.10:9100"])
        if rc_r != 0 or j_r is None or j_r.get("ok") is not True:
            return [f"packaged serve: record failed: {detail_r}"]
        lines = rec.read_text(encoding="utf-8").splitlines()
        pairs = _load_pairs(rec)
        if len(pairs) != 6:
            return [f"packaged serve: expected 6 pairs, got {len(pairs)}"]

        # Record a non-simulator session from an independent Python TCP responder, then shut it down.
        nonsim_map = {
            b"?IDENT": b"CUSTOM-METER-V1 SN=TEST-9001\r\n",
            b"?TEMP": b"TEMP=23.45C\r\n",
            b"!MODE HIGH": b"OK MODE=HIGH\r\n",
            b"?STATUS": b"STATUS=ONLINE MODE=HIGH\r\n",
        }
        nonsim_cmds = [b"?IDENT", b"?TEMP", b"!MODE HIGH", b"?STATUS"]
        cmds_file = tmp / "nonsim_cmds.txt"
        cmds_file.write_text("\n".join(c.decode("ascii") for c in nonsim_cmds) + "\n", encoding="utf-8", newline="\n")
        ns_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ns_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ns_srv.bind(("127.0.0.1", 0))
        ns_srv.listen(1)
        ns_srv.settimeout(10.0)
        ns_port = ns_srv.getsockname()[1]
        ns_errs: list[BaseException] = []

        def _ns_worker() -> None:
            try:
                conn, _ = ns_srv.accept()
                with conn:
                    conn.settimeout(5.0)
                    buf = bytearray()
                    while True:
                        ch = conn.recv(1024)
                        if not ch:
                            break
                        buf.extend(ch)
                        while b"\n" in buf:
                            idx = buf.index(b"\n")
                            cmd_l = bytes(buf[:idx]).rstrip(b"\r")
                            del buf[: idx + 1]
                            conn.sendall(nonsim_map.get(cmd_l, b"ERR UNKNOWN\r\n"))
            except BaseException as exc:
                ns_errs.append(exc)
            finally:
                ns_srv.close()

        ns_thr = threading.Thread(target=_ns_worker, daemon=True)
        ns_thr.start()
        ns_rec = tmp / "nonsim_session.jsonl"
        try:
            ns_res = subprocess.run(
                [str(cli_path), "--json", "--timeout", "5000", "record", str(ns_rec),
                 f"tcp:127.0.0.1:{ns_port}", "--commands", str(cmds_file)],
                cwd=str(cwd), text=True, capture_output=True, timeout=20,
            )
        finally:
            ns_thr.join(timeout=5.0)
        if ns_res.returncode != 0 or ns_errs:
            return [f"packaged serve: non-sim record failed rc={ns_res.returncode} errs={ns_errs} out={ns_res.stdout!r}"]
        ns_pairs = _load_pairs(ns_rec)
        exp_ns_pairs = [(c + b"\r\n", nonsim_map[c]) for c in nonsim_cmds]
        if ns_pairs != exp_ns_pairs:
            return [f"packaged serve: non-sim pairs mismatch got={ns_pairs!r} exp={exp_ns_pairs!r}"]

        # 1. Tampered recording refused (exit 3) before port opens (single-line NDJSON, no ready)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            unused_port = probe.getsockname()[1]
        t_lines = list(lines)
        rx0 = json.loads(t_lines[2])
        ph = rx0["payload_hex"]
        rx0["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
        t_lines[2] = json.dumps(rx0, separators=(",", ":"))
        t_rec = tmp / "tampered.jsonl"
        t_rec.write_text("\n".join(t_lines) + "\n", encoding="utf-8", newline="\n")
        tres = subprocess.run(
            [str(cli_path), "--json", "--timeout", "3000", "serve", str(t_rec), "--tcp", f"127.0.0.1:{unused_port}"],
            cwd=str(cwd), text=True, capture_output=True, timeout=10,
        )
        t_objs, t_err = _parse_ndjson(tres.stdout, 1)
        if tres.returncode != 3 or t_err or t_objs is None or t_objs[0].get("ok") is not False or t_objs[0].get("tampered") is not True or t_objs[0].get("event") == "ready":
            return [f"packaged serve: tampered recording not refused properly: rc={tres.returncode} err={t_err} out={tres.stdout!r}"]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as chk:
            chk.settimeout(0.5)
            try:
                chk.connect(("127.0.0.1", unused_port))
                return ["packaged serve: port stayed open after tampered recording"]
            except OSError:
                pass

        # 2. Non-loopback bind refused (exit 2, single-line NDJSON)
        bres = subprocess.run(
            [str(cli_path), "--json", "serve", str(rec), "--tcp", "0.0.0.0:0"],
            cwd=str(cwd), text=True, capture_output=True, timeout=10,
        )
        b_objs, b_err = _parse_ndjson(bres.stdout, 1)
        if bres.returncode != 2 or b_err or b_objs is None or b_objs[0].get("ok") is not False:
            return [f"packaged serve: non-loopback bind not refused: rc={bres.returncode} err={b_err} out={bres.stdout!r}"]

        # 3. TCP happy paths (simulator + non-simulator recordings) via independent Python socket client
        for label, use_rec, use_pairs in (("sim", rec, pairs), ("nonsim", ns_rec, ns_pairs)):
            proc = subprocess.Popen(
                [str(cli_path), "--json", "--timeout", "10000", "serve", str(use_rec), "--tcp", "127.0.0.1:0"],
                cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                rline = proc.stdout.readline() if proc.stdout else ""
                r_objs, r_err = _parse_ndjson(rline, 1)
                if r_err or r_objs is None:
                    return [f"packaged serve tcp ({label}): bad ready NDJSON: {r_err}"]
                port = int(r_objs[0]["port"])
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    s.settimeout(5.0)
                    for idx, (tx, exp_rx) in enumerate(use_pairs, start=1):
                        s.sendall(tx)
                        got = _recv_exact(s, len(exp_rx))
                        if got != exp_rx:
                            return [f"packaged serve tcp ({label}): byte mismatch at exchange {idx}"]
                rest, stderr = proc.communicate(timeout=10)
                d_objs, d_err = _parse_ndjson(rest, 1)
                if proc.returncode != 0 or d_err or d_objs is None or d_objs[0].get("exchanges_served") != len(use_pairs):
                    return [f"packaged serve tcp ({label}): bad exit rc={proc.returncode} err={d_err} out={rest!r} stderr={stderr!r}"]
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

        # 4. Unexpected request at exchange 2 -> exit 3 with mismatch_exchange == 2 (strict NDJSON)
        proc2 = subprocess.Popen(
            [str(cli_path), "--json", "--timeout", "5000", "serve", str(rec), "--tcp", "127.0.0.1:0"],
            cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            rline2 = proc2.stdout.readline() if proc2.stdout else ""
            r2_objs, r2_err = _parse_ndjson(rline2, 1)
            if r2_err or r2_objs is None:
                return [f"packaged serve mismatch: bad ready NDJSON: {r2_err}"]
            port2 = int(r2_objs[0]["port"])
            with socket.create_connection(("127.0.0.1", port2), timeout=5.0) as s:
                s.settimeout(5.0)
                s.sendall(pairs[0][0])
                if _recv_exact(s, len(pairs[0][1])) != pairs[0][1]:
                    return ["packaged serve mismatch test: exchange 1 reply mismatch"]
                bad = bytearray(pairs[1][0])
                bad[0] = ord("X") if bad[0] != ord("X") else ord("Y")
                s.sendall(bytes(bad))
            rest2, _ = proc2.communicate(timeout=10)
            j2_objs, j2_err = _parse_ndjson(rest2, 1)
            if proc2.returncode != 3 or j2_err or j2_objs is None or j2_objs[0].get("mismatch_exchange") != 2:
                return [f"packaged serve mismatch test failed: rc={proc2.returncode} err={j2_err} out={rest2!r}"]
        finally:
            if proc2.poll() is None:
                proc2.kill()
                proc2.wait(timeout=5)

        # 5. Stalled TCP client stops reading -> server exits 1 within --timeout + 1s (6 MiB reply)
        bulk_tx = b"?BULK\r\n"
        bulk_tcp = tmp / "bulk_tcp.jsonl"
        _write_bulk_recording(bulk_tcp, bulk_tx, b"B" * (6 * 1024 * 1024))
        p_st = subprocess.Popen(
            [str(cli_path), "--json", "--timeout", "2000", "serve", str(bulk_tcp), "--tcp", "127.0.0.1:0"],
            cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            rs_line = p_st.stdout.readline() if p_st.stdout else ""
            rs_objs, rs_err = _parse_ndjson(rs_line, 1)
            if rs_err or rs_objs is None:
                return [f"packaged serve stalled tcp: bad ready NDJSON: {rs_err}"]
            t0 = time.monotonic()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                s.settimeout(5.0)
                s.connect(("127.0.0.1", int(rs_objs[0]["port"])))
                s.sendall(bulk_tx)
                rest_st, err_st = p_st.communicate(timeout=6.0)
                elapsed = time.monotonic() - t0
            st_objs, st_jerr = _parse_ndjson(rest_st, 1)
            if p_st.returncode != 1 or not (1.2 <= elapsed <= 3.0) or st_jerr or st_objs is None or st_objs[0].get("timed_out") is not True:
                return [f"packaged serve stalled tcp failed: rc={p_st.returncode} elapsed={elapsed:.2f}s jerr={st_jerr} out={rest_st!r} stderr={err_st!r}"]
        finally:
            if p_st.poll() is None:
                p_st.kill()
                p_st.wait(timeout=5)

        # 6. POSIX PTY happy path + non-sim slow 2.1s final reply + stalled PTY timeout (or exit 4 on Windows)
        if os.name == "posix":
            for label, use_rec, use_pairs, final_delay in (
                ("sim", rec, pairs, 0.0),
                ("nonsim_slow", ns_rec, ns_pairs, 2.1),
            ):
                p3 = subprocess.Popen(
                    [str(cli_path), "--json", "--timeout", "10000", "serve", str(use_rec), "--pty"],
                    cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                try:
                    rline3 = p3.stdout.readline() if p3.stdout else ""
                    r3_objs, r3_err = _parse_ndjson(rline3, 1)
                    if r3_err or r3_objs is None:
                        return [f"packaged serve pty ({label}): bad ready NDJSON: {r3_err}"]
                    pty_path = r3_objs[0]["pty_path"]
                    fd = os.open(pty_path, os.O_RDWR | os.O_NOCTTY)
                    try:
                        _configure_raw_pty(fd)
                        for idx, (tx, exp_rx) in enumerate(use_pairs, start=1):
                            mv = memoryview(tx)
                            sent = 0
                            while sent < len(tx):
                                sent += os.write(fd, mv[sent:])
                            if final_delay > 0.0 and idx == len(use_pairs):
                                time.sleep(final_delay)
                            got = _read_fd_exact(fd, len(exp_rx), timeout_s=5.0)
                            if got != exp_rx:
                                return [f"packaged serve pty ({label}): byte mismatch at exchange {idx} (delay={final_delay}s)"]
                    finally:
                        os.close(fd)
                    rest3, err3 = p3.communicate(timeout=3.0)
                    d3_objs, d3_err = _parse_ndjson(rest3, 1)
                    if p3.returncode != 0 or d3_err or d3_objs is None or d3_objs[0].get("exchanges_served") != len(use_pairs):
                        return [f"packaged serve pty ({label}): bad exit rc={p3.returncode} err={d3_err} out={rest3!r} stderr={err3!r}"]
                finally:
                    if p3.poll() is None:
                        p3.kill()
                        p3.wait(timeout=5)

            bulk_pty = tmp / "bulk_pty.jsonl"
            _write_bulk_recording(bulk_pty, bulk_tx, b"P" * (256 * 1024))
            p_ps = subprocess.Popen(
                [str(cli_path), "--json", "--timeout", "2000", "serve", str(bulk_pty), "--pty"],
                cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                rp_line = p_ps.stdout.readline() if p_ps.stdout else ""
                rp_objs, rp_err = _parse_ndjson(rp_line, 1)
                if rp_err or rp_objs is None:
                    return [f"packaged serve stalled pty: bad ready NDJSON: {rp_err}"]
                t0 = time.monotonic()
                fd = os.open(rp_objs[0]["pty_path"], os.O_RDWR | os.O_NOCTTY)
                try:
                    _configure_raw_pty(fd)
                    mv = memoryview(bulk_tx)
                    sent = 0
                    while sent < len(bulk_tx):
                        sent += os.write(fd, mv[sent:])
                    rest_ps, err_ps = p_ps.communicate(timeout=6.0)
                    elapsed_p = time.monotonic() - t0
                finally:
                    os.close(fd)
                ps_objs, ps_jerr = _parse_ndjson(rest_ps, 1)
                if p_ps.returncode != 1 or not (1.2 <= elapsed_p <= 3.0) or ps_jerr or ps_objs is None or ps_objs[0].get("timed_out") is not True:
                    return [f"packaged serve stalled pty failed: rc={p_ps.returncode} elapsed={elapsed_p:.2f}s jerr={ps_jerr} out={rest_ps!r} stderr={err_ps!r}"]
            finally:
                if p_ps.poll() is None:
                    p_ps.kill()
                    p_ps.wait(timeout=5)
        else:
            pres = subprocess.run(
                [str(cli_path), "--json", "serve", str(rec), "--pty"],
                cwd=str(cwd), text=True, capture_output=True, timeout=10,
            )
            p_objs, p_err = _parse_ndjson(pres.stdout, 1)
            if pres.returncode != 4 or p_err or p_objs is None or p_objs[0].get("ok") is not False:
                return [f"packaged serve pty on Windows expected exit 4 NDJSON: rc={pres.returncode} err={p_err} out={pres.stdout!r}"]

        # UDP datagram boundary preservation & second-sender-unanswered test
        udp_pairs = [
            (b"START", b"OK1"),
            (b"BIN\x00\r\n\xff", b"\x00\x01\r\n\xfe\xff"),
            (b"A", b"111"),
            (b"B", b"2222"),
        ]
        udp_rec = tmp / "pkg_udp.jsonl"
        u_hdr = {
            "record_type": "pl_session_header",
            "format_version": 1,
            "target_uri": "udp:127.0.0.1:9100",
            "profile_id": "pkg-udp-test",
            "sim_seed": 0,
            "sdk_version": "0.16.0",
        }
        u_lines = [json.dumps(u_hdr, separators=(",", ":"))]
        u_ph = hashlib.sha256()
        u_seq = 0
        for u_idx, (utx, urx) in enumerate(udp_pairs, start=1):
            for u_dir, u_sum, u_pay in ((0, "tx", utx), (1, "rx", urx)):
                u_seq += 1
                u_lines.append(json.dumps({
                    "seq": u_seq,
                    "timestamp_ns": u_seq * 1000,
                    "correlation_id": f"pkg-udp-{u_idx}",
                    "device_id": "pkg-udp",
                    "transport": "udp:127.0.0.1:9100",
                    "direction": u_dir,
                    "summary": u_sum,
                    "payload_hex": u_pay.hex(),
                    "redacted": False,
                }, separators=(",", ":")))
                u_ph.update(struct.pack(">BI", u_dir, len(u_pay)))
                u_ph.update(u_pay)
        u_body = ("\n".join(u_lines) + "\n").encode("utf-8")
        u_ftr = {
            "record_type": "pl_session_footer",
            "entry_count": u_seq,
            "entries_sha256": hashlib.sha256(u_body).hexdigest(),
            "payload_sha256": u_ph.hexdigest(),
        }
        udp_rec.write_bytes(u_body + (json.dumps(u_ftr, separators=(",", ":")) + "\n").encode("utf-8"))

        p_u = subprocess.Popen(
            [str(cli_path), "--json", "--timeout", "8000", "serve", str(udp_rec), "--udp", "127.0.0.1:0"],
            cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            ru_line = p_u.stdout.readline() if p_u.stdout else ""
            ru_objs, ru_err = _parse_ndjson(ru_line, 1)
            if ru_err or ru_objs is None or ru_objs[0].get("transport") != "udp":
                return [f"packaged serve udp: bad ready NDJSON: {ru_err} out={ru_line!r}"]
            uport = ru_objs[0]["port"]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u_pri, \
                 socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u_sec:
                u_pri.settimeout(4.0)
                u_sec.settimeout(0.35)
                u_pri.bind(("127.0.0.1", 0))
                u_sec.bind(("127.0.0.1", 0))

                u_sec.sendto(b"STRAY", ("127.0.0.1", uport))
                time.sleep(0.05)
                for _attempt in range(2):  # the second time is a repeat, which gets the same reply
                    u_pri.sendto(udp_pairs[0][0], ("127.0.0.1", uport))
                    got_u1, _ = u_pri.recvfrom(65536)
                    if got_u1 != udp_pairs[0][1]:
                        return [f"packaged serve udp: exchange 1 mismatch: {got_u1!r}"]

                u_sec.sendto(b"ROGUE", ("127.0.0.1", uport))
                u_sec.sendto(udp_pairs[1][0], ("127.0.0.1", uport))
                for _attempt in range(2):
                    try:
                        bad_rep, _ = u_sec.recvfrom(65536)
                        return [f"packaged serve udp: second sender unexpectedly answered with {bad_rep!r}"]
                    except socket.timeout:
                        pass

                u_pri.sendto(udp_pairs[1][0], ("127.0.0.1", uport))
                got_u2, _ = u_pri.recvfrom(65536)
                if got_u2 != udp_pairs[1][1]:
                    return [f"packaged serve udp: exchange 2 mismatch: {got_u2!r}"]

                u_pri.sendto(udp_pairs[2][0], ("127.0.0.1", uport))
                time.sleep(0.05)
                u_pri.sendto(udp_pairs[3][0], ("127.0.0.1", uport))
                got_u3, _ = u_pri.recvfrom(65536)
                got_u4, _ = u_pri.recvfrom(65536)
                if got_u3 != b"111" or got_u4 != b"2222":
                    return [f"packaged serve udp: boundary mismatch got={got_u3!r}, {got_u4!r}"]
            rest_u, err_u = p_u.communicate(timeout=5.0)
            du_objs, du_err = _parse_ndjson(rest_u, 1)
            if (
                p_u.returncode != 0
                or du_err
                or du_objs is None
                or du_objs[0].get("exchanges_served") != len(udp_pairs)
                or du_objs[0].get("ignored_other_sender_datagrams") != 3
                or du_objs[0].get("repeated_requests_answered") != 1
            ):
                return [f"packaged serve udp: bad exit rc={p_u.returncode} err={du_err} out={rest_u!r} stderr={err_u!r}"]
        finally:
            if p_u.poll() is None:
                p_u.kill()
                p_u.wait(timeout=5)
    return errs


def _verify_packaged_serve_loop_and_proxy(cli_path: Path, platform: str) -> list[str]:
    """Runs the acceptance tests of `serve --loop` and `record --proxy` with the packaged CLI, outside any checkout."""
    transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
    start_dir = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="pl_pkg_loop_") as td:
        os.chdir(td)
        try:
            for transport in transports:
                test_cli_serve.test_serve_loop(str(cli_path), Path(td), transport)
                test_cli_record_proxy.test_unchanged_and_served(str(cli_path), Path(td), transport)
        except (AssertionError, OSError, subprocess.TimeoutExpired) as exc:
            return [f"packaged serve --loop or record --proxy: {exc!r}"]
        finally:
            os.chdir(start_dir)
    print(
        f"PACKAGED_SERVE_LOOP_OK platform={platform} transports={','.join(transports)} "
        f"clients_in_turn={test_cli_serve.LOOP_CLIENTS} every_reply=true",
        flush=True,
    )
    print(
        f"PACKAGED_RECORD_PROXY_OK platform={platform} transports={','.join(transports)} "
        f"requests={test_cli_record_proxy.REQUESTS} unchanged=true served_same_program=true",
        flush=True,
    )
    return []


def _verify_packaged_send(cli_path: Path, platform: str) -> list[str]:
    try:
        transports = test_cli_send.check_builtin(str(cli_path))
    except (AssertionError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        return [f"packaged send: {exc!r}"]
    print(
        f"PACKAGED_SEND_OK platform={platform} transports={','.join(transports)} "
        "heard_600ms_of_2000=true missed_600ms_of_300=exit_1 no_reply_at_once=true",
        flush=True,
    )
    return []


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
    stage_prefix: Path | None = None,
) -> None:
    if stage_prefix is not None:
        if not stage_prefix.is_dir():
            raise FileNotFoundError(f"Self-test stage prefix not found: {stage_prefix}")
        shutil.copytree(stage_prefix, stage_dir, dirs_exist_ok=True)
    else:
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

    for rel in REQUIRED_PROFILES + REQUIRED_JAVA_SOURCES + REQUIRED_SCRIPTS + (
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


def run_self_test(
    cli_path: Path,
    mcp_path: Path,
    jni_path: Path,
    repo_root: Path,
    contract_root: Path,
    stage_prefix: Path | None = None,
    plugin_lib: Path | None = None,
) -> int:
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

    if plugin_lib is not None and not plugin_lib.is_file():
        print(f"ERROR: self-test RFC 2217 plugin library not found: {plugin_lib}", file=sys.stderr)
        return 2

    if stage_prefix is None:
        print("ERROR: --self-test requires --stage-prefix containing installed CMake package", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="pl_pkg_selftest_") as tmp_str:
        tmp = Path(tmp_str)
        plugin_arc: Path | None = None
        if plugin_lib is not None:
            p_stage = tmp / "plugin_clean"
            p_dst = p_stage / _plugin_rel_for_platform(platform)
            p_dst.parent.mkdir(parents=True, exist_ok=True)
            p_dst.write_bytes(plugin_lib.read_bytes())
            if not use_zip:
                os.chmod(p_dst, 0o755)
            plugin_arc = tmp / f"plugin_clean{ext}"
            _write_archive_from_stage(p_stage, plugin_arc, use_zip=use_zip)

        req_plugin = plugin_arc is not None

        if not _self_test_tested_by(tmp):
            print("SELF-TEST FAIL: a ctest result that proves nothing was accepted", file=sys.stderr)
            return 1

        # 1. Clean archive must PASS
        clean_stage = tmp / "clean"
        _populate_stage(clean_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        clean_arc = tmp / f"clean{ext}"
        _write_archive_from_stage(clean_stage, clean_arc, use_zip=use_zip)
        ok_clean, errs_clean = verify_archive(
            clean_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if not ok_clean:
            print(f"SELF-TEST FAIL: clean archive failed: {errs_clean}", file=sys.stderr)
            return 1

        # 2. Missing profile must FAIL naming reference-label-printer.json
        miss_stage = tmp / "missing_profile"
        _populate_stage(miss_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        (miss_stage / "profiles/reference-label-printer.json").unlink()
        miss_arc = tmp / f"missing_profile{ext}"
        _write_archive_from_stage(miss_stage, miss_arc, use_zip=use_zip)
        ok_miss, errs_miss = verify_archive(
            miss_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_miss:
            print("SELF-TEST FAIL: missing-profile archive unexpectedly passed", file=sys.stderr)
            return 1
        if not any("reference-label-printer.json" in e for e in errs_miss):
            print(f"SELF-TEST FAIL: missing-profile error did not name file: {errs_miss}", file=sys.stderr)
            return 1

        # 3. Corrupt profile must FAIL
        corrupt_stage = tmp / "corrupt_profile"
        _populate_stage(corrupt_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        (corrupt_stage / "profiles/generic-serial.json").write_text("{corrupt", encoding="utf-8")
        corrupt_arc = tmp / f"corrupt_profile{ext}"
        _write_archive_from_stage(corrupt_stage, corrupt_arc, use_zip=use_zip)
        ok_corrupt, _errs_corrupt = verify_archive(
            corrupt_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_corrupt:
            print("SELF-TEST FAIL: corrupt-profile archive unexpectedly passed", file=sys.stderr)
            return 1

        # 4. Missing pl-mcp-server must FAIL naming pl-mcp-server
        miss_mcp_stage = tmp / "missing_mcp"
        _populate_stage(miss_mcp_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        (miss_mcp_stage / ("bin/pl-mcp-server.exe" if use_zip else "bin/pl-mcp-server")).unlink()
        miss_mcp_arc = tmp / f"missing_mcp{ext}"
        _write_archive_from_stage(miss_mcp_stage, miss_mcp_arc, use_zip=use_zip)
        ok_mm, errs_mm = verify_archive(
            miss_mcp_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_mm or not any("pl-mcp-server" in e for e in errs_mm):
            print(f"SELF-TEST FAIL: missing-mcp check failed: ok={ok_mm} errs={errs_mm}", file=sys.stderr)
            return 1

        # 5. Missing peripherallink_jni must FAIL naming peripherallink_jni
        miss_jni_stage = tmp / "missing_jni"
        _populate_stage(miss_jni_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        (miss_jni_stage / _jni_rel_for_platform(platform)).unlink()
        miss_jni_arc = tmp / f"missing_jni{ext}"
        _write_archive_from_stage(miss_jni_stage, miss_jni_arc, use_zip=use_zip)
        ok_mj, errs_mj = verify_archive(
            miss_jni_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_mj or not any("peripherallink_jni" in e for e in errs_mj):
            print(f"SELF-TEST FAIL: missing-jni check failed: ok={ok_mj} errs={errs_mj}", file=sys.stderr)
            return 1

        # 6. Missing PeripheralLinkConfig.cmake must FAIL at find_package configure step
        miss_cfg_stage = tmp / "missing_cmake_config"
        _populate_stage(miss_cfg_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        cfg_file = miss_cfg_stage / "lib/cmake/PeripheralLink/PeripheralLinkConfig.cmake"
        if not cfg_file.is_file():
            print(f"SELF-TEST FAIL: expected staged config file not found: {cfg_file}", file=sys.stderr)
            return 1
        cfg_file.unlink()
        miss_cfg_arc = tmp / f"missing_cmake_config{ext}"
        _write_archive_from_stage(miss_cfg_stage, miss_cfg_arc, use_zip=use_zip)
        ok_mc, errs_mc = verify_archive(
            miss_cfg_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_mc or not any("PeripheralLinkConfig.cmake" in e or "find_package" in e for e in errs_mc):
            print(f"SELF-TEST FAIL: missing-cmake-config check failed: ok={ok_mc} errs={errs_mc}", file=sys.stderr)
            return 1

        # 7. Missing fault-scenario.schema.json must FAIL naming fault-scenario.schema.json
        miss_fs_stage = tmp / "missing_fault_schema"
        _populate_stage(miss_fs_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        (miss_fs_stage / "schemas/fault-scenario.schema.json").unlink()
        miss_fs_arc = tmp / f"missing_fault_schema{ext}"
        _write_archive_from_stage(miss_fs_stage, miss_fs_arc, use_zip=use_zip)
        ok_fs, errs_fs = verify_archive(
            miss_fs_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_fs or not any("fault-scenario.schema.json" in e for e in errs_fs):
            print(f"SELF-TEST FAIL: missing-fault-schema check failed: ok={ok_fs} errs={errs_fs}", file=sys.stderr)
            return 1

        # 8. Missing scripts/new_provider.py must FAIL naming new_provider.py
        miss_kit_stage = tmp / "missing_new_provider"
        _populate_stage(miss_kit_stage, cli_path, mcp_path, jni_path, repo_root, contract_root, platform, stage_prefix)
        (miss_kit_stage / "scripts/new_provider.py").unlink()
        miss_kit_arc = tmp / f"missing_new_provider{ext}"
        _write_archive_from_stage(miss_kit_stage, miss_kit_arc, use_zip=use_zip)
        ok_mk, errs_mk = verify_archive(
            miss_kit_arc, platform, require_win_mt=False, plugin_archive=plugin_arc, require_plugin=req_plugin
        )
        if ok_mk or not any("new_provider.py" in e for e in errs_mk):
            print(f"SELF-TEST FAIL: missing-new_provider check failed: ok={ok_mk} errs={errs_mk}", file=sys.stderr)
            return 1

        # 9. When plugin_lib is supplied, plugin archive missing pl_provider_rfc2217 must FAIL
        plugin_case = ""
        if plugin_arc is not None:
            empty_p_stage = tmp / "plugin_empty"
            empty_p_stage.mkdir()
            (empty_p_stage / "README.txt").write_text("empty\n", encoding="utf-8")
            empty_p_arc = tmp / f"plugin_empty{ext}"
            _write_archive_from_stage(empty_p_stage, empty_p_arc, use_zip=use_zip)
            ok_mp, errs_mp = verify_archive(
                clean_arc, platform, require_win_mt=False, plugin_archive=empty_p_arc, require_plugin=True
            )
            if ok_mp or not any("pl_provider_rfc2217" in e for e in errs_mp):
                print(f"SELF-TEST FAIL: missing-plugin check failed: ok={ok_mp} errs={errs_mp}", file=sys.stderr)
                return 1
            plugin_case = ", missing_plugin=fail"

        # 10. On Windows zip self-tests, verify tools-only archive checks (clean pass, oversized fail, missing mcp fail, unwanted lib/ fail)
        tools_case = ""
        if use_zip:
            def _make_tools_stage(dest: Path) -> None:
                dest.mkdir(parents=True, exist_ok=True)
                for src, rel in (
                    (cli_path, "bin/pl-cli.exe"),
                    (mcp_path, "bin/pl-mcp-server.exe"),
                    (jni_path, _jni_rel_for_platform(platform)),
                ):
                    dst = dest / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(src.read_bytes())
                for rel in REQUIRED_PROFILES + REQUIRED_JAVA_SOURCES + REQUIRED_JSON_FILES + REQUIRED_META:
                    dst = dest / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes((repo_root / rel).read_bytes())

            t_clean_stage = tmp / "tools_clean"
            _make_tools_stage(t_clean_stage)
            t_clean_zip = tmp / "tools_clean.zip"
            _write_archive_from_stage(t_clean_stage, t_clean_zip, use_zip=True)
            ok_tc, errs_tc = verify_tools_archive(t_clean_zip, platform, max_bytes=DEFAULT_MAX_TOOLS_BYTES)
            if not ok_tc:
                print(f"SELF-TEST FAIL: clean tools archive failed: {errs_tc}", file=sys.stderr)
                return 1

            ok_to, errs_to = verify_tools_archive(t_clean_zip, platform, max_bytes=1024)
            if ok_to or not any("max_bytes" in e for e in errs_to):
                print(f"SELF-TEST FAIL: oversized tools archive check failed: ok={ok_to} errs={errs_to}", file=sys.stderr)
                return 1

            t_nomcp_stage = tmp / "tools_no_mcp"
            _make_tools_stage(t_nomcp_stage)
            (t_nomcp_stage / "bin/pl-mcp-server.exe").unlink()
            t_nomcp_zip = tmp / "tools_no_mcp.zip"
            _write_archive_from_stage(t_nomcp_stage, t_nomcp_zip, use_zip=True)
            ok_tm, errs_tm = verify_tools_archive(t_nomcp_zip, platform, max_bytes=DEFAULT_MAX_TOOLS_BYTES)
            if ok_tm or not any("pl-mcp-server" in e for e in errs_tm):
                print(f"SELF-TEST FAIL: tools missing-mcp check failed: ok={ok_tm} errs={errs_tm}", file=sys.stderr)
                return 1

            t_lib_stage = tmp / "tools_with_lib"
            _make_tools_stage(t_lib_stage)
            (t_lib_stage / "lib").mkdir()
            (t_lib_stage / "lib/peripherallink.lib").write_bytes(b"fake")
            t_lib_zip = tmp / "tools_with_lib.zip"
            _write_archive_from_stage(t_lib_stage, t_lib_zip, use_zip=True)
            ok_tl, errs_tl = verify_tools_archive(t_lib_zip, platform, max_bytes=DEFAULT_MAX_TOOLS_BYTES)
            if ok_tl or not any("lib/" in e for e in errs_tl):
                print(f"SELF-TEST FAIL: tools unwanted-lib check failed: ok={ok_tl} errs={errs_tl}", file=sys.stderr)
                return 1
            tools_case = ", tools_clean=pass, tools_oversized=fail, tools_missing_mcp=fail, tools_lib=fail"

    print(
        "PACKAGED_ARCHIVE_SELF_TEST_OK "
        "(clean=pass, missing_profile=fail, corrupt_profile=fail, missing_mcp=fail, "
        f"missing_jni=fail, missing_cmake_config=fail, missing_fault_schema=fail, missing_new_provider=fail{plugin_case}{tools_case})"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify packaged PeripheralLink SDK release archive.")
    parser.add_argument("--archive", help="Path to .zip or .tar.gz release archive")
    parser.add_argument("--tools-archive", help="Path to Windows tools-only .zip release archive")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_TOOLS_BYTES, help="Strict upper size bound for --tools-archive")
    parser.add_argument("--plugin-archive", help="Path to packaged RFC 2217 plugin .zip or .tar.gz archive")
    parser.add_argument("--platform", help="Target platform (e.g., windows-x64, linux-x64, macos-arm64)")
    parser.add_argument("--self-test", action="store_true", help="Run clean + planted-fault archive self-test")
    parser.add_argument("--cli", help="Path to built pl-cli binary (required with --self-test)")
    parser.add_argument("--mcp", help="Path to built pl-mcp-server binary (required with --self-test)")
    parser.add_argument("--jni", help="Path to built peripherallink_jni shared library (required with --self-test)")
    parser.add_argument("--plugin-lib", help="Optional path to built pl_provider_rfc2217 shared library for --self-test")
    parser.add_argument("--tested-by", help="JUnit file of the ctest run on --cli: --self-test leaves out the suites that passed there")
    parser.add_argument("--stage-prefix", help="Path to cmake --install prefix (required with --self-test)")
    parser.add_argument("--repo-root", help="Path to PeripheralLink repo root (required with --self-test)")
    parser.add_argument("--contract-root", help="Path to PeripheralLink-Contract repo root (required with --self-test)")
    args = parser.parse_args()

    if args.self_test:
        if not args.cli or not args.mcp or not args.jni or not args.repo_root or not args.contract_root or not args.stage_prefix:
            parser.error("--self-test requires --cli, --mcp, --jni, --stage-prefix, --repo-root, and --contract-root")
        if args.tested_by:
            errs = _read_ctest_result(Path(args.tested_by), Path(args.cli))
            if errs:
                for e in errs:
                    print(f"ERROR: {e}", file=sys.stderr)
                return 1
        return run_self_test(
            Path(args.cli),
            Path(args.mcp),
            Path(args.jni),
            Path(args.repo_root),
            Path(args.contract_root),
            Path(args.stage_prefix),
            Path(args.plugin_lib) if args.plugin_lib else None,
        )

    if args.tools_archive:
        if not args.platform:
            parser.error("--tools-archive requires --platform")
        ok, errs = verify_tools_archive(
            Path(args.tools_archive),
            args.platform,
            max_bytes=args.max_bytes,
            emit_markers=True,
        )
        if not ok:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        return 0

    if not args.archive or not args.platform or not args.plugin_archive:
        parser.error("--archive, --plugin-archive, and --platform are required unless --self-test or --tools-archive is passed")

    ok, errs = verify_archive(
        Path(args.archive),
        args.platform,
        require_win_mt=True,
        plugin_archive=Path(args.plugin_archive),
        require_plugin=True,
        emit_markers=True,
    )
    if not ok:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    win_extra = " cmake_win_md_mt_ok=true cmake_win_debug_ok=true" if args.platform.lower().startswith("windows") else ""
    print(
        f"PACKAGED_ARCHIVE_VERIFY_OK platform={args.platform} "
        "profiles=4 simulator_ok=true tcp_oracle_ok=true cli_tcp_roundtrip_ok=true "
        "record_replay_ok=true faults_23_ok=true replay_mismatch_ok=true "
        "udp_peer_refusal_ok=true rfc2217_record_replay_ok=true named_virtual_ok=true serve_recording_ok=true serve_loop_ok=true record_proxy_ok=true "
        f"plugin_kit_ok=true mcp_tools_list_ok=true jni_load_ok=true cmake_cpp_ok=true cmake_c_ok=true{win_extra}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
