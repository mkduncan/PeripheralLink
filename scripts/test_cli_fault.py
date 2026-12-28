#!/usr/bin/env python3
"""
Verify `pl-cli fault` (all 23 scenarios in schemas/fault-scenario.schema.json)
and `pl-cli virtual` CRUD, plus confirm no pl-cli command answers "not implemented".

Tests every scenario in BOTH:
  1. Two-step mode (`--fault-state <file> fault inject` -> `--fault-state <file> send/provision`)
  2. One-shot mode (`fault inject <scenario> --uri ... --command/--action ...`)

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(cli: str, args: list[str], cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [cli] + args,
        cwd=cwd,
        text=True,
        capture_output=True,
        timeout=180,
    )


def assert_no_not_implemented(proc: subprocess.CompletedProcess[str], label: str) -> None:
    combined = (proc.stdout + "\n" + proc.stderr).lower()
    assert "not_implemented" not in combined and "not yet implemented" not in combined, (
        f"[{label}] unexpectedly answered not implemented:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    )


def _check_error_scenario(
    cli: str,
    state_file: Path,
    scenario: str,
    uri: str,
    expected_code: str,
    is_mgmt: bool,
    command_or_action: str,
    action_arg: str | None = None,
    transport: str | None = None,
) -> None:
    # Two-step mode
    state_file.unlink(missing_ok=True)
    inj_args = ["--json", "--fault-state", str(state_file), "fault", "inject", scenario]
    if transport:
        inj_args += ["--target-transport", transport]
    r_inj = run_cli(cli, inj_args)
    assert r_inj.returncode == 0, f"[{scenario} 2-step inject] rc={r_inj.returncode} out={r_inj.stdout} err={r_inj.stderr}"
    j_inj = json.loads(r_inj.stdout)
    assert j_inj["ok"] is True and j_inj["scenario"] == scenario, j_inj

    if is_mgmt:
        op_args = ["--json", "--fault-state", str(state_file), "provision", uri, command_or_action]
        if action_arg:
            op_args.append(action_arg)
    else:
        op_args = ["--json", "--fault-state", str(state_file), "send", uri, command_or_action]
    r_op = run_cli(cli, op_args)
    assert_no_not_implemented(r_op, f"{scenario} 2-step")
    assert r_op.returncode == 1, f"[{scenario} 2-step op] expected rc=1, got {r_op.returncode}: {r_op.stdout} {r_op.stderr}"
    j_op = json.loads(r_op.stdout)
    assert j_op["ok"] is False, j_op
    assert j_op.get("error_code") == expected_code, f"[{scenario} 2-step] expected error_code={expected_code}, got {j_op}"
    assert len(j_op.get("fault_activations", [])) >= 1, f"[{scenario} 2-step] missing fault_activations: {j_op}"

    r_clr = run_cli(cli, ["--json", "--fault-state", str(state_file), "fault", "clear"])
    assert r_clr.returncode == 0 and json.loads(r_clr.stdout)["active_rules"] == 0

    # One-shot mode
    os_args = ["--json", "fault", "inject", scenario, "--uri", uri]
    if transport:
        os_args += ["--target-transport", transport]
    if is_mgmt:
        os_args += ["--action", command_or_action]
        if action_arg:
            os_args += ["--action-arg", action_arg]
    else:
        os_args += ["--command", command_or_action]
    r_os = run_cli(cli, os_args)
    assert_no_not_implemented(r_os, f"{scenario} one-shot")
    assert r_os.returncode == 0, f"[{scenario} one-shot] rc={r_os.returncode} out={r_os.stdout} err={r_os.stderr}"
    j_os = json.loads(r_os.stdout)
    assert j_os["ok"] is True, j_os
    assert j_os["operation_ok"] is False, j_os
    assert j_os.get("error_code") == expected_code, f"[{scenario} one-shot] expected error_code={expected_code}, got {j_os}"
    assert len(j_os.get("fault_activations", [])) >= 1, f"[{scenario} one-shot] missing fault_activations: {j_os}"


def _run_two_step_and_one_shot(
    cli: str,
    state_file: Path,
    scenario: str,
    uri: str,
    command: str,
    extra_args: list[str],
    check_fn,
    timeout_ms: str | None = None,
    replies: bool = True,
) -> None:
    # Two-step mode
    state_file.unlink(missing_ok=True)
    inj_args = ["--json", "--fault-state", str(state_file), "fault", "inject", scenario] + extra_args
    r_inj = run_cli(cli, inj_args)
    assert r_inj.returncode == 0, f"[{scenario} 2-step inject] rc={r_inj.returncode} out={r_inj.stdout} err={r_inj.stderr}"

    op_args = ["--json", "--fault-state", str(state_file)]
    if timeout_ms:
        op_args += ["--timeout", timeout_ms]
    op_args += ["send", uri, command]
    r_op = run_cli(cli, op_args)
    assert_no_not_implemented(r_op, f"{scenario} 2-step")
    assert r_op.returncode == (0 if replies else 1), f"[{scenario} 2-step op] rc={r_op.returncode} out={r_op.stdout} err={r_op.stderr}"
    j_op = json.loads(r_op.stdout)
    assert j_op["ok"] is replies, j_op
    assert replies or j_op["error_code"] == "TIMEOUT", j_op
    check_fn(j_op, f"{scenario} 2-step")

    r_clr = run_cli(cli, ["--json", "--fault-state", str(state_file), "fault", "clear"])
    assert r_clr.returncode == 0 and json.loads(r_clr.stdout)["active_rules"] == 0

    # One-shot mode
    os_args = ["--json"]
    if timeout_ms:
        os_args += ["--timeout", timeout_ms]
    os_args += ["fault", "inject", scenario, "--uri", uri, "--command", command] + extra_args
    r_os = run_cli(cli, os_args)
    assert_no_not_implemented(r_os, f"{scenario} one-shot")
    assert r_os.returncode == 0, f"[{scenario} one-shot] rc={r_os.returncode} out={r_os.stdout} err={r_os.stderr}"
    j_os = json.loads(r_os.stdout)
    assert j_os["ok"] is True and j_os["operation_ok"] is True, j_os
    check_fn(j_os, f"{scenario} one-shot")


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: test_cli_fault.py <pl-cli> <repo-root>", file=sys.stderr)
        return 2
    cli = sys.argv[1]
    repo_root = Path(sys.argv[2]).resolve()
    schema_path = repo_root / "schemas" / "fault-scenario.schema.json"
    schema_disk = json.loads(schema_path.read_text(encoding="utf-8"))
    expected_scenarios = schema_disk["x-scenarios"]
    assert len(expected_scenarios) == 23, f"Expected 23 scenarios in schema, got {len(expected_scenarios)}"

    # 1. fault schema equals schemas/fault-scenario.schema.json
    r_sch = run_cli(cli, ["--json", "fault", "schema"], cwd=str(repo_root))
    assert r_sch.returncode == 0, f"fault schema rc={r_sch.returncode} err={r_sch.stderr}"
    assert_no_not_implemented(r_sch, "fault schema")
    schema_cli = json.loads(r_sch.stdout)
    assert schema_cli == schema_disk, "pl-cli fault schema does not match schemas/fault-scenario.schema.json"

    # 2. fault list contains exact same 23 scenarios
    r_lst = run_cli(cli, ["--json", "fault", "list"], cwd=str(repo_root))
    assert r_lst.returncode == 0
    assert_no_not_implemented(r_lst, "fault list")
    j_lst = json.loads(r_lst.stdout)
    listed_names = {s["scenario"] for s in j_lst["scenarios"]}
    assert listed_names == set(expected_scenarios.keys()), f"Scenario mismatch: {listed_names ^ set(expected_scenarios.keys())}"

    # 3. Baseline replies (no faults)
    tcp_uri = "sim-tcp:192.0.2.10:9100"
    serial_uri = "sim-serial:COM1"
    usb_uri = "sim-usb:usbprint:ref-lp1"
    par_uri = "sim-parallel:LPT1"
    ble_uri = "sim-ble:02:50:4C:00:00:01"
    wifi_uri = "sim-wifi:wlan0"

    r_base_tcp = run_cli(cli, ["--json", "send", tcp_uri, "@ID?"])
    assert r_base_tcp.returncode == 0
    base_tcp = json.loads(r_base_tcp.stdout)["reply"]
    assert "PL-REF-LP1" in base_tcp and len(base_tcp) > 12, f"unexpected tcp baseline: {base_tcp!r}"

    r_base_ser = run_cli(cli, ["--json", "send", serial_uri, "@ID?"])
    assert r_base_ser.returncode == 0
    assert "PL-REF-LP1" in json.loads(r_base_ser.stdout)["reply"]

    r_base_usb = run_cli(cli, ["--json", "send", usb_uri, "@ID?"])
    assert r_base_usb.returncode == 0
    assert "PL-REF-LP1" in json.loads(r_base_usb.stdout)["reply"]

    r_base_par = run_cli(cli, ["--json", "send", par_uri, "@ID?"])
    assert r_base_par.returncode == 0

    r_base_ble = run_cli(cli, ["--json", "provision", ble_uri, "status"])
    assert r_base_ble.returncode == 0, r_base_ble.stdout

    r_base_wifi = run_cli(cli, ["--json", "provision", wifi_uri, "associate", "LabTestNet-5G"])
    assert r_base_wifi.returncode == 0, r_base_wifi.stdout

    verified: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="pl_cli_fault_") as td:
        tmp = Path(td)
        state_file = tmp / "fault_state.json"

        # Error scenarios (15 total)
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
            _check_error_scenario(cli, state_file, sc, uri, code, is_mgmt, cmd, aarg, tr)
            verified.add(sc)

        # Reply-modifying / delayed / chunked scenarios (8 total)
        def check_byte_corruption(j: dict, label: str) -> None:
            rep = j["reply"]
            assert rep != base_tcp, f"[{label}] reply unchanged"
            assert len(rep) == len(base_tcp), f"[{label}] length changed: {rep!r} vs {base_tcp!r}"
            assert rep[0] == chr(ord(base_tcp[0]) ^ 1), f"[{label}] expected bit-0 flip on byte 0: {rep!r}"
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(cli, state_file, "byte_corruption", tcp_uri, "@ID?", ["--target-transport", "tcp"], check_byte_corruption)
        verified.add("byte_corruption")

        def check_truncated(j: dict, label: str) -> None:
            rep = j["reply"]
            assert len(rep) == 8 and len(rep) < len(base_tcp), f"[{label}] expected len 8, got {rep!r}"
            assert base_tcp.startswith(rep), f"[{label}] not prefix of baseline: {rep!r}"
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(
            cli, state_file, "truncated_reply", tcp_uri, "@ID?",
            ["--target-transport", "tcp", "--limit-bytes", "8"], check_truncated,
        )
        verified.add("truncated_reply")

        def check_no_reply(j: dict, label: str) -> None:
            assert j["reply"] == "", f"[{label}] expected empty reply, got {j['reply']!r}"
            assert j["termination"] == "no_reply", f"[{label}] expected termination=no_reply, got {j}"
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(
            cli, state_file, "accept_never_reply", tcp_uri, "@ID?",
            ["--target-transport", "tcp"], check_no_reply, timeout_ms="400", replies=False,
        )
        verified.add("accept_never_reply")

        def check_malformed(j: dict, label: str) -> None:
            assert j["reply"] == "MALFORMED_FRAME:BAD_CRC", f"[{label}] unexpected reply: {j['reply']!r}"
            assert j["reply"] != base_tcp
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(
            cli, state_file, "malformed_frame", tcp_uri, "@ID?",
            ["--target-transport", "tcp"], check_malformed,
        )
        verified.add("malformed_frame")

        def check_delayed(j: dict, label: str) -> None:
            assert j["reply"] == base_tcp, f"[{label}] reply changed: {j['reply']!r}"
            assert j["elapsed_ms"] >= 80, f"[{label}] expected >=80ms delay, got {j['elapsed_ms']}ms"
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(
            cli, state_file, "delayed_completion", tcp_uri, "@ID?",
            ["--target-transport", "tcp", "--delay-ms", "120"], check_delayed,
        )
        # Also verify exceeding deadline returns TIMEOUT
        state_file.unlink(missing_ok=True)
        assert run_cli(cli, ["--json", "--fault-state", str(state_file), "fault", "inject", "delayed_completion", "--target-transport", "tcp", "--delay-ms", "300"]).returncode == 0
        r_d_to = run_cli(cli, ["--json", "--fault-state", str(state_file), "--timeout", "80", "send", tcp_uri, "@ID?"])
        assert r_d_to.returncode == 1 and json.loads(r_d_to.stdout).get("error_code") == "TIMEOUT", r_d_to.stdout
        verified.add("delayed_completion")

        def check_packet_loss(j: dict, label: str) -> None:
            assert j["reply"] == base_tcp, f"[{label}] TCP packet loss must preserve app bytes: {j['reply']!r}"
            assert j["elapsed_ms"] >= 80, f"[{label}] expected >=80ms retransmit delay, got {j['elapsed_ms']}ms"
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(
            cli, state_file, "packet_loss", tcp_uri, "@ID?",
            ["--target-transport", "tcp", "--delay-ms", "120"], check_packet_loss,
        )
        verified.add("packet_loss")

        def check_partial_read(j: dict, label: str) -> None:
            assert j["reply"] == base_tcp, f"[{label}] partial_read must reassemble intact reply: {j['reply']!r}"
            assert len(j.get("fault_activations", [])) >= 2, f"[{label}] expected >=2 partial_read activations, got {j}"

        _run_two_step_and_one_shot(
            cli, state_file, "partial_read", tcp_uri, "@ID?",
            ["--target-transport", "tcp", "--limit-bytes", "4"], check_partial_read,
        )
        verified.add("partial_read")

        def check_partial_write(j: dict, label: str) -> None:
            assert j["reply"] == base_tcp, f"[{label}] partial_write must complete command intact: {j['reply']!r}"
            assert len(j.get("fault_activations", [])) >= 1, f"[{label}] missing activation"

        _run_two_step_and_one_shot(
            cli, state_file, "partial_write", tcp_uri, "@ID?",
            ["--target-transport", "tcp", "--limit-bytes", "2"], check_partial_write,
        )
        verified.add("partial_write")

        assert verified == set(expected_scenarios.keys()), f"Unverified scenarios: {set(expected_scenarios.keys()) - verified}"

        # 4. --fault-file valid & invalid + unknown scenario + physical URI refusal
        good_ff = tmp / "good_fault.json"
        good_ff.write_text(json.dumps({"scenario": "truncated_reply", "target_transport": "tcp", "limit_bytes": 6}), encoding="utf-8")
        r_ff = run_cli(cli, ["--json", "fault", "inject", "--fault-file", str(good_ff), "--uri", tcp_uri, "--command", "@ID?"])
        assert r_ff.returncode == 0
        j_ff = json.loads(r_ff.stdout)
        assert j_ff["operation_ok"] is True and len(j_ff["reply"]) == 6 and base_tcp.startswith(j_ff["reply"]), j_ff

        bad_ff = tmp / "bad_fault.json"
        bad_ff.write_text(json.dumps({"scenario": "not_a_real_fault", "extra_key": 1}), encoding="utf-8")
        assert run_cli(cli, ["--json", "fault", "inject", "--fault-file", str(bad_ff)]).returncode == 2
        assert run_cli(cli, ["--json", "fault", "inject", "no_such_scenario"]).returncode == 2
        assert run_cli(cli, ["--json", "fault", "inject", "byte_corruption", "--uri", "tcp:127.0.0.1:9100", "--command", "@ID?"]).returncode == 2
        assert run_cli(cli, ["--json", "fault", "inject", "byte_corruption", "--uri", "serial:COM3", "--command", "@ID?"]).returncode == 2

        # 5. virtual CRUD + physical URI refusal
        vstate = tmp / "virtual_state.json"
        assert run_cli(cli, ["--json", "virtual", "create", "tcp:127.0.0.1:9100", "--virtual-state", str(vstate)]).returncode == 2
        r_vl0 = run_cli(cli, ["--json", "virtual", "list", "--virtual-state", str(vstate)])
        assert r_vl0.returncode == 0 and len(json.loads(r_vl0.stdout)["devices"]) >= 1
        assert_no_not_implemented(r_vl0, "virtual list")

        r_vc = run_cli(cli, ["--json", "virtual", "create", "sim-tcp:192.0.2.55:9100", "--name", "bench-lp", "--virtual-state", str(vstate)])
        assert r_vc.returncode == 0, r_vc.stdout
        r_vl1 = run_cli(cli, ["--json", "virtual", "list", "--virtual-state", str(vstate)])
        assert r_vl1.returncode == 0 and any(d["name"] == "bench-lp" for d in json.loads(r_vl1.stdout)["custom_devices"])

        r_vr = run_cli(cli, ["--json", "virtual", "remove", "bench-lp", "--virtual-state", str(vstate)])
        assert r_vr.returncode == 0, r_vr.stdout
        r_vl2 = run_cli(cli, ["--json", "virtual", "list", "--virtual-state", str(vstate)])
        assert r_vl2.returncode == 0 and not json.loads(r_vl2.stdout)["custom_devices"]

    # 6. Confirm zero help-listed commands answer "not implemented"
    r_help = run_cli(cli, ["--help"])
    assert r_help.returncode == 0
    for sub in ("list", "discover", "inspect", "connect", "send", "receive", "monitor", "download",
                "provision", "simulate", "virtual", "fault", "scenario", "record", "replay",
                "benchmark", "verify", "doctor"):
        r_cmd = run_cli(cli, ["--json", sub])
        assert_no_not_implemented(r_cmd, f"subcommand {sub}")

    # 7. Named virtual devices (create/inspect/connect/send/record/replay/fault/remove by name)
    virt_script = Path(__file__).resolve().parent / "test_cli_virtual.py"
    r_virt = subprocess.run(
        [sys.executable, str(virt_script), cli],
        text=True,
        capture_output=True,
        timeout=60,
    )
    if r_virt.stdout:
        print(r_virt.stdout.rstrip())
    assert r_virt.returncode == 0 and "CLI_NAMED_VIRTUAL_DEVICES_OK" in r_virt.stdout, (
        f"test_cli_virtual.py failed rc={r_virt.returncode}\nSTDOUT: {r_virt.stdout}\nSTDERR: {r_virt.stderr}"
    )

    print(f"CLI_FAULT_INJECTION_ALL_{len(verified)}_SCENARIOS_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
