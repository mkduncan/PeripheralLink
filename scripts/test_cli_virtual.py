#!/usr/bin/env python3
"""
Verify named virtual devices in `pl-cli`:
  - `virtual create` names a simulated device with per-device settings
  - `inspect`, `connect`, `send`, `record`, `replay`, `fault list/inject/clear`
    all accept that name directly
  - Two created printers with different settings answer differently by name
  - Per-device state persists across invocations
  - A fault attached to one named device affects only that device
  - A removed device is reported as not found (exit 1, error_code=NOT_FOUND)
  - Works with default `.pl-virtual-devices.json`, `PL_VIRTUAL_STATE`, and `--virtual-state`

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(cli: str, args: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env is not None:
        merged_env.update(env)
    return subprocess.run(
        [cli] + args,
        cwd=str(cwd),
        env=merged_env,
        text=True,
        capture_output=True,
        timeout=30,
    )


def assert_not_found(proc: subprocess.CompletedProcess[str], label: str, require_msg: bool = True) -> None:
    assert proc.returncode == 1, f"[{label}] expected exit 1, got {proc.returncode}: {proc.stdout} {proc.stderr}"
    j = json.loads(proc.stdout)
    assert j.get("ok") is False, f"[{label}] expected ok=false: {j}"
    assert j.get("error_code") == "NOT_FOUND", f"[{label}] expected error_code=NOT_FOUND: {j}"
    if require_msg:
        assert "not found" in j.get("error", "").lower(), f"[{label}] expected 'not found' in error: {j}"


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_cli_virtual.py <pl-cli>", file=sys.stderr)
        return 2
    cli = str(Path(sys.argv[1]).resolve())

    with tempfile.TemporaryDirectory(prefix="pl_cli_virt_") as td:
        tmp = Path(td)
        # Ensure PL_VIRTUAL_STATE is unset so default .pl-virtual-devices.json is exercised.
        base_env = {k: v for k, v in os.environ.items() if k != "PL_VIRTUAL_STATE"}

        def run_default(args: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run([cli] + args, cwd=str(tmp), env=base_env, text=True, capture_output=True, timeout=30)

        # 1. Create two printers with different settings using default state path
        r_a = run_default([
            "--json", "virtual", "create", "sim-tcp:192.0.2.10:9100",
            "--name", "printer-a", "--serial", "PL-A001", "--set", "media.darkness=28",
        ])
        assert r_a.returncode == 0, f"create printer-a failed: {r_a.returncode} {r_a.stdout} {r_a.stderr}"
        ja = json.loads(r_a.stdout)
        assert ja["ok"] is True and ja["name"] == "printer-a" and ja["printer_state"]["serial_number"] == "PL-A001", ja

        r_b = run_default([
            "--json", "virtual", "create", "sim-tcp:192.0.2.20:9100",
            "--name", "printer-b", "--serial", "PL-B002", "--set", "media.darkness=12", "--paper-out",
        ])
        assert r_b.returncode == 0, f"create printer-b failed: {r_b.returncode} {r_b.stdout} {r_b.stderr}"
        jb = json.loads(r_b.stdout)
        assert jb["ok"] is True and jb["name"] == "printer-b" and jb["printer_state"]["paper_out"] is True, jb

        # Reject duplicate name, invalid name containing ':', and physical URI
        assert run_default(["--json", "virtual", "create", "sim-tcp:192.0.2.30:9100", "--name", "printer-a"]).returncode == 2
        assert run_default(["--json", "virtual", "create", "sim-tcp:192.0.2.30:9100", "--name", "bad:name"]).returncode == 2
        assert run_default(["--json", "virtual", "create", "tcp:127.0.0.1:9100", "--name", "phys"]).returncode == 2

        # 2. virtual list shows both custom devices
        r_ls = run_default(["--json", "virtual", "list"])
        assert r_ls.returncode == 0, r_ls.stdout
        names = {d["name"] for d in json.loads(r_ls.stdout)["custom_devices"]}
        assert {"printer-a", "printer-b"}.issubset(names), names

        # 3. inspect and connect by name
        r_insp = run_default(["--json", "inspect", "printer-a"])
        assert r_insp.returncode == 0, r_insp.stdout
        j_insp = json.loads(r_insp.stdout)
        assert j_insp["device"] == "printer-a" and j_insp["printer_state"]["serial_number"] == "PL-A001", j_insp

        for dev_name in ("printer-a", "printer-b"):
            r_conn = run_default(["--json", "connect", dev_name])
            assert r_conn.returncode == 0, f"connect {dev_name}: {r_conn.stdout} {r_conn.stderr}"
            jc = json.loads(r_conn.stdout)
            assert jc["ok"] is True and jc.get("device") == dev_name, jc

        # 4. Two printers answer differently by name
        id_a = json.loads(run_default(["--json", "send", "printer-a", "@ID?"]).stdout)
        id_b = json.loads(run_default(["--json", "send", "printer-b", "@ID?"]).stdout)
        assert id_a["ok"] is True and "SN=PL-A001" in id_a["reply"] and id_a["device"] == "printer-a", id_a
        assert id_b["ok"] is True and "SN=PL-B002" in id_b["reply"] and id_b["device"] == "printer-b", id_b
        assert id_a["reply"] != id_b["reply"], (id_a, id_b)

        # 5. Configured settings differ by name
        dk_a = json.loads(run_default(["--json", "send", "printer-a", "@GET media.darkness"]).stdout)
        dk_b = json.loads(run_default(["--json", "send", "printer-b", "@GET media.darkness"]).stdout)
        assert dk_a["reply"] == "media.darkness=28", dk_a
        assert dk_b["reply"] == "media.darkness=12", dk_b

        # 6. Status differs by name
        st_a = json.loads(run_default(["--json", "send", "printer-a", "@STAT?"]).stdout)
        st_b = json.loads(run_default(["--json", "send", "printer-b", "@STAT?"]).stdout)
        assert "STATE=READY" in st_a["reply"] and "PAPER=OK" in st_a["reply"], st_a
        assert "STATE=FAULT" in st_b["reply"] and "PAPER=OUT" in st_b["reply"], st_b

        # 7. State persists on printer-a without affecting printer-b
        r_set = run_default(["--json", "send", "printer-a", "@SET media.darkness=30"])
        assert r_set.returncode == 0, r_set.stdout
        dk_a2 = json.loads(run_default(["--json", "send", "printer-a", "@GET media.darkness"]).stdout)
        dk_b2 = json.loads(run_default(["--json", "send", "printer-b", "@GET media.darkness"]).stdout)
        assert dk_a2["reply"] == "media.darkness=30", dk_a2
        assert dk_b2["reply"] == "media.darkness=12", dk_b2

        # 8. record and replay by name
        rec_a = tmp / "rec_a.jsonl"
        r_rec = run_default(["--json", "record", str(rec_a), "printer-a"])
        assert r_rec.returncode == 0, f"record printer-a: {r_rec.stdout} {r_rec.stderr}"
        j_rec = json.loads(r_rec.stdout)
        assert j_rec["ok"] is True and j_rec.get("device") == "printer-a", j_rec

        r_rep_auto = run_default(["--json", "replay", str(rec_a)])
        assert r_rep_auto.returncode == 0, f"replay auto: {r_rep_auto.stdout} {r_rep_auto.stderr}"
        j_ra = json.loads(r_rep_auto.stdout)
        assert j_ra["ok"] is True and j_ra["byte_exact"] is True and j_ra.get("device") == "printer-a", j_ra

        r_rep_a = run_default(["--json", "replay", str(rec_a), "printer-a"])
        assert r_rep_a.returncode == 0 and json.loads(r_rep_a.stdout)["byte_exact"] is True, r_rep_a.stdout

        r_rep_b = run_default(["--json", "replay", str(rec_a), "printer-b"])
        assert r_rep_b.returncode == 3, f"expected mismatch exit 3 replaying printer-a on printer-b: {r_rep_b.stdout}"
        j_rb = json.loads(r_rep_b.stdout)
        assert j_rb["ok"] is False and j_rb["byte_exact"] is False and j_rb["mismatch_exchange"] == 1, j_rb

        # 9. Fault attached to printer-a via --device affects ONLY printer-a
        r_fi = run_default([
            "--json", "fault", "inject", "truncated_reply",
            "--device", "printer-a", "--limit-bytes", "8",
        ])
        assert r_fi.returncode == 0, f"fault inject --device: {r_fi.stdout} {r_fi.stderr}"
        j_fi = json.loads(r_fi.stdout)
        assert j_fi["ok"] is True and j_fi.get("device") == "printer-a" and j_fi["active_rules"] == 1, j_fi

        r_sa_f = run_default(["--json", "send", "printer-a", "@ID?"])
        assert r_sa_f.returncode == 0, r_sa_f.stdout
        j_sa_f = json.loads(r_sa_f.stdout)
        assert len(j_sa_f["reply"]) == 8 and j_sa_f["reply"] == "PL-REF-L", j_sa_f
        assert len(j_sa_f.get("fault_activations", [])) >= 1, j_sa_f

        r_sb_ok = run_default(["--json", "send", "printer-b", "@ID?"])
        assert r_sb_ok.returncode == 0, r_sb_ok.stdout
        j_sb_ok = json.loads(r_sb_ok.stdout)
        assert "SN=PL-B002" in j_sb_ok["reply"] and j_sb_ok.get("fault_activations") == [], j_sb_ok

        r_fl = run_default(["--json", "fault", "list", "printer-a"])
        assert r_fl.returncode == 0 and len(json.loads(r_fl.stdout)["active_rules"]) == 1, r_fl.stdout

        r_fc = run_default(["--json", "fault", "clear", "printer-a"])
        assert r_fc.returncode == 0 and json.loads(r_fc.stdout)["active_rules"] == 0, r_fc.stdout

        r_sa_ok = run_default(["--json", "send", "printer-a", "@ID?"])
        assert r_sa_ok.returncode == 0 and "SN=PL-A001" in json.loads(r_sa_ok.stdout)["reply"], r_sa_ok.stdout

        # Fault attached positionally: `fault inject device_absent printer-a`
        r_fi2 = run_default(["--json", "fault", "inject", "device_absent", "printer-a"])
        assert r_fi2.returncode == 0, f"positional fault inject: {r_fi2.stdout} {r_fi2.stderr}"
        r_ca_f = run_default(["--json", "connect", "printer-a"])
        assert_not_found(r_ca_f, "connect printer-a with device_absent", require_msg=False)
        assert len(json.loads(r_ca_f.stdout).get("fault_activations", [])) >= 1, r_ca_f.stdout

        r_fc2 = run_default(["--json", "fault", "clear", "--device", "printer-a"])
        assert r_fc2.returncode == 0 and json.loads(r_fc2.stdout)["active_rules"] == 0, r_fc2.stdout
        assert run_default(["--json", "connect", "printer-a"]).returncode == 0

        # 10. Remove printer-b: every command by name must report not found (exit 1)
        r_rm = run_default(["--json", "virtual", "remove", "printer-b"])
        assert r_rm.returncode == 0, f"remove printer-b: {r_rm.stdout} {r_rm.stderr}"

        assert_not_found(run_default(["--json", "inspect", "printer-b"]), "inspect removed")
        assert_not_found(run_default(["--json", "connect", "printer-b"]), "connect removed")
        assert_not_found(run_default(["--json", "send", "printer-b", "@ID?"]), "send removed")
        assert_not_found(run_default(["--json", "record", str(tmp / "rec_b.jsonl"), "printer-b"]), "record removed")
        assert_not_found(run_default(["--json", "fault", "inject", "byte_corruption", "--device", "printer-b"]), "fault --device removed")
        assert_not_found(run_default(["--json", "fault", "inject", "byte_corruption", "printer-b"]), "fault positional removed")
        assert_not_found(run_default(["--json", "virtual", "remove", "printer-b"]), "remove twice")

        # printer-a remains unaffected
        r_a_still = run_default(["--json", "send", "printer-a", "@ID?"])
        assert r_a_still.returncode == 0 and "SN=PL-A001" in json.loads(r_a_still.stdout)["reply"], r_a_still.stdout

        # 11. Explicit --virtual-state and PL_VIRTUAL_STATE env var both work
        custom_state = tmp / "custom_devices.json"
        r_env_c = run_cli(
            cli,
            ["--json", "virtual", "create", "sim-serial:COM9", "--name", "env-ser", "--serial", "PL-ENV9"],
            cwd=tmp,
            env={"PL_VIRTUAL_STATE": str(custom_state)},
        )
        assert r_env_c.returncode == 0, f"env create failed: {r_env_c.stdout} {r_env_c.stderr}"
        r_env_s = run_cli(
            cli,
            ["--json", "send", "env-ser", "@ID?"],
            cwd=tmp,
            env={"PL_VIRTUAL_STATE": str(custom_state)},
        )
        assert r_env_s.returncode == 0 and "SN=PL-ENV9" in json.loads(r_env_s.stdout)["reply"], r_env_s.stdout

        r_flag_s = run_default(["--json", "--virtual-state", str(custom_state), "send", "env-ser", "@ID?"])
        assert r_flag_s.returncode == 0 and "SN=PL-ENV9" in json.loads(r_flag_s.stdout)["reply"], r_flag_s.stdout

        # 12. Named-device faults MUST NOT leak into global --fault-state (and vice versa)
        global_fault_state = tmp / "global_faults.json"
        iso_state = tmp / "iso_devices.json"
        assert run_cli(cli, ["--json", "--virtual-state", str(iso_state), "virtual", "create", "sim-tcp:192.0.2.41:9100", "--name", "iso-a", "--serial", "PL-ISOA"], cwd=tmp).returncode == 0
        assert run_cli(cli, ["--json", "--virtual-state", str(iso_state), "virtual", "create", "sim-tcp:192.0.2.42:9100", "--name", "iso-b", "--serial", "PL-ISOB"], cwd=tmp).returncode == 0
        assert run_cli(cli, ["--json", "--virtual-state", str(iso_state), "fault", "inject", "truncated_reply", "--device", "iso-a", "--limit-bytes", "6"], cwd=tmp).returncode == 0
        r_ia = run_cli(cli, ["--json", "--virtual-state", str(iso_state), "--fault-state", str(global_fault_state), "send", "iso-a", "@ID?"], cwd=tmp)
        assert r_ia.returncode == 0, r_ia.stdout
        j_ia = json.loads(r_ia.stdout)
        assert len(j_ia["reply"]) == 6, j_ia
        r_ib = run_cli(cli, ["--json", "--virtual-state", str(iso_state), "--fault-state", str(global_fault_state), "send", "iso-b", "@ID?"], cwd=tmp)
        assert r_ib.returncode == 0, r_ib.stdout
        j_ib = json.loads(r_ib.stdout)
        assert "SN=PL-ISOB" in j_ib["reply"] and j_ib.get("fault_activations") == [], j_ib
        if global_fault_state.exists():
            gf_disk = json.loads(global_fault_state.read_text(encoding="utf-8"))
            assert gf_disk.get("rules", []) == [], f"Named fault leaked into global fault-state: {gf_disk}"

        # 13. Concurrent updates to different named devices MUST NOT overwrite each other
        assert run_cli(cli, ["--json", "--virtual-state", str(iso_state), "fault", "clear", "--device", "iso-a"], cwd=tmp).returncode == 0
        assert run_cli(cli, ["--json", "--virtual-state", str(iso_state), "fault", "inject", "delayed_completion", "--device", "iso-a", "--delay-ms", "800"], cwd=tmp).returncode == 0
        p_slow = subprocess.Popen(
            [cli, "--json", "--virtual-state", str(iso_state), "--timeout", "3000", "send", "iso-a", "@ID?"],
            cwd=str(tmp), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        import time
        time.sleep(0.15)
        r_fast = run_cli(cli, ["--json", "--virtual-state", str(iso_state), "send", "iso-b", "@SET media.darkness=30"], cwd=tmp)
        assert r_fast.returncode == 0, r_fast.stdout
        out_slow, err_slow = p_slow.communicate(timeout=10)
        assert p_slow.returncode == 0, f"slow iso-a failed: {out_slow} {err_slow}"
        r_check_b = run_cli(cli, ["--json", "--virtual-state", str(iso_state), "send", "iso-b", "@GET media.darkness"], cwd=tmp)
        assert r_check_b.returncode == 0 and json.loads(r_check_b.stdout)["reply"] == "media.darkness=30", r_check_b.stdout

    print("CLI_NAMED_VIRTUAL_DEVICES_OK printers=2 removed_not_found=true fault_attached_isolated=true global_fault_isolated=true concurrent_update_safe=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
