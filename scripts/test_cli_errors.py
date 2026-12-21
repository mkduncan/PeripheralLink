#!/usr/bin/env python3
"""
Exercise pl-cli subcommands and error paths across argument parsing,
startup failures, device commands, provisioning, and record/replay validation.
"""
import hashlib
import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(cli_exe, args):
    return subprocess.run(
        [cli_exe] + args,
        text=True,
        capture_output=True,
        timeout=20,
    )


def write_signed_jsonl(path: Path, header: dict, entries: list):
    body_lines = [json.dumps(header, separators=(",", ":"))]
    ph = hashlib.sha256()
    for e in entries:
        body_lines.append(json.dumps(e, separators=(",", ":")))
        payload = bytes.fromhex(e["payload_hex"])
        ph.update(struct.pack(">BI", int(e["direction"]), len(payload)))
        ph.update(payload)
    body = "".join(line + "\n" for line in body_lines).encode("utf-8")
    footer = {
        "record_type": "pl_session_footer",
        "entry_count": len(entries),
        "entries_sha256": hashlib.sha256(body).hexdigest(),
        "payload_sha256": ph.hexdigest(),
    }
    path.write_bytes(body + (json.dumps(footer, separators=(",", ":")) + "\n").encode("utf-8"))


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: test_cli_errors.py <path-to-pl-cli> <repo-root>", file=sys.stderr)
        return 2
    cli_exe = sys.argv[1]
    repo_root = Path(sys.argv[2])

    # Help and usage paths
    for args in ([], ["--help"], ["-h"], ["help"]):
        r = run_cli(cli_exe, args)
        assert r.returncode == 0, f"expected 0 for {args}, got {r.returncode}"

    # Unknown subcommand and parse errors (exit 2)
    parse_bad = [
        ["bogus"],
        ["--profile"],
        ["--profile-file"],
        ["--plugin"],
        ["--commands"],
        ["--peer"],
        ["--timeout"],
        ["--timeout", "abc"],
        ["--probe"],
        ["--probe-port", "0"],
        ["--probe-port", "70000"],
        ["--probe-max-hosts", "abc"],
        ["--probe-timeout", "abc"],
    ]
    for args in parse_bad:
        r = run_cli(cli_exe, ["--json"] + args)
        assert r.returncode == 2, f"expected 2 for {args}, got {r.returncode}: {r.stdout}"

    # Startup failures & valid --profile-file
    r = run_cli(cli_exe, ["--json", "--plugin", "/nonexistent/pl_missing_plugin.so", "list"])
    assert r.returncode == 1, f"expected 1 for missing plugin, got {r.returncode}"
    r = run_cli(cli_exe, ["--json", "--profile-file", "/nonexistent/profile.json", "doctor"])
    assert r.returncode == 2, f"expected 2 for missing profile, got {r.returncode}"
    ref_prof = str(repo_root / "profiles" / "reference-label-printer.json")
    r = run_cli(cli_exe, ["--profile-file", ref_prof, "doctor"])
    assert r.returncode == 0, f"expected 0 for valid profile doctor, got {r.returncode}"

    # list / doctor / discover (human + json)
    for args in (["list"], ["--json", "list"], ["doctor"], ["--json", "doctor"], ["discover"], ["--json", "discover"]):
        r = run_cli(cli_exe, args)
        assert r.returncode == 0, f"expected 0 for {args}, got {r.returncode}: {r.stdout}"
    assert run_cli(cli_exe, ["--json", "discover", "--probe", "8.8.8.8/32"]).returncode == 2

    # inspect
    assert run_cli(cli_exe, ["inspect"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "inspect", "serial"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "inspect", "sim-tcp:192.0.2.10:9100"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "inspect", "bad://"]).returncode == 1

    # connect
    assert run_cli(cli_exe, ["connect"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "connect", "bad://"]).returncode == 1
    assert run_cli(cli_exe, ["--json", "--timeout", "100", "connect", "tcp:127.0.0.1:1"]).returncode == 1
    assert run_cli(cli_exe, ["connect", "sim-tcp:192.0.2.10:9100"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "connect", "sim-tcp:192.0.2.10:9100"]).returncode == 0

    # send
    assert run_cli(cli_exe, ["send", "sim-tcp:192.0.2.10:9100"]).returncode == 2
    assert run_cli(cli_exe, ["send", "sim-tcp:192.0.2.10:9100", "@ID?", "--idempotent"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "send", "sim-tcp:192.0.2.10:9100", "@ID?", "--idempotent"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "send", "sim-tcp:192.0.2.10:9100", "@ID?\n"]).returncode == 1
    assert run_cli(cli_exe, ["--json", "--peer", "127.0.0.1:9999", "send", "sim-tcp:192.0.2.10:9100", "@ID?"]).returncode == 2

    # UDP non-peer send_to refusal: exit 2 with descriptive message, no datagram sent;
    # explicit ?accept_any_peer=1 sends the datagram and the other socket receives it.
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        srv_sock.bind(("127.0.0.1", 0))
        other_sock.bind(("127.0.0.1", 0))
        srv_peer = f"127.0.0.1:{srv_sock.getsockname()[1]}"
        other_peer = f"127.0.0.1:{other_sock.getsockname()[1]}"
        other_sock.settimeout(0.25)

        r_h = run_cli(cli_exe, ["--peer", other_peer, "send", f"udp:{srv_peer}", "PING"])
        assert r_h.returncode == 2, f"expected exit 2 (human) on UDP non-peer send_to, got {r_h.returncode}: {r_h.stdout} {r_h.stderr}"
        assert other_peer in r_h.stdout and srv_peer in r_h.stdout and "accept_any_peer" in r_h.stdout, (
            f"human UDP refusal missing details: {r_h.stdout!r}"
        )

        r_j = run_cli(cli_exe, ["--json", "--peer", other_peer, "send", f"udp:{srv_peer}", "PING"])
        assert r_j.returncode == 2, f"expected exit 2 (json) on UDP non-peer send_to, got {r_j.returncode}: {r_j.stdout} {r_j.stderr}"
        j_err = json.loads(r_j.stdout)
        err_txt = j_err.get("error", "")
        assert j_err.get("ok") is False, j_err
        assert other_peer in err_txt and srv_peer in err_txt and "accept_any_peer" in err_txt, (
            f"json UDP refusal missing details: {j_err}"
        )

        try:
            leaked, _ = other_sock.recvfrom(256)
            raise AssertionError(f"Refused UDP send_to leaked datagram to other socket: {leaked!r}")
        except socket.timeout:
            pass

        r_ok = run_cli(cli_exe, ["--json", "--timeout", "100", "--peer", other_peer, "send", f"udp:{srv_peer}?accept_any_peer=1", "PING"])
        assert r_ok.returncode == 0, f"expected exit 0 with accept_any_peer=1, got {r_ok.returncode}: {r_ok.stdout} {r_ok.stderr}"
        other_sock.settimeout(2.0)
        got, _ = other_sock.recvfrom(256)
        assert got == b"PING", f"expected b'PING' on other socket, got {got!r}"
        print(f"CLI_UDP_REFUSAL_ERROR_PATH_OK srv={srv_peer} other={other_peer}")
    finally:
        srv_sock.close()
        other_sock.close()

    # receive / monitor
    assert run_cli(cli_exe, ["receive", "sim-parallel:LPT1"]).returncode == 4
    assert run_cli(cli_exe, ["--json", "--timeout", "50", "receive", "sim-tcp:192.0.2.10:9100"]).returncode == 1
    assert run_cli(cli_exe, ["--json", "monitor", "sim-tcp:192.0.2.10:9100", "30"]).returncode == 0

    # simulate / benchmark / verify / scenario
    assert run_cli(cli_exe, ["--json", "simulate", "0", "10", "8.8.8.8"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "simulate", "0", "20", "127.0.0.1"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "benchmark", "5"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "verify"]).returncode == 0
    assert run_cli(cli_exe, ["--json", "scenario", "run"]).returncode == 0

    # provision
    assert run_cli(cli_exe, ["provision", "ble:02:50:4C:00:00:01"]).returncode == 2
    assert run_cli(cli_exe, ["--json", "provision", "sim-tcp:192.0.2.10:9100", "status"]).returncode == 1
    for p_args in (
        ["--json", "provision", "ble:02:50:4C:00:00:01", "status"],
        ["--json", "provision", "ble:02:50:4C:00:00:01", "scan"],
        ["--json", "provision", "ble:02:50:4C:00:00:01", "set", "LabTestNet", "Pass1234"],
        ["--json", "provision", "ble:02:50:4C:00:00:01", "forget"],
    ):
        r = run_cli(cli_exe, p_args)
        assert r.returncode == 0, f"provision failed for {p_args}: {r.returncode} {r.stdout}"
        if "scan" in p_args:
            assert "unauthenticated_pairing_warning" in r.stderr, f"missing warning in stderr: {r.stderr}"

    # virtual / fault no-args usage error (exit 2) and list subcommands (exit 0)
    for args in (["virtual"], ["--json", "virtual"], ["fault"], ["--json", "fault"]):
        r = run_cli(cli_exe, args)
        assert r.returncode == 2, f"expected exit 2 for {args}, got {r.returncode}: {r.stdout}"
        assert "not_implemented" not in r.stdout.lower() and "not yet implemented" not in r.stdout.lower()
    for args in (["--json", "virtual", "list"], ["--json", "fault", "list"]):
        r = run_cli(cli_exe, args)
        assert r.returncode == 0, f"expected exit 0 for {args}, got {r.returncode}: {r.stdout}"
        assert "not_implemented" not in r.stdout.lower() and "not yet implemented" not in r.stdout.lower()

    with tempfile.TemporaryDirectory(prefix="pl_cli_err_") as tmpdir:
        tmp = Path(tmpdir)

        # download
        assert run_cli(cli_exe, ["download", "sim-tcp:192.0.2.10:9100"]).returncode == 2
        assert run_cli(cli_exe, ["download", "sim-tcp:192.0.2.10:9100", str(tmp / "missing.bin")]).returncode == 2
        dl_file = tmp / "fw.bin"
        dl_file.write_bytes(b"ABCD" * 32)
        assert run_cli(cli_exe, ["--json", "download", "sim-tcp:192.0.2.10:9100", str(dl_file)]).returncode == 0
        assert run_cli(cli_exe, ["--json", "download", "bad://", str(dl_file)]).returncode == 1

        # record error paths
        assert run_cli(cli_exe, ["record"]).returncode == 2
        assert run_cli(cli_exe, ["--json", "--commands", str(tmp / "no.cmd"), "record", str(tmp / "o.jsonl")]).returncode == 2
        empty_cmd = tmp / "empty.cmd"
        empty_cmd.write_text("\n\n", encoding="utf-8")
        assert run_cli(cli_exe, ["--json", "--commands", str(empty_cmd), "record", str(tmp / "o.jsonl")]).returncode == 2
        assert run_cli(cli_exe, ["--json", "record", str(tmp / "o.jsonl"), "bad://"]).returncode == 1
        assert run_cli(cli_exe, ["--json", "record", str(tmp / "o.jsonl"), "sim-parallel:LPT1"]).returncode == 1

        # replay error paths
        assert run_cli(cli_exe, ["replay"]).returncode == 2
        assert run_cli(cli_exe, ["--json", "replay", str(tmp / "missing.jsonl")]).returncode == 3

        hdr = {
            "record_type": "pl_session_header",
            "format_version": 1,
            "target_uri": "sim-tcp:192.0.2.10:9100",
            "profile_id": "pl-ref-lp1",
            "sim_seed": 42,
            "sdk_version": "0.6.1",
        }
        odd = tmp / "odd.jsonl"
        write_signed_jsonl(odd, hdr, [{
            "seq": 1, "timestamp_ns": 0, "direction": 0, "channel": "tx",
            "correlation_id": "c1", "profile_id": "pl-ref-lp1",
            "uri": "sim-tcp:192.0.2.10:9100", "redacted": False, "payload_hex": "4049443f0d0a",
        }])
        assert run_cli(cli_exe, ["--json", "replay", str(odd)]).returncode == 3

        wrong_dir = tmp / "wrong_dir.jsonl"
        write_signed_jsonl(wrong_dir, hdr, [
            {
                "seq": 1, "timestamp_ns": 0, "direction": 1, "channel": "rx",
                "correlation_id": "c1", "profile_id": "pl-ref-lp1",
                "uri": "sim-tcp:192.0.2.10:9100", "redacted": False, "payload_hex": "4f4b0d0a",
            },
            {
                "seq": 2, "timestamp_ns": 1, "direction": 0, "channel": "tx",
                "correlation_id": "c1", "profile_id": "pl-ref-lp1",
                "uri": "sim-tcp:192.0.2.10:9100", "redacted": False, "payload_hex": "4049443f0d0a",
            },
        ])
        assert run_cli(cli_exe, ["--json", "replay", str(wrong_dir)]).returncode == 3

        valid = tmp / "valid.jsonl"
        assert run_cli(cli_exe, ["--json", "record", str(valid), "sim-tcp:192.0.2.10:9100"]).returncode == 0
        assert run_cli(cli_exe, ["--json", "replay", str(valid), "bad://"]).returncode == 1
        assert run_cli(cli_exe, ["--json", "replay", str(valid), "sim-parallel:LPT1"]).returncode == 1

    print("CLI_ERROR_PATHS_ALL_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
