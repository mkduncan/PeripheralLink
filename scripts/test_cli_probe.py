#!/usr/bin/env python3
"""
Verify `pl-cli discover --probe <cidr>` bounded active TCP probing:
1. Succeeds on loopback (`127.0.0.1/32`) against a live ephemeral listener.
2. Rejects public CIDRs, subnets wider than /24, host caps > 254, and missing arguments.
"""
import json
import socket
import subprocess
import sys


def main() -> int:
    cli_exe = sys.argv[1]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    try:
        res = subprocess.run(
            [
                cli_exe, "--json", "discover",
                "--probe", "127.0.0.1/32",
                "--probe-port", str(port),
                "--probe-max-hosts", "1",
                "--probe-timeout", "500",
            ],
            text=True, capture_output=True, timeout=15
        )
        assert res.returncode == 0, f"Expected exit 0, got {res.returncode}: {res.stdout} {res.stderr}"
        payload = json.loads(res.stdout)
        assert payload["ok"] is True
        assert payload["active_probe_cidr"] == "127.0.0.1/32"
        assert payload["active_probe_port"] == port
        assert payload["probed_count"] == 1, f"Expected 1 probed host, got {payload}"
        expected_topo = f"tcp-probe:127.0.0.1:{port}"
        assert any(d.get("topology_key") == expected_topo for d in payload["devices"]), (
            f"Missing {expected_topo} in {payload['devices']}"
        )

        # Drain accepted connection cleanly if queued
        srv.settimeout(0.1)
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass

        # Negative security/bounds checks (public CIDR, >/24 subnet, >254 hosts, missing arg)
        bad_cases = [
            ["--json", "discover", "--probe", "8.8.8.8/32"],
            ["--json", "discover", "--probe", "192.0.2.0/23"],
            ["--json", "discover", "--probe", "127.0.0.1/32", "--probe-max-hosts", "255"],
            ["--json", "discover", "--probe"],
        ]
        for args in bad_cases:
            bad = subprocess.run([cli_exe] + args, text=True, capture_output=True, timeout=10)
            assert bad.returncode == 2, f"Expected exit 2 for {args}, got {bad.returncode}: {bad.stdout}"
            bjson = json.loads(bad.stdout)
            assert bjson["ok"] is False, f"Expected ok=false for {args}: {bjson}"

        print(f"CLI_ACTIVE_PROBE_LOOPBACK_PASSED (port={port}, negative_bounds=4)")
        return 0
    finally:
        srv.close()


if __name__ == "__main__":
    sys.exit(main())
