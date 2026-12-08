#!/usr/bin/env python3
"""
End-to-end verification of `pl-mcp-server`:
- JSON-RPC 2.0 initialize & tools/list
- Virtual device command succeeds and wraps output with untrusted-data boundary
- Physical device write REJECTED by default without --allow-physical-writes
- Multi-interface scenario tool succeeds (10/10 interfaces)
- Audit log written with security decision records
- Tool quota enforcement triggers cleanly
"""
import json
import os
import subprocess
import sys
import tempfile

def main():
    mcp_exe = sys.argv[1]
    audit_path = os.path.join(tempfile.gettempdir(), "pl_mcp_audit_test.jsonl")
    if os.path.exists(audit_path):
        os.remove(audit_path)

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "sim-tcp:192.0.2.10:9100", "command": "@ID?", "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "serial:COM3@115200,8N1,none", "command": "@ID?", "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "tcp:127.0.0.1:631", "command": "@ID?", "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "sim-tcp:192.0.2.10:9100", "command": "A" * 600, "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "pl_run_scenario", "arguments": {}
        }},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
            "name": "pl_list_providers", "arguments": {}
        }},
    ]
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run([mcp_exe, "--quota", "5", "--audit-log", audit_path],
                          input=stdin_payload, text=True, capture_output=True, timeout=15)
    assert proc.returncode == 0, f"MCP exit={proc.returncode} stderr={proc.stderr}"
    lines = [json.loads(l) for l in proc.stdout.strip().splitlines() if l.strip()]
    assert len(lines) == 8, f"Expected 8 responses, got {len(lines)}"

    # 1. initialize
    assert lines[0]["result"]["serverInfo"]["name"] == "peripherallink-mcp"
    # 2. tools/list
    assert len(lines[1]["result"]["tools"]) >= 5
    # 3. virtual send succeeds with untrusted-data wrapper
    r3 = json.loads(lines[2]["result"]["content"][0]["text"])
    assert not lines[2]["result"]["isError"]
    assert "PL-REF-LP1" in r3["untrusted_device_output"]
    assert "UNTRUSTED_DEVICE_DATA" in r3["trust_boundary"]
    # 4. physical send BLOCKED by default policy!
    assert lines[3]["result"]["isError"] is True
    assert "Physical device write blocked" in lines[3]["result"]["content"][0]["text"]
    # 41. localhost tcp:127.0.0.1:631 ALSO BLOCKED by default policy!
    assert lines[4]["result"]["isError"] is True
    assert "Physical device write blocked" in lines[4]["result"]["content"][0]["text"]
    # 42. oversized >512-byte command rejected by inputSchema!
    assert lines[5]["result"]["isError"] is True
    assert "Schema validation failed" in lines[5]["result"]["content"][0]["text"]
    # 5. scenario succeeds 10/10
    r5 = json.loads(lines[6]["result"]["content"][0]["text"])
    assert r5["passed"] == 10 and r5["failed"] == 0 and r5["skipped"] == 0
    # 6. 6th tool call blocked by quota=5!
    assert "error" in lines[7] and lines[7]["error"]["code"] == -32001

    # Verify audit log recorded DENIED_PHYSICAL_POLICY and DENIED_QUOTA
    with open(audit_path, "r", encoding="utf-8") as f:
        audit_text = f.read()
    assert "DENIED_PHYSICAL_POLICY" in audit_text
    assert "DENIED_QUOTA" in audit_text
    os.remove(audit_path)

    print("MCP_SERVER_VERIFICATION_PASSED (initialize, tools/list, virtual send + untrusted fence, physical block, 10/10 scenario, quota, audit log)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
