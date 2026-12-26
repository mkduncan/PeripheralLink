#!/usr/bin/env python3
"""
End-to-end verification of `pl-mcp-server`:
- JSON-RPC 2.0 initialize & tools/list
- Virtual device command succeeds and wraps output with untrusted-data boundary
- Physical device write REJECTED by default without --allow-physical-writes
- Multi-interface scenario tool succeeds (10/10 interfaces)
- Audit log written with security decision records
- Tool quota enforcement triggers cleanly
- A real device that answers after 600 ms is heard, once the operator allows physical writes
"""
import json
import os
import subprocess
import sys
import tempfile

import test_cli_send

def check_late_reply(mcp_exe, audit_path):
    def run(device):
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "pl_send_command", "arguments": {"uri": device.uri, "command": test_cli_send.COMMAND}
        }}
        return subprocess.run([mcp_exe, "--allow-physical-writes", "--audit-log", audit_path],
                              input=json.dumps(call) + "\n", text=True, capture_output=True, timeout=15)

    proc = test_cli_send.first_valid_try("pl_send_command", lambda: test_cli_send.tcp_device(0.6),
                                         test_cli_send.reply_came_too_late(1.5), run)
    assert proc.returncode == 0, f"MCP exit={proc.returncode} stderr={proc.stderr}"
    result = json.loads(proc.stdout)["result"]
    out = json.loads(result["content"][0]["text"])
    assert not result["isError"] and out["untrusted_device_output"] == test_cli_send.REPLY, f"a reply after 600 ms was missed: {result}"
    os.remove(audit_path)

def main():
    mcp_exe = sys.argv[1]
    audit_path = os.path.join(tempfile.gettempdir(), "pl_mcp_audit_test.jsonl")
    if os.path.exists(audit_path):
        os.remove(audit_path)

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/custom_noop", "params": {}},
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
            "arguments": {"uri": "ble:02:50:4C:00:00:01", "command": "@ID?", "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 43, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "sim-tcp:192.0.2.10:9100", "command": "A" * 600, "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 44, "method": "tools/call", "params": {
            "name": "pl_inject_fault",
            "arguments": {"kind": "not_an_integer"}
        }},
        {"jsonrpc": "2.0", "id": 45, "method": "tools/call", "params": {
            "name": "pl_discover_devices", "arguments": {}
        }},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "pl_run_scenario", "arguments": {}
        }},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
            "name": "pl_list_providers", "arguments": {}
        }},
    ]
    oversized_line = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"blob": "X" * 70000}})
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n" + oversized_line + "\n"
    proc = subprocess.run([mcp_exe, "--quota", "8", "--audit-log", audit_path],
                          input=stdin_payload, text=True, capture_output=True, timeout=15)
    assert proc.returncode == 0, f"MCP exit={proc.returncode} stderr={proc.stderr}"
    lines = [json.loads(l) for l in proc.stdout.strip().splitlines() if l.strip()]
    # 12 JSON lines sent minus 1 notification (no reply!) + 1 oversized error = 12 responses
    assert len(lines) == 12, f"Expected 12 responses, got {len(lines)}"

    # 1. initialize (notification emitted zero reply so lines[1] is id=2!)
    assert lines[0]["result"]["serverInfo"]["name"] == "peripherallink-mcp"
    tools = lines[1]["result"]["tools"]
    assert lines[1]["id"] == 2 and len(tools) >= 5
    # Active probing MUST remain CLI-only (agents must not scan networks via MCP)
    for t in tools:
        tname = t["name"].lower()
        assert "probe" not in tname and "scan" not in tname, f"Unexpected scan/probe MCP tool: {t['name']}"
        props = t.get("inputSchema", {}).get("properties", {})
        assert "probe" not in props and "cidr" not in props and "subnet_cidr" not in props, (
            f"Unexpected probe property in MCP tool {t['name']}: {props}"
        )
    # 3. virtual send succeeds with untrusted-data wrapper
    r3 = json.loads(lines[2]["result"]["content"][0]["text"])
    assert not lines[2]["result"]["isError"]
    assert "PL-REF-LP1" in r3["untrusted_device_output"]
    assert "UNTRUSTED_DEVICE_DATA" in r3["trust_boundary"]
    # 4. physical serial blocked
    assert lines[3]["result"]["isError"] is True
    assert "Physical device write blocked" in lines[3]["result"]["content"][0]["text"]
    # 41. localhost tcp blocked
    assert lines[4]["result"]["isError"] is True
    assert "Physical device write blocked" in lines[4]["result"]["content"][0]["text"]
    # 42. MAC-prefix ble:02:50:4C... blocked (no MAC-prefix bypass!)
    assert lines[5]["result"]["isError"] is True
    assert "Physical device write blocked" in lines[5]["result"]["content"][0]["text"]
    # 43. oversized >512-byte command rejected by inputSchema
    assert lines[6]["result"]["isError"] is True
    assert "Schema validation failed" in lines[6]["result"]["content"][0]["text"]
    # 44. invalid pl_inject_fault rejected by schema
    assert lines[7]["result"]["isError"] is True
    assert "Schema validation failed" in lines[7]["result"]["content"][0]["text"]
    # 45. discovery output fenced with trust_boundary
    r45 = json.loads(lines[8]["result"]["content"][0]["text"])
    assert "UNTRUSTED_DEVICE_DATA" in r45["trust_boundary"]
    # 5. scenario succeeds 10/10 and fenced
    r5 = json.loads(lines[9]["result"]["content"][0]["text"])
    assert r5["passed"] == 10 and r5["failed"] == 0 and r5["skipped"] == 0
    assert "UNTRUSTED_DEVICE_DATA" in r5["trust_boundary"]
    # 6. 9th tool call blocked by quota=8
    assert "error" in lines[10] and lines[10]["error"]["code"] == -32001
    # 99. oversized >64 KiB request line rejected with -32600
    assert "error" in lines[11] and lines[11]["error"]["code"] == -32600

    # Verify audit log recorded DENIED_PHYSICAL_POLICY, DENIED_QUOTA, DENIED_OVERSIZED
    with open(audit_path, "r", encoding="utf-8") as f:
        audit_text = f.read()
    assert "DENIED_PHYSICAL_POLICY" in audit_text
    assert "DENIED_QUOTA" in audit_text
    assert "DENIED_OVERSIZED" in audit_text
    os.remove(audit_path)

    # Verify invalid --quota is rejected cleanly
    bad_q = subprocess.run([mcp_exe, "--quota", "abc"], input="", text=True, capture_output=True, timeout=5)
    assert bad_q.returncode != 0, "Expected non-zero exit for invalid --quota"

    # Second session: verify pl_inject_fault accepts kind > 35 (206 TruncatedReply) and mutates next reply
    audit_path_2 = os.path.join(tempfile.gettempdir(), "pl_mcp_audit_fault_test.jsonl")
    if os.path.exists(audit_path_2):
        os.remove(audit_path_2)
    fault_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "sim-tcp:192.0.2.10:9100", "command": "@ID?", "idempotent": True}
        }},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "pl_inject_fault",
            "arguments": {"kind": 206, "target_transport": "tcp", "limit_bytes": 8}
        }},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "pl_send_command",
            "arguments": {"uri": "sim-tcp:192.0.2.10:9100", "command": "@ID?", "idempotent": True}
        }},
    ]
    proc2 = subprocess.run(
        [mcp_exe, "--quota", "8", "--audit-log", audit_path_2],
        input="\n".join(json.dumps(r) for r in fault_reqs) + "\n",
        text=True, capture_output=True, timeout=15,
    )
    assert proc2.returncode == 0, f"MCP fault session exit={proc2.returncode} stderr={proc2.stderr}"
    flines = [json.loads(l) for l in proc2.stdout.strip().splitlines() if l.strip()]
    assert len(flines) == 4, f"Expected 4 responses, got {len(flines)}"
    base_out = json.loads(flines[1]["result"]["content"][0]["text"])["untrusted_device_output"]
    assert not flines[2]["result"]["isError"], f"pl_inject_fault 206 failed: {flines[2]}"
    trunc_out = json.loads(flines[3]["result"]["content"][0]["text"])["untrusted_device_output"]
    assert len(trunc_out) == 8 and base_out.startswith(trunc_out) and trunc_out != base_out, (
        f"Expected 8-byte truncated prefix of {base_out!r}, got {trunc_out!r}"
    )
    os.remove(audit_path_2)

    check_late_reply(mcp_exe, os.path.join(tempfile.gettempdir(), "pl_mcp_audit_late_test.jsonl"))

    print("MCP_SERVER_VERIFICATION_PASSED (initialize, notification silence, tools/list, virtual send + discovery/scenario fences, MAC-prefix & physical block, fault schema check, kind=206 truncated reply, reply after 600 ms, 64 KiB line cap, quota, audit log)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
