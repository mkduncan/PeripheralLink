#!/usr/bin/env python3
"""
Exercise pl-cli subcommands and error paths across argument parsing,
startup failures, device commands, provisioning, and record/replay validation.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Each command with what makes it end at once. Most of them miss something, and say so.
COMMANDS = {
    "list": [], "discover": [], "inspect": [], "connect": [], "send": [], "receive": [], "monitor": [], "terminal": [], "download": [],
    "provision": [], "simulate": ["0", "1"], "verify": [], "benchmark": ["1"], "doctor": [], "scenario": ["run"], "record": [], "replay": [], "serve": [],
    "virtual list": [], "virtual create": [], "virtual remove": [], "fault list": [], "fault schema": [], "fault inject": [], "fault clear": [],
    "recording allow": [], "recording forbid": [], "recording show": [], "recording seal": [], "recording diff": [],
}
TALK = "inspect, connect, send, receive, monitor, terminal, download, provision, record, replay, serve, fault list, fault inject, fault clear"
# The options with a value that is right, and the commands that have them; None if all do.
OPTIONS = (
    ({"--json": None, "--profile": "pl-ref-lp1", "--profile-file": "no-such.json", "--plugin": "no-such.so", "--timeout": "100"}, None),
    ({"--probe": "127.0.0.1/32", "--probe-port": "9", "--probe-max-hosts": "1", "--probe-timeout": "1"}, "discover"),
    ({"--peer": "127.0.0.1:9", "--batch-hex": "no-such.txt", "--pace-us": "1", "--no-reply": None, "--idempotent": None}, "send"),
    ({"--reply-length": "1", "--reply-until": "0A", "--reply-frame": "slip", "--reply-length-at": "0:1:be"}, "send, receive"),
    ({"--hex": None}, "send, receive, terminal"),
    ({"--out-jsonl": "out.jsonl"}, "receive"),
    ({"--line-end": "lf", "--echo": None, "--time": None, "--record": "out.jsonl"}, "terminal"),
    ({"--commands": "no-such.txt", "--proxy": None}, "record"),
    ({"--idle-timeout-ms": "1"}, "receive, record"),
    ({"--tcp": "127.0.0.1:0", "--udp": "127.0.0.1:0", "--pty": None}, "record, serve"),
    ({"--keep-credentials": None}, "terminal, record, serve"),
    ({"--count": "1"}, "receive, serve"),
    ({"--loop": None, "--until-stdin-ends": None, "--any-order": None, "--ask": "tcp:127.0.0.1:9", "--accept-other-device": None,
      "--recorded-times": None, "--speed": "2", "--fault": "partial_read"}, "serve"),
    ({"--probability-ppm": "1", "--delay-ms": "1", "--limit-bytes": "1", "--max-activations": "1"}, "serve, fault inject"),
    ({"--fault-file": "no-such.json", "--target-device": "x", "--target-transport": "tcp", "--rule-id": "x", "--uri": "sim-tcp:192.0.2.10:9100",
      "--command": "@ID?", "--action": "status", "--action-arg": "x"}, "fault inject"),
    ({"--device": "x"}, "fault list, fault inject, fault clear"),
    ({"--name": "x", "--serial": "x", "--firmware": "x", "--set": "a=b", "--paper-out": None, "--cover-open": None}, "virtual create"),
    ({"--offset": "0", "--entry": "1", "--exchange": "1", "--direction": "tx"}, "recording allow, recording forbid"),
    ({"--length": "1", "--min-length": "1", "--max-length": "1", "--after": "x", "--match": "x", "--kind": "any", "--case": "any",
      "--values": "a,b", "--value": "a", "--values-hex": "00,01", "--value-hex": "00", "--algorithm": "xor", "--encoding": "binary",
      "--cover-offset": "0", "--cover-length": "1", "--poly": "1", "--init": "0", "--xor-out": "0", "--ref-in": None, "--ref-out": None,
      "--from-request": "0", "--fill-time": "hms_utc", "--count-from": "0", "--learn": None, "--output": "out.jsonl"}, "recording allow"),
    ({"--accept-edited-bytes": None}, "recording seal"),
    ({"--suggest": None}, "recording diff"),
    ({"--virtual-state": "no-such-state.json"}, TALK + ", virtual list, virtual create, virtual remove"),
    ({"--fault-state": "no-such-faults.json"}, TALK + ", verify, benchmark, scenario"),
)


def check_every_option_with_every_command(cli_exe, repo_root: Path, tmp: Path) -> None:
    """An option goes with the commands that have it. Any other command refuses it and names those."""
    known = {option for options, _ in OPTIONS for option in options}
    in_source = set(re.findall(r'\ba == "(--[a-z][a-z0-9-]*)"', (repo_root / "src/cli/main.cpp").read_text(encoding="utf-8")))
    assert known == in_source, f"not tried here: {in_source - known}; not in main.cpp: {known - in_source}"

    def attempt(option: str, value: str | None, owners: str | None, command: str) -> str:
        words = [option, *([] if value is None else [value])]
        result = subprocess.run([cli_exe, *command.split(), *COMMANDS[command], *words], cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, encoding="utf-8", timeout=60)
        refused = re.search(r"ERROR: (--\S+) is not an option of pl-cli ([a-z ]+), but of: (.+)", result.stdout)
        if owners is None or command in owners.split(", "):
            return f"{command} {words}: {result.stdout}" if refused else ""
        if not refused or result.returncode != 2 or (refused[1], command.startswith(refused[2])) != (option, True):
            return f"{command} {words} is not refused ({result.returncode}): {result.stdout}"
        named = {c for word in refused[3].split(", ") for c in COMMANDS if c == word or c.startswith(word + " ")}
        return "" if named == set(owners.split(", ")) else f"{command} {words} names {refused[3]}, and it belongs to {owners}"

    with ThreadPoolExecutor(8) as pool:
        attempts = [pool.submit(attempt, option, value, owners, command)
                    for options, owners in OPTIONS for option, value in options.items() for command in COMMANDS]
        wrong = [text for text in (a.result() for a in attempts) if text]
    assert not wrong, "\n".join(wrong[:20]) + f"\n{len(wrong)} of {len(attempts)}"
    print(f"CLI_EVERY_OPTION_WITH_EVERY_COMMAND_OK options={len(known)} commands={len(COMMANDS)} tries={len(attempts)}")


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
    cli_exe = str(Path(sys.argv[1]).resolve())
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

    # An option that does not exist, wherever it stands, and a profile that is not built in
    for args in (["--record-to", "x.jsonl", "list"], ["send", "sim-tcp:192.0.2.10:9100", "@ID?", "--line-ending", "lf"], ["doctor", "--jsn"]):
        r = run_cli(cli_exe, args)
        assert r.returncode == 2 and "Unknown option --" in r.stdout, f"expected 2 for {args}, got {r.returncode}: {r.stdout}"
    # One that exists for another command only
    for args in (["--record", "x.jsonl", "list"], ["send", "sim-tcp:192.0.2.10:9100", "@ID?", "--record", "x.jsonl"], ["record", "x.jsonl", "--hex"], ["simulate", "--speed", "2"]):
        r = run_cli(cli_exe, args)
        assert r.returncode == 2 and "is not an option of pl-cli" in r.stdout, f"expected 2 for {args}, got {r.returncode}: {r.stdout}"
    ref_file = str(repo_root / "profiles" / "reference-label-printer.json")
    r = run_cli(cli_exe, ["--profile", ref_file, "send", "sim-tcp:192.0.2.10:9100", "@ID?"])
    assert r.returncode == 2 and "--profile-file" in r.stdout and "pl-ref-lp1" in r.stdout, f"expected 2 for --profile with a file, got {r.returncode}: {r.stdout}"
    r = run_cli(cli_exe, ["send", "sim-tcp:192.0.2.10:9100", "--", "--NO-SUCH-COMMAND"])
    assert "Unknown option" not in r.stdout and "ERR" in r.stdout, f"expected the printer to refuse the command, got {r.returncode}: {r.stdout}"
    print("CLI_UNKNOWN_OPTIONS_OK")
    # What an option takes is not an option, and behind a lone -- nothing is.
    for args in (["recording", "allow", "no-such.jsonl", "--match", "--hex"], ["send", "sim-tcp:192.0.2.10:9100", "--", "--suggest"]):
        r = run_cli(cli_exe, args)
        assert "is not an option of" not in r.stdout, r.stdout
    with tempfile.TemporaryDirectory(prefix="pl-options-") as td:
        check_every_option_with_every_command(cli_exe, repo_root, Path(td))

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

        received = []

        def _respond_once():
            other_sock.settimeout(2.0)
            try:
                data, addr = other_sock.recvfrom(256)
                received.append(data)
                other_sock.sendto(b"PONG", addr)
            except OSError:
                pass

        t = threading.Thread(target=_respond_once, daemon=True)
        t.start()
        r_ok = run_cli(cli_exe, ["--json", "--timeout", "1000", "--peer", other_peer, "send", f"udp:{srv_peer}?accept_any_peer=1", "PING"])
        t.join(timeout=3.0)
        assert r_ok.returncode == 0, f"expected exit 0 with accept_any_peer=1, got {r_ok.returncode}: {r_ok.stdout} {r_ok.stderr}"
        j_ok = json.loads(r_ok.stdout)
        assert j_ok.get("ok") is True and j_ok.get("reply") == "PONG", f"expected reply PONG, got {j_ok}"
        assert received == [b"PING"], f"expected [b'PING'] on other socket, got {received!r}"
        print(f"CLI_UDP_REFUSAL_ERROR_PATH_OK srv={srv_peer} other={other_peer}")

        # Honest UDP timeout: 600 ms delayed reply arrives with --timeout 2000 (exit 0),
        # and times out with exit 1 naming the timeout when --timeout 300.
        def _run_delayed_udp_once(sock, delay_s: float, reply_bytes: bytes):
            got_box = []

            def _worker():
                sock.settimeout(2.5)
                try:
                    data, addr = sock.recvfrom(256)
                    got_box.append(data)
                    time.sleep(delay_s)
                    sock.sendto(reply_bytes, addr)
                except OSError:
                    pass

            th = threading.Thread(target=_worker, daemon=True)
            th.start()
            return th, got_box

        th1, box1 = _run_delayed_udp_once(srv_sock, 0.60, b"DELAYED_UDP_OK_600MS")
        r_d2k_j = run_cli(cli_exe, ["--json", "--timeout", "2000", "send", f"udp:{srv_peer}", "PING600"])
        th1.join(timeout=3.0)
        assert r_d2k_j.returncode == 0, f"expected exit 0 for 600ms reply with --timeout 2000 (json), got {r_d2k_j.returncode}: {r_d2k_j.stdout} {r_d2k_j.stderr}"
        j_d2k = json.loads(r_d2k_j.stdout)
        assert j_d2k.get("ok") is True, j_d2k
        assert j_d2k.get("reply") == "DELAYED_UDP_OK_600MS", j_d2k
        assert j_d2k.get("bytes_sent") == 7, j_d2k
        assert int(j_d2k.get("elapsed_ms", 0)) >= 450, j_d2k
        assert box1 == [b"PING600"], f"unexpected datagram received: {box1!r}"

        th2, box2 = _run_delayed_udp_once(srv_sock, 0.60, b"DELAYED_UDP_OK_600MS")
        r_d2k_h = run_cli(cli_exe, ["--timeout", "2000", "send", f"udp:{srv_peer}", "PING600"])
        th2.join(timeout=3.0)
        assert r_d2k_h.returncode == 0, f"expected exit 0 for 600ms reply with --timeout 2000 (human), got {r_d2k_h.returncode}: {r_d2k_h.stdout} {r_d2k_h.stderr}"
        assert r_d2k_h.stdout.strip() == "DELAYED_UDP_OK_600MS", r_d2k_h.stdout
        assert box2 == [b"PING600"], f"unexpected datagram received: {box2!r}"

        # Delayed reply arrives after --timeout 300: must fail with exit 1 naming timeout and no reply
        th3, box3 = _run_delayed_udp_once(srv_sock, 0.60, b"TOO_LATE_REPLY")
        r_d300 = run_cli(cli_exe, ["--json", "--timeout", "300", "send", f"udp:{srv_peer}", "PING300"])
        th3.join(timeout=3.0)
        assert r_d300.returncode == 1, f"expected exit 1 for 600ms reply with --timeout 300, got {r_d300.returncode}: {r_d300.stdout} {r_d300.stderr}"
        j_d300 = json.loads(r_d300.stdout)
        err_d300 = j_d300.get("error", "")
        assert j_d300.get("ok") is False, j_d300
        assert j_d300.get("error_code") == "TIMEOUT", j_d300
        assert "timed out" in err_d300.lower() and "no reply" in err_d300.lower(), j_d300
        assert j_d300.get("timeout_ms") == 300 and j_d300.get("bytes_sent") == 7, j_d300
        assert box3 == [b"PING300"], f"unexpected datagram received: {box3!r}"

        # Silent peer with --timeout 300 (human mode)
        r_sil = run_cli(cli_exe, ["--timeout", "300", "send", f"udp:{other_peer}", "PING_SILENT"])
        assert r_sil.returncode == 1, f"expected exit 1 for silent UDP peer with --timeout 300, got {r_sil.returncode}: {r_sil.stdout} {r_sil.stderr}"
        assert "timed out" in r_sil.stdout.lower() and "no reply" in r_sil.stdout.lower() and "300" in r_sil.stdout, (
            f"silent UDP timeout human output missing details: {r_sil.stdout!r}"
        )
        print("CLI_UDP_HONEST_TIMEOUT_OK delayed_600ms_timeout_2000=0 delayed_600ms_timeout_300=1 silent_timeout_300=1")
    finally:
        srv_sock.close()
        other_sock.close()

    # receive / monitor
    assert run_cli(cli_exe, ["receive", "sim-parallel:LPT1"]).returncode == 4
    assert run_cli(cli_exe, ["--json", "--timeout", "50", "receive", "sim-tcp:192.0.2.10:9100"]).returncode == 1
    assert run_cli(cli_exe, ["--json", "monitor", "sim-tcp:192.0.2.10:9100", "30"]).returncode == 0

    # UDP batch send (--batch-hex --pace-us) + receive (--count --idle-timeout-ms --out-jsonl)
    # and single --no-reply send + single receive round trip
    def _pick_free_udp_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as p:
            p.bind(("127.0.0.1", 0))
            return int(p.getsockname()[1])

    def _is_udp_port_bound(port: int) -> bool:
        """Check whether `port` is bound on loopback without binding a probe socket (avoids EADDRINUSE races)."""
        want_ip = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
        if sys.platform.startswith("linux"):
            targets = {f"{want_ip:08X}:{port:04X}", f"00000000:{port:04X}"}
            try:
                for line in Path("/proc/net/udp").read_text(encoding="ascii").splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].upper() in targets:
                        return True
            except OSError:
                return False
            return False
        if sys.platform == "win32":
            iph = ctypes.WinDLL("iphlpapi")
            sz = ctypes.c_ulong(0)
            for _ in range(3):
                rc = iph.GetUdpTable(None, ctypes.byref(sz), False)
                if rc not in (0, 122) or sz.value < 4:
                    return False
                buf = ctypes.create_string_buffer(sz.value + 1024)
                sz2 = ctypes.c_ulong(len(buf))
                rc = iph.GetUdpTable(buf, ctypes.byref(sz2), False)
                if rc == 0:
                    count = struct.unpack_from("<I", buf, 0)[0]
                    for i in range(count):
                        addr, raw_port = struct.unpack_from("<II", buf, 4 + i * 8)
                        if addr in (want_ip, 0) and socket.ntohs(raw_port & 0xFFFF) == port:
                            return True
                    return False
            return False
        try:
            out = subprocess.check_output(["netstat", "-an", "-p", "udp"], text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return False
        return re.search(rf"(?:127\.0\.0\.1|\*)\.{port}\s", out) is not None

    def _wait_udp_port_bound(port: int, worker: threading.Thread, timeout_s: float = 8.0) -> None:
        """Wait until pl-cli receive has bound `port` by inspecting the OS UDP socket table."""
        end = time.monotonic() + timeout_s
        while time.monotonic() < end and worker.is_alive():
            if _is_udp_port_bound(port):
                time.sleep(0.02)
                return
            time.sleep(0.02)

    with tempfile.TemporaryDirectory(prefix="pl_cli_udp_batch_") as udptd:
        udptmp = Path(udptd)
        rx_port = _pick_free_udp_port()

        payloads = [bytes([i] * (i + 1)) for i in range(1, 6)]
        batch_file = udptmp / "batch.hex"
        batch_file.write_text("\n".join(p.hex() for p in payloads) + "\n", encoding="utf-8")
        out_jsonl = udptmp / "rx.jsonl"

        rx_box = []

        def _rx_worker():
            rx_box.append(run_cli(cli_exe, [
                "--json", "--timeout", "10000",
                "--count", "5", "--idle-timeout-ms", "3000",
                "--out-jsonl", str(out_jsonl),
                "receive", f"udp:127.0.0.1:9100?local_bind=127.0.0.1&local_port={rx_port}&accept_any_peer=1",
            ]))

        rx_th = threading.Thread(target=_rx_worker, daemon=True)
        rx_th.start()
        _wait_udp_port_bound(rx_port, rx_th)
        r_tx = run_cli(cli_exe, [
            "--json", "--batch-hex", str(batch_file), "--pace-us", "500",
            "send", f"udp:127.0.0.1:{rx_port}",
        ])
        rx_th.join(timeout=15.0)
        assert r_tx.returncode == 0, f"UDP batch send failed: {r_tx.stdout} {r_tx.stderr}"
        assert len(rx_box) == 1 and rx_box[0].returncode == 0, f"UDP batch receive failed: {rx_box}"
        j_tx = json.loads(r_tx.stdout)
        j_rx = json.loads(rx_box[0].stdout)
        assert j_tx["sent_count"] == 5 and j_rx["count"] == 5 and j_rx["complete"] is True, (j_tx, j_rx)
        assert j_tx["sha256"] == j_rx["sha256"], (j_tx, j_rx)
        assert j_tx["framed_sha256"] == j_rx["framed_sha256"], (j_tx, j_rx)
        lines = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(lines) == 5 and [bytes.fromhex(l["payload_hex"]) for l in lines] == payloads, lines

        # Single --no-reply send + single receive
        rx_port_one = _pick_free_udp_port()
        rx_one = []

        def _rx_single():
            rx_one.append(run_cli(cli_exe, [
                "--json", "--timeout", "10000",
                "receive", f"udp:127.0.0.1:9100?local_bind=127.0.0.1&local_port={rx_port_one}&accept_any_peer=1",
            ]))

        t_one = threading.Thread(target=_rx_single, daemon=True)
        t_one.start()
        _wait_udp_port_bound(rx_port_one, t_one)
        r_one_tx = run_cli(cli_exe, ["--json", "--no-reply", "send", f"udp:127.0.0.1:{rx_port_one}", "ONE-WAY-UDP"])
        t_one.join(timeout=15.0)
        assert r_one_tx.returncode == 0 and json.loads(r_one_tx.stdout)["no_reply"] is True, r_one_tx.stdout
        assert len(rx_one) == 1 and rx_one[0].returncode == 0, rx_one
        assert json.loads(rx_one[0].stdout)["text"] == "ONE-WAY-UDP", rx_one[0].stdout

        # --out-jsonl open error (exit 2)
        bad_jsonl = udptmp / "missing_dir" / "rx.jsonl"
        r_bad_j = run_cli(cli_exe, [
            "--json", "--timeout", "300", "--count", "1", "--out-jsonl", str(bad_jsonl),
            "receive", f"udp:127.0.0.1:9100?local_bind=127.0.0.1&local_port={rx_port_one}&accept_any_peer=1",
        ])
        assert r_bad_j.returncode == 2, f"expected exit 2 for bad --out-jsonl path, got {r_bad_j.returncode}: {r_bad_j.stdout}"

        # On POSIX systems with /dev/full, write failure MUST exit 1 with error_code=IO
        if os.path.exists("/dev/full"):
            rx_port_full = _pick_free_udp_port()
            rx_full = []

            def _rx_full():
                rx_full.append(run_cli(cli_exe, [
                    "--json", "--timeout", "10000", "--count", "1", "--out-jsonl", "/dev/full",
                    "receive", f"udp:127.0.0.1:9100?local_bind=127.0.0.1&local_port={rx_port_full}&accept_any_peer=1",
                ]))

            t_full = threading.Thread(target=_rx_full, daemon=True)
            t_full.start()
            _wait_udp_port_bound(rx_port_full, t_full)
            r_ftx = run_cli(cli_exe, ["--json", "--no-reply", "send", f"udp:127.0.0.1:{rx_port_full}", "FULL-TEST"])
            t_full.join(timeout=15.0)
            assert r_ftx.returncode == 0, r_ftx.stdout
            assert len(rx_full) == 1 and rx_full[0].returncode == 1, f"expected exit 1 on /dev/full write failure, got: {rx_full}"
            j_full = json.loads(rx_full[0].stdout)
            assert j_full.get("ok") is False and j_full.get("error_code") == "IO", j_full

        print(f"CLI_UDP_BATCH_RECEIVE_OK count=5 sha256={j_tx['sha256'][:16]}...")

    # simulate / benchmark / verify / scenario
    for exp_rc, s_args in (
        (2, ["--json", "simulate", "0", "10", "8.8.8.8"]),
        (0, ["--json", "simulate", "0", "20", "127.0.0.1"]),
        (0, ["--json", "benchmark", "5"]),
        (0, ["--json", "verify"]),
        (0, ["--json", "scenario", "run"]),
    ):
        r_sub = run_cli(cli_exe, s_args)
        assert r_sub.returncode == exp_rc, f"expected {exp_rc} for {s_args}, got {r_sub.returncode}: stdout={r_sub.stdout!r} stderr={r_sub.stderr!r}"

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
            "sdk_version": "0.15.0",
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
