#!/usr/bin/env python3
"""
Verify `pl-cli record --commands <file>` and `pl-cli replay` over real transports:
  - `--pty`: POSIX pseudo-terminal responder (Linux & macOS), N=4 commands
  - `--rfc2217-ser2net --plugin <lib>`: real RFC 2217 plugin against upstream ser2net + socat PTY (Linux), N=5 commands
  - `--rfc2217 --plugin <lib> --uri <uri>`: real RFC 2217 plugin against an existing server, N=5 commands

On each transport:
  1. Records from a user-supplied command file with N != 6 commands.
  2. Reads the JSONL file from disk and independently verifies LF-only framing,
     header/footer, record count (2 * N entries), FIPS 180-4 SHA-256 digests,
     and every Tx/Rx byte sequence against the responder's expected output (plus
     wire-side observed exchanges for --pty and --rfc2217-ser2net).
  3. Replays the recording and checks wire-side replies observed by the responder
     match the recorded Rx bytes byte-for-byte.
  4. Edits one byte of the first recorded reply WITH recomputed valid SHA-256
     digests and asserts `pl-cli replay` exits 3 strictly through the live reply
     comparison (tampered != true, byte_exact=false, mismatch_seq=2, at least
     one wire exchange observed).
  5. Edits one nibble WITHOUT updating digests and asserts `pl-cli replay` exits 3
     with tampered=true before hitting the wire.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
try:
    import pty
except ImportError:
    pty = None
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
try:
    import termios
except ImportError:
    termios = None
import threading
import time
from pathlib import Path


def _compute_hashes(raw_lines: list[str]) -> tuple[str, str]:
    body = "".join(line + "\n" for line in raw_lines[:-1]).encode("utf-8")
    entries_sha = hashlib.sha256(body).hexdigest()
    h = hashlib.sha256()
    for line in raw_lines[1:-1]:
        e = json.loads(line)
        payload = bytes.fromhex(e["payload_hex"])
        h.update(struct.pack(">BI", int(e["direction"]), len(payload)))
        h.update(payload)
    return entries_sha, h.hexdigest()


def _handle_command(raw_line: str, state: dict[str, str]) -> str:
    if raw_line == "@RESET":
        state["darkness"] = "10"
        return "OK RESET\r\n"
    if raw_line == "@ID?":
        return "PL-REF-LP1,REAL-RECORD-REPLAY,0.10.0\r\n"
    if raw_line.startswith("@SET media.darkness="):
        val = raw_line.split("=", 1)[1].strip()
        state["darkness"] = val
        return f"OK media.darkness={val}\r\n"
    if raw_line == "@GET media.darkness":
        return f"media.darkness={state['darkness']}\r\n"
    if raw_line == "@STAT?":
        return f"STATE=READY DARKNESS={state['darkness']}\r\n"
    return f"ECHO {raw_line}\r\n"


def _serve_fd(
    fd: int,
    stop_ev: threading.Event,
    state: dict[str, str],
    observed: list[tuple[str, bytes]] | None = None,
    obs_lock: threading.Lock | None = None,
) -> None:
    buf = bytearray()
    while not stop_ev.is_set():
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            continue
        try:
            chunk = os.read(fd, 1024)
        except BlockingIOError:
            continue
        except OSError:
            break
        if not chunk:
            time.sleep(0.01)
            continue
        buf.extend(chunk)
        while b"\n" in buf:
            idx = buf.index(b"\n")
            raw_line = bytes(buf[:idx]).rstrip(b"\r").decode("utf-8", errors="replace")
            del buf[: idx + 1]
            reply_bytes = _handle_command(raw_line, state).encode("utf-8")
            if observed is not None:
                if obs_lock is not None:
                    with obs_lock:
                        observed.append((raw_line, reply_bytes))
                else:
                    observed.append((raw_line, reply_bytes))
            os.write(fd, reply_bytes)


def _reset_responder(
    state: dict[str, str] | None,
    observed: list[tuple[str, bytes]] | None,
    obs_lock: threading.Lock | None,
) -> None:
    if state is not None:
        state["darkness"] = "10"
    if observed is not None:
        if obs_lock is not None:
            with obs_lock:
                observed.clear()
        else:
            observed.clear()


def _snapshot_observed(
    observed: list[tuple[str, bytes]] | None,
    obs_lock: threading.Lock | None,
) -> list[tuple[str, bytes]] | None:
    if observed is None:
        return None
    if obs_lock is not None:
        with obs_lock:
            return list(observed)
    return list(observed)


def start_pty_responder():
    master_fd, slave_fd = pty.openpty()
    slave_path = os.ttyname(slave_fd)
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG)
    attrs[0] &= ~(termios.ICRNL | termios.IXON | termios.IXOFF)
    attrs[1] &= ~termios.OPOST
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    stop_ev = threading.Event()
    state = {"darkness": "10"}
    observed: list[tuple[str, bytes]] = []
    obs_lock = threading.Lock()
    t = threading.Thread(
        target=_serve_fd, args=(master_fd, stop_ev, state, observed, obs_lock), daemon=True
    )
    t.start()
    return slave_path, stop_ev, t, master_fd, slave_fd, state, observed, obs_lock


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_path(path: str, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def _wait_for_tcp(host: str, port: int, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def run_cli(cli: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([cli] + args, text=True, capture_output=True, timeout=20)


def check_roundtrip(
    cli: str,
    label: str,
    uri: str,
    commands: list[str],
    plugin: str | None = None,
    state: dict[str, str] | None = None,
    observed: list[tuple[str, bytes]] | None = None,
    obs_lock: threading.Lock | None = None,
) -> None:
    plugin_args = ["--plugin", plugin] if plugin else []
    n = len(commands)
    exp_state = {"darkness": "10"}
    expected_pairs: list[tuple[bytes, bytes]] = [
        ((cmd + "\r\n").encode("utf-8"), _handle_command(cmd, exp_state).encode("utf-8"))
        for cmd in commands
    ]

    with tempfile.TemporaryDirectory(prefix=f"pl_real_rec_{label}_") as td:
        tmp = Path(td)
        cmd_file = tmp / "commands.txt"
        cmd_file.write_text("\n".join(commands) + "\n", encoding="utf-8", newline="\n")
        rec_file = tmp / "session.jsonl"

        _reset_responder(state, observed, obs_lock)
        r_rec = run_cli(cli, ["--json"] + plugin_args + ["--commands", str(cmd_file), "record", str(rec_file), uri])
        if r_rec.returncode != 0:
            raise AssertionError(f"[{label}] record failed rc={r_rec.returncode}: {r_rec.stdout} {r_rec.stderr}")
        rec_obs = _snapshot_observed(observed, obs_lock)

        # Verify actual recording file on disk (not pl-cli's own summary report)
        raw_bytes = rec_file.read_bytes()
        assert b"\r\n" not in raw_bytes and raw_bytes.endswith(b"\n"), f"[{label}] expected LF-only JSONL"
        lines = raw_bytes.decode("utf-8")[:-1].split("\n")
        assert len(lines) == 2 * n + 2, f"[{label}] expected {2 * n + 2} lines on disk, got {len(lines)}"
        hdr = json.loads(lines[0])
        entry_objs = [json.loads(line) for line in lines[1:-1]]
        ftr = json.loads(lines[-1])
        assert hdr["record_type"] == "pl_session_header", hdr
        assert hdr["format_version"] == 1, hdr
        assert ftr["record_type"] == "pl_session_footer", ftr
        assert len(entry_objs) == 2 * n, f"[{label}] expected {2 * n} entries on disk, got {len(entry_objs)}"
        assert ftr["entry_count"] == 2 * n, ftr

        exp_esha, exp_psha = _compute_hashes(lines)
        assert exp_esha == ftr["entries_sha256"], f"[{label}] entries_sha256 mismatch"
        assert exp_psha == ftr["payload_sha256"], f"[{label}] payload_sha256 mismatch"

        for i, (exp_tx, exp_rx) in enumerate(expected_pairs):
            tx_e = entry_objs[2 * i]
            rx_e = entry_objs[2 * i + 1]
            assert tx_e["direction"] == 0, tx_e
            assert rx_e["direction"] == 1, rx_e
            got_tx = bytes.fromhex(tx_e["payload_hex"])
            got_rx = bytes.fromhex(rx_e["payload_hex"])
            assert got_tx == exp_tx, f"[{label}] disk tx[{i}] mismatch: {got_tx!r} != {exp_tx!r}"
            assert got_rx == exp_rx, f"[{label}] disk rx[{i}] mismatch: {got_rx!r} != {exp_rx!r}"

        if rec_obs is not None:
            assert len(rec_obs) == n, f"[{label}] expected {n} wire exchanges during record, got {len(rec_obs)}"
            for i, (obs_cmd, obs_rx) in enumerate(rec_obs):
                assert (obs_cmd + "\r\n").encode("utf-8") == expected_pairs[i][0], f"[{label}] wire record cmd[{i}] mismatch"
                assert obs_rx == expected_pairs[i][1], f"[{label}] wire record rx[{i}] mismatch"

        # Clean replay: verify responder wire exchanges match recorded Rx bytes byte-for-byte
        _reset_responder(state, observed, obs_lock)
        r_rep = run_cli(cli, ["--json"] + plugin_args + ["replay", str(rec_file), uri])
        if r_rep.returncode != 0:
            raise AssertionError(f"[{label}] replay failed rc={r_rep.returncode}: {r_rep.stdout} {r_rep.stderr}")
        rep_obs = _snapshot_observed(observed, obs_lock)
        if rep_obs is not None:
            assert len(rep_obs) == n, f"[{label}] expected {n} wire exchanges during replay, got {len(rep_obs)}"
            for i, (obs_cmd, obs_rx) in enumerate(rep_obs):
                exp_tx = bytes.fromhex(entry_objs[2 * i]["payload_hex"])
                exp_rx = bytes.fromhex(entry_objs[2 * i + 1]["payload_hex"])
                assert (obs_cmd + "\r\n").encode("utf-8") == exp_tx, f"[{label}] wire replay cmd[{i}] mismatch"
                assert obs_rx == exp_rx, f"[{label}] wire replay rx[{i}] mismatch"

        # Edited reply WITH recomputed SHA-256 digests -> MUST exit 3 through live reply comparison
        edited_lines = list(lines)
        rx0 = json.loads(edited_lines[2])
        orig = bytearray(bytes.fromhex(rx0["payload_hex"]))
        assert len(orig) > 3, f"[{label}] rx0 payload too short: {orig!r}"
        orig[3] ^= 0x01
        edited_bytes = bytes(orig)
        rx0["payload_hex"] = edited_bytes.hex()
        edited_lines[2] = json.dumps(rx0, separators=(",", ":"))
        new_esha, new_psha = _compute_hashes(edited_lines)
        ftr_mm = json.loads(edited_lines[-1])
        ftr_mm["entries_sha256"] = new_esha
        ftr_mm["payload_sha256"] = new_psha
        edited_lines[-1] = json.dumps(ftr_mm, separators=(",", ":"))
        assert _compute_hashes(edited_lines) == (new_esha, new_psha)
        edited_file = tmp / "edited_reply.jsonl"
        edited_file.write_bytes(("\n".join(edited_lines) + "\n").encode("utf-8"))

        _reset_responder(state, observed, obs_lock)
        r_mm_txt = run_cli(cli, plugin_args + ["replay", str(edited_file), uri])
        assert r_mm_txt.returncode == 3, f"[{label}] expected exit 3 on human edited reply, got {r_mm_txt.returncode}: {r_mm_txt.stdout} {r_mm_txt.stderr}"
        assert "exchange 1, byte offset 3" in r_mm_txt.stdout, f"[{label}] missing human mismatch location: {r_mm_txt.stdout!r}"
        mm_txt_obs = _snapshot_observed(observed, obs_lock)
        if mm_txt_obs is not None:
            assert len(mm_txt_obs) >= 1, f"[{label}] expected live wire exchange before human reply-mismatch exit"

        _reset_responder(state, observed, obs_lock)
        r_mm = run_cli(cli, ["--json"] + plugin_args + ["replay", str(edited_file), uri])
        assert r_mm.returncode == 3, f"[{label}] expected exit 3 on edited reply, got {r_mm.returncode}: {r_mm.stdout}"
        j_mm = json.loads(r_mm.stdout)
        assert j_mm["ok"] is False, j_mm
        assert j_mm.get("tampered") is not True, f"[{label}] edited reply tripped digest check instead of reply comparison: {j_mm}"
        assert j_mm.get("byte_exact") is False, j_mm
        assert j_mm.get("mismatch_exchange") == 1, j_mm
        assert j_mm.get("mismatch_byte_offset") == 3, j_mm
        assert j_mm.get("mismatch_seq") == 2, j_mm
        assert "exchange 1, byte offset 3" in j_mm.get("error", ""), j_mm
        assert bytes.fromhex(j_mm["actual_hex"]) == expected_pairs[0][1], j_mm
        assert bytes.fromhex(j_mm["expected_hex"]) == edited_bytes, j_mm
        mm_obs = _snapshot_observed(observed, obs_lock)
        if mm_obs is not None:
            assert len(mm_obs) >= 1, f"[{label}] expected live wire exchange before reply-mismatch exit"

        # Digest tamper WITHOUT recomputing digests -> MUST exit 3 with tampered=true before hitting wire
        tampered_lines = list(lines)
        rx_dt = json.loads(tampered_lines[2])
        ph = rx_dt["payload_hex"]
        rx_dt["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
        tampered_lines[2] = json.dumps(rx_dt, separators=(",", ":"))
        tampered_file = tmp / "tampered_digest.jsonl"
        tampered_file.write_bytes(("\n".join(tampered_lines) + "\n").encode("utf-8"))

        _reset_responder(state, observed, obs_lock)
        r_dt = run_cli(cli, ["--json"] + plugin_args + ["replay", str(tampered_file), uri])
        assert r_dt.returncode == 3, f"[{label}] expected exit 3 on digest tamper, got {r_dt.returncode}: {r_dt.stdout}"
        j_dt = json.loads(r_dt.stdout)
        assert j_dt["ok"] is False and j_dt.get("tampered") is True, j_dt
        dt_obs = _snapshot_observed(observed, obs_lock)
        if dt_obs is not None:
            assert len(dt_obs) == 0, f"[{label}] digest tamper unexpectedly hit wire: {dt_obs}"

    print(
        f"REAL_RECORD_REPLAY_OK transport={label} commands={n} disk_records={2 * n} "
        f"wire_exchanges={n} byte_exact=true reply_mismatch_exit=3 mismatch_line_ok=true digest_tamper_exit=3"
    )


def check_rfc2217_ser2net(cli: str, plugin: str) -> None:
    for tool in ("ser2net", "socat"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Required tool missing: {tool}")
    port = _find_free_port()
    with tempfile.TemporaryDirectory(prefix="pl_rec_ser2net_") as td:
        pty_srv = os.path.join(td, "pty_srv")
        pty_dev = os.path.join(td, "pty_dev")
        cfg_path = os.path.join(td, "ser2net.yaml")
        socat_proc = subprocess.Popen(
            ["socat", f"pty,raw,echo=0,link={pty_srv}", f"pty,raw,echo=0,link={pty_dev}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ser2net_proc = None
        stop_ev = threading.Event()
        fd = -1
        thr = None
        try:
            if not (_wait_for_path(pty_srv) and _wait_for_path(pty_dev)):
                raise RuntimeError("socat PTY links did not appear")
            fd = os.open(pty_dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            state = {"darkness": "10"}
            observed: list[tuple[str, bytes]] = []
            obs_lock = threading.Lock()
            thr = threading.Thread(
                target=_serve_fd, args=(fd, stop_ev, state, observed, obs_lock), daemon=True
            )
            thr.start()

            yaml_cfg = (
                "connection: &pl_rec_rfc2217\n"
                f"  accepter: telnet(rfc2217),tcp,127.0.0.1,{port}\n"
                f"  connector: serialdev,{pty_srv},115200n81,local\n"
                "  enable: on\n"
                "  options:\n"
                "    kickolduser: true\n"
            )
            Path(cfg_path).write_text(yaml_cfg, encoding="utf-8", newline="\n")
            ser2net_proc = subprocess.Popen(
                ["ser2net", "-n", "-c", cfg_path],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            if not _wait_for_tcp("127.0.0.1", port, timeout_s=5.0):
                raise RuntimeError(f"ser2net did not listen on 127.0.0.1:{port}")
            time.sleep(0.15)
            uri = f"rfc2217:127.0.0.1:{port}@115200,8N1,none"
            cmds = ["@ID?", "@SET media.darkness=19", "@GET media.darkness", "@STAT?", "@RESET"]
            check_roundtrip(
                cli, "rfc2217", uri, cmds, plugin=plugin,
                state=state, observed=observed, obs_lock=obs_lock,
            )
        finally:
            stop_ev.set()
            if thr is not None:
                thr.join(timeout=2.0)
            if fd >= 0:
                os.close(fd)
            for p in (ser2net_proc, socat_proc):
                if p is not None and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        p.kill()


def _start_rfc2217_loopback_server(
    reply_delay_s: float | None = 0.0,  # None: never answers
) -> tuple[int, threading.Event, threading.Thread, dict[str, str], list[tuple[str, bytes]], threading.Lock, dict[str, int]]:
    IAC = 255
    DONT = 254
    DO = 253
    WONT = 252
    WILL = 251
    SB = 250
    SE = 240
    OPT_BINARY = 0
    OPT_SGA = 3
    OPT_COM_PORT = 44

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.1)
    port = srv.getsockname()[1]

    stop_ev = threading.Event()
    state: dict[str, str] = {"darkness": "10"}
    observed: list[tuple[str, bytes]] = []
    obs_lock = threading.Lock()
    stats: dict[str, int] = {"com_port_subnegs": 0}

    def _escape_iac(data: bytes) -> bytes:
        return data.replace(b"\xff", b"\xff\xff")

    def _handle_client(conn: socket.socket) -> None:
        conn.settimeout(0.1)
        try:
            greeting = bytes([
                IAC, WILL, OPT_COM_PORT,
                IAC, DO, OPT_COM_PORT,
                IAC, WILL, OPT_BINARY,
                IAC, DO, OPT_BINARY,
                IAC, WILL, OPT_SGA,
            ])
            conn.sendall(greeting)
            sent_will: set[int] = {OPT_COM_PORT, OPT_BINARY, OPT_SGA}
            sent_do: set[int] = {OPT_COM_PORT, OPT_BINARY}
            pstate = 0  # 0=data, 1=IAC, 2=cmd(opt), 3=SB, 4=SB_IAC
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
                                    reply_sb = bytes([IAC, SB, OPT_COM_PORT, subcmd + 100]) + _escape_iac(payload) + bytes([IAC, SE])
                                    conn.sendall(reply_sb)
                            pstate = 0
                        else:
                            pstate = 0

                while b"\n" in line_buf:
                    idx = line_buf.index(b"\n")
                    raw_line = bytes(line_buf[:idx]).rstrip(b"\r").decode("utf-8", errors="replace")
                    del line_buf[: idx + 1]
                    reply_bytes = _handle_command(raw_line, state).encode("utf-8")
                    with obs_lock:
                        observed.append((raw_line, reply_bytes))
                    if reply_delay_s is not None and not stop_ev.wait(reply_delay_s):
                        conn.sendall(_escape_iac(reply_bytes))
                        stats["replied_at_ns"] = time.monotonic_ns()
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


def check_rfc2217_loopback(cli: str, plugin: str) -> None:
    port, stop_ev, thr, state, observed, obs_lock, stats = _start_rfc2217_loopback_server()
    try:
        uri = f"rfc2217:127.0.0.1:{port}@115200,8N1,none"
        cmds = ["@ID?", "@SET media.darkness=19", "@GET media.darkness", "@STAT?", "@RESET"]
        check_roundtrip(
            cli, "rfc2217", uri, cmds, plugin=plugin,
            state=state, observed=observed, obs_lock=obs_lock,
        )
        with obs_lock:
            subnegs = stats["com_port_subnegs"]
        assert subnegs >= 4, f"Expected >= 4 RFC 2217 COM-PORT subnegotiations, got {subnegs}"
    finally:
        stop_ev.set()
        thr.join(timeout=3.0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cli")
    ap.add_argument("--pty", action="store_true")
    ap.add_argument("--rfc2217", action="store_true")
    ap.add_argument("--rfc2217-ser2net", action="store_true")
    ap.add_argument("--rfc2217-loopback", action="store_true")
    ap.add_argument("--plugin", default=None)
    ap.add_argument("--uri", default=None)
    args = ap.parse_args()

    if not args.pty and not args.rfc2217 and not args.rfc2217_ser2net and not args.rfc2217_loopback:
        ap.error("pass --pty, --rfc2217, --rfc2217-ser2net, and/or --rfc2217-loopback")

    if args.pty:
        if pty is None or termios is None:
            raise RuntimeError("--pty requires POSIX pty and termios modules")
        slave_path, stop_ev, thr, master_fd, slave_fd, state, observed, obs_lock = start_pty_responder()
        try:
            cmds = ["@ID?", "@SET media.darkness=29", "@GET media.darkness", "@STAT?"]
            check_roundtrip(
                args.cli, "pty", f"serial:{slave_path}@115200,8N1,none", cmds,
                state=state, observed=observed, obs_lock=obs_lock,
            )
        finally:
            stop_ev.set()
            thr.join(timeout=2.0)
            os.close(master_fd)
            os.close(slave_fd)

    if args.rfc2217_ser2net:
        if not args.plugin:
            ap.error("--rfc2217-ser2net requires --plugin")
        check_rfc2217_ser2net(args.cli, os.path.abspath(args.plugin))

    if args.rfc2217_loopback:
        if not args.plugin:
            ap.error("--rfc2217-loopback requires --plugin")
        check_rfc2217_loopback(args.cli, os.path.abspath(args.plugin))

    if args.rfc2217:
        if not args.plugin or not args.uri:
            ap.error("--rfc2217 requires --plugin and --uri")
        cmds = ["@ID?", "@SET media.darkness=19", "@GET media.darkness", "@STAT?", "@RESET"]
        check_roundtrip(args.cli, "rfc2217", args.uri, cmds, plugin=os.path.abspath(args.plugin))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
