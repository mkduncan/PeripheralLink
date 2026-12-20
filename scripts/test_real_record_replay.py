#!/usr/bin/env python3
"""
Verify `pl-cli record --commands <file>` and `pl-cli replay` over real transports:
  - `--pty`: POSIX pseudo-terminal responder (Linux & macOS), N=4 commands
  - `--rfc2217-ser2net --plugin <lib>`: real RFC 2217 plugin against upstream ser2net + socat PTY (Linux), N=5 commands
  - `--rfc2217 --plugin <lib> --uri <uri>`: real RFC 2217 plugin against an existing server, N=5 commands

On each transport:
  1. Records from a user-supplied command file with N != 6 commands.
  2. Asserts JSON reports commands == N and entries == 2 * N.
  3. Replays the recording byte-for-byte (byte_exact=true, exchanges_replayed=N).
  4. Edits one nibble in the recording and asserts `pl-cli replay` exits with code 3.
"""
from __future__ import annotations

import argparse
import json
import os
import pty
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time
from pathlib import Path


def _handle_command(raw_line: str, state: dict[str, str]) -> str:
    if raw_line == "@RESET":
        state["darkness"] = "10"
        return "OK RESET\r\n"
    if raw_line == "@ID?":
        return "PL-REF-LP1,REAL-RECORD-REPLAY,0.5.0\r\n"
    if raw_line.startswith("@SET media.darkness="):
        val = raw_line.split("=", 1)[1].strip()
        state["darkness"] = val
        return f"OK media.darkness={val}\r\n"
    if raw_line == "@GET media.darkness":
        return f"media.darkness={state['darkness']}\r\n"
    if raw_line == "@STAT?":
        return f"STATE=READY DARKNESS={state['darkness']}\r\n"
    return f"ECHO {raw_line}\r\n"


def _serve_fd(fd: int, stop_ev: threading.Event, state: dict[str, str]) -> None:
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
            os.write(fd, _handle_command(raw_line, state).encode("utf-8"))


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
    t = threading.Thread(target=_serve_fd, args=(master_fd, stop_ev, state), daemon=True)
    t.start()
    return slave_path, stop_ev, t, master_fd, slave_fd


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
) -> None:
    plugin_args = ["--plugin", plugin] if plugin else []
    n = len(commands)
    with tempfile.TemporaryDirectory(prefix=f"pl_real_rec_{label}_") as td:
        tmp = Path(td)
        cmd_file = tmp / "commands.txt"
        cmd_file.write_text("\n".join(commands) + "\n", encoding="utf-8", newline="\n")
        rec_file = tmp / "session.jsonl"

        r_rec = run_cli(cli, ["--json"] + plugin_args + ["--commands", str(cmd_file), "record", str(rec_file), uri])
        if r_rec.returncode != 0:
            raise AssertionError(f"[{label}] record failed rc={r_rec.returncode}: {r_rec.stdout} {r_rec.stderr}")
        rec_j = json.loads(r_rec.stdout)
        assert rec_j["ok"] is True, rec_j
        assert rec_j["commands"] == n, f"[{label}] expected commands={n}, got {rec_j['commands']}"
        assert rec_j["entries"] == 2 * n, f"[{label}] expected entries={2 * n}, got {rec_j['entries']}"

        # Replay byte-for-byte
        r_rep = run_cli(cli, ["--json"] + plugin_args + ["replay", str(rec_file), uri])
        if r_rep.returncode != 0:
            raise AssertionError(f"[{label}] replay failed rc={r_rep.returncode}: {r_rep.stdout} {r_rep.stderr}")
        rep_j = json.loads(r_rep.stdout)
        assert rep_j["ok"] is True, rep_j
        assert rep_j["byte_exact"] is True, rep_j
        assert rep_j["exchanges_replayed"] == n, rep_j
        assert rep_j["entries_verified"] == 2 * n, rep_j

        # Tamper 1 nibble in first Rx payload_hex -> MUST exit 3
        lines = rec_file.read_text(encoding="utf-8").splitlines()
        rx = json.loads(lines[2])
        ph = rx["payload_hex"]
        rx["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
        lines[2] = json.dumps(rx, separators=(",", ":"))
        tampered = tmp / "tampered.jsonl"
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        r_bad = run_cli(cli, ["--json"] + plugin_args + ["replay", str(tampered), uri])
        assert r_bad.returncode == 3, f"[{label}] expected exit 3 on edited recording, got {r_bad.returncode}: {r_bad.stdout}"
        assert json.loads(r_bad.stdout)["ok"] is False

    print(f"REAL_RECORD_REPLAY_OK transport={label} commands={n} exchanges={n} byte_exact=true tamper_exit=3")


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
            thr = threading.Thread(target=_serve_fd, args=(fd, stop_ev, state), daemon=True)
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
            check_roundtrip(cli, "rfc2217", uri, cmds, plugin=plugin)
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cli")
    ap.add_argument("--pty", action="store_true")
    ap.add_argument("--rfc2217", action="store_true")
    ap.add_argument("--rfc2217-ser2net", action="store_true")
    ap.add_argument("--plugin", default=None)
    ap.add_argument("--uri", default=None)
    args = ap.parse_args()

    if not args.pty and not args.rfc2217 and not args.rfc2217_ser2net:
        ap.error("pass --pty, --rfc2217, and/or --rfc2217-ser2net")

    if args.pty:
        slave_path, stop_ev, thr, master_fd, slave_fd = start_pty_responder()
        try:
            cmds = ["@ID?", "@SET media.darkness=29", "@GET media.darkness", "@STAT?"]
            check_roundtrip(args.cli, "pty", f"serial:{slave_path}@115200,8N1,none", cmds)
        finally:
            stop_ev.set()
            thr.join(timeout=2.0)
            os.close(master_fd)
            os.close(slave_fd)

    if args.rfc2217_ser2net:
        if not args.plugin:
            ap.error("--rfc2217-ser2net requires --plugin")
        check_rfc2217_ser2net(args.cli, os.path.abspath(args.plugin))

    if args.rfc2217:
        if not args.plugin or not args.uri:
            ap.error("--rfc2217 requires --plugin and --uri")
        cmds = ["@ID?", "@SET media.darkness=19", "@GET media.darkness", "@STAT?", "@RESET"]
        check_roundtrip(args.cli, "rfc2217", args.uri, cmds, plugin=os.path.abspath(args.plugin))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
