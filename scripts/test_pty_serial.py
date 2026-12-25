#!/usr/bin/env python3
"""
Verify native POSIX serial transport via a real pseudo-terminal (PTY) on
macOS and Linux by running `pl-cli send` against an independent PTY responder.

Accepts when `pl-cli` returns exit code 0 and replies `OK media.darkness=29`.
"""
from __future__ import annotations

import json
import os
import pty
import select
import subprocess
import sys
import termios
import threading


def start_pty_responder():
    master_fd, slave_fd = pty.openpty()
    slave_path = os.ttyname(slave_fd)
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG)
    attrs[0] &= ~(termios.ICRNL | termios.IXON | termios.IXOFF)
    attrs[1] &= ~termios.OPOST
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

    stop_ev = threading.Event()
    state = {"darkness": 12}

    def serve():
        buf = bytearray()
        while not stop_ev.is_set():
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if not r:
                continue
            try:
                chunk = os.read(master_fd, 1024)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            while b"\n" in buf:
                idx = buf.index(b"\n")
                raw_line = bytes(buf[:idx]).rstrip(b"\r").decode("utf-8", errors="replace")
                del buf[: idx + 1]
                if raw_line == "@ID?":
                    reply = "PL-REF-LP1,PTY-RESPONDER,0.10.0\r\n"
                elif raw_line.startswith("@SET media.darkness="):
                    val = raw_line.split("=", 1)[1].strip()
                    state["darkness"] = val
                    reply = f"OK media.darkness={val}\r\n"
                elif raw_line == "@GET media.darkness":
                    reply = f"media.darkness={state['darkness']}\r\n"
                else:
                    reply = f"ECHO {raw_line}\r\n"
                os.write(master_fd, reply.encode("utf-8"))

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return slave_path, stop_ev, t, master_fd, slave_fd


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_pty_serial.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    cli = sys.argv[1]
    slave_path, stop_ev, thr, master_fd, slave_fd = start_pty_responder()
    try:
        uri = f"serial:{slave_path}@115200,8N1,none"
        proc = subprocess.run(
            [cli, "--json", "send", uri, "@SET media.darkness=29"],
            text=True,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode != 0:
            print(f"FAIL: pl-cli exit={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}", file=sys.stderr)
            return 1
        data = json.loads(proc.stdout)
        reply = str(data.get("reply") or data.get("response") or proc.stdout)
        if not data.get("ok") or "OK media.darkness=29" not in reply:
            print(f"FAIL: unexpected reply from pl-cli: {proc.stdout!r}", file=sys.stderr)
            return 1
        print(f"PTY_SERIAL_OK slave={slave_path} reply=OK media.darkness=29")
        return 0
    finally:
        stop_ev.set()
        thr.join(timeout=2.0)
        os.close(master_fd)
        os.close(slave_fd)


if __name__ == "__main__":
    raise SystemExit(main())
