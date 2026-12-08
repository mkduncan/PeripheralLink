#!/usr/bin/env python3
"""
Independent Oracle Test (V2 Real OS Loopback TCP).
Launches `pl-cli simulate <port> <ms>` as an out-of-process V2 device host and
communicates with it using Python's standard `socket` module (zero SDK client code).
"""
import socket
import subprocess
import sys
import time

def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def main():
    cli_path = sys.argv[1]
    port = pick_free_port()
    proc = subprocess.Popen([cli_path, "simulate", str(port), "3000"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # Connect with bounded retry until server starts listening
        sock = None
        for _ in range(40):
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                break
            except OSError:
                time.sleep(0.05)
        if sock is None:
            print("FAIL: could not connect independent Python oracle to V2 TCP server", file=sys.stderr)
            return 1

        with sock:
            sock.settimeout(1.0)
            sock.sendall(b"@ID?\r\n")
            id_reply = sock.recv(1024).decode("utf-8", errors="replace")
            assert "PL-REF-LP1" in id_reply, f"Unexpected @ID? reply: {id_reply!r}"

            sock.sendall(b"@SET media.darkness=27\r\n")
            set_reply = sock.recv(1024).decode("utf-8", errors="replace")
            assert "OK media.darkness=27" in set_reply, f"Unexpected @SET reply: {set_reply!r}"

            sock.sendall(b"@GET media.darkness\r\n")
            get_reply = sock.recv(1024).decode("utf-8", errors="replace")
            assert "media.darkness=27" in get_reply, f"Unexpected @GET reply: {get_reply!r}"

            sock.sendall(b"@PRINT 3\r\n")
            prt_reply = sock.recv(1024).decode("utf-8", errors="replace")
            assert "OK PRINTED 3" in prt_reply, f"Unexpected @PRINT reply: {prt_reply!r}"

        print(f"INDEPENDENT PYTHON ORACLE V2 TCP PASSED on 127.0.0.1:{port} (reply={id_reply.strip()})")
        return 0
    finally:
        proc.wait(timeout=5)

if __name__ == "__main__":
    sys.exit(main())
