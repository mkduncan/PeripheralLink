#!/usr/bin/env python3
"""
Verify `pl-cli record` and `pl-cli replay`:
1. Records deterministic 6-exchange sessions against PL-REF-LP1 across
   sim-tcp, sim-serial, and sim-usb.
2. Independently recomputes FIPS 180-4 SHA-256 digests (`entries_sha256` and
   `payload_sha256`) using Python's hashlib and asserts exact match.
3. Replays each recording byte-for-byte against a fresh simulator instance.
4. Refuses tampered recordings (exit code 3, ok=false) across 4 tamper cases:
   - 1-nibble flip in Rx payload_hex
   - truncated footer line
   - appended trailing line after footer
   - forged valid footer hashes with mutated Rx payload_hex (caught by live replay mismatch)
5. Keeps every entry of a long session, and reads a reply with a line end and a
   pause in it to its recorded end, however long it takes.
6. Notices a reply to a last request that has none in the recording, and what
   has come beyond a recorded reply before the next request or at the end,
   unless an earlier request has no reply in the recording.
7. Accepts a device that answers several requests over TCP or a terminal faster
   than in the recording, where the recording shows that they were sent at once.
8. Records a long reply of several lines whole, also if the device pauses for
   20 ms after each line, with the 50 ms after which a reply is over by default
   and with 250 ms.
"""
import ctypes
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_cli_serve import _configure_raw_pty, write_verified_pairs_recording


def compute_hashes(raw_lines):
    body = "".join(line + "\n" for line in raw_lines[:-1]).encode("utf-8")
    entries_sha = hashlib.sha256(body).hexdigest()
    h = hashlib.sha256()
    for line in raw_lines[1:-1]:
        e = json.loads(line)
        payload = bytes.fromhex(e["payload_hex"])
        h.update(struct.pack(">BI", int(e["direction"]), len(payload)))
        h.update(payload)
    return entries_sha, h.hexdigest()


def run_cli(cli_exe, args, timeout=20):
    return subprocess.run(
        [cli_exe] + args,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def check_long_recording(cli_exe: str, tmp: Path) -> None:
    """600 commands make 1,200 entries. The first of them must still be there."""
    commands = [f"@SET media.darkness={n % 30}" for n in range(599)] + ["@ID?"]
    cmd_file = tmp / "long_cmds.txt"
    cmd_file.write_text("\n".join(commands) + "\n", encoding="utf-8")
    rec = tmp / "long.jsonl"
    r = run_cli(cli_exe, ["--json", "--commands", str(cmd_file), "record", str(rec), "sim-tcp:192.0.2.10:9100"], timeout=120)
    assert r.returncode == 0, f"{r.returncode} {r.stdout} {r.stderr}"
    entries = [json.loads(line) for line in rec.read_text(encoding="utf-8").splitlines()[1:-1]]
    sent = [bytes.fromhex(e["payload_hex"]).decode().strip() for e in entries if e["direction"] == 0]
    assert json.loads(r.stdout)["entries"] == len(entries) == 1200, f"{len(entries)} of 1200 entries kept"
    assert sent == commands, "the recording does not hold every command"


def check_reply_in_parts(cli_exe: str, tmp: Path) -> None:
    """The device sends the recorded reply, with a line end in the middle and a pause after it."""
    rec = tmp / "parts.jsonl"
    write_verified_pairs_recording(rec, [(b"STATUS\n", b"line 1\nline 2"), (b"BYE\n", b"end")])
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        def device() -> None:
            conn, _ = server.accept()
            with conn:
                conn.recv(100)
                conn.sendall(b"line 1\n")
                time.sleep(0.3)
                conn.sendall(b"line 2")
                conn.recv(100)
                conn.sendall(b"end")
                conn.recv(100)

        threading.Thread(target=device, daemon=True).start()
        r = run_cli(cli_exe, ["--json", "replay", str(rec), f"tcp:127.0.0.1:{server.getsockname()[1]}"])
    assert r.returncode == 0 and json.loads(r.stdout)["byte_exact"] is True, f"{r.returncode} {r.stdout}"


def check_slow_reply(cli_exe: str, tmp: Path) -> None:
    """The recorded reply takes longer than --timeout, but no pause in it does."""
    rec = tmp / "slow.jsonl"
    pieces = [bytes([65 + n]) * 100 for n in range(6)]
    write_verified_pairs_recording(rec, [(b"DUMP", b"".join(pieces))])
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        def device() -> None:
            conn, _ = server.accept()
            with conn:
                conn.recv(100)
                for piece in pieces:
                    time.sleep(0.3)
                    conn.sendall(piece)
                conn.recv(100)

        threading.Thread(target=device, daemon=True).start()
        r = run_cli(cli_exe, ["--json", "--timeout", "900", "replay", str(rec), f"tcp:127.0.0.1:{server.getsockname()[1]}"])
    assert r.returncode == 0 and json.loads(r.stdout)["byte_exact"] is True, f"{r.returncode} {r.stdout}"


def check_last_request_without_reply(cli_exe: str, tmp: Path) -> None:
    """The recording ends with a request that got no reply. A device that answers it is not the recorded one."""
    rec = tmp / "silence.jsonl"
    for scheme, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        write_verified_pairs_recording(rec, [(b"ID?", b"DEVICE"), (b"NOTE", b"")])
        lines = rec.read_text(encoding="utf-8").splitlines()
        del lines[-2]
        entries_sha, payload_sha = compute_hashes(lines)
        lines[-1] = json.dumps({**json.loads(lines[-1]), "entry_count": 3, "entries_sha256": entries_sha, "payload_sha256": payload_sha})
        rec.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        for answers in (False, True):
            with socket.socket(socket.AF_INET, kind) as server:
                server.bind(("127.0.0.1", 0))
                if scheme == "tcp":
                    server.listen(1)

                def device() -> None:
                    conn = server.accept()[0] if scheme == "tcp" else server
                    for reply in (b"DEVICE", b"what?" if answers else b""):
                        _, peer = conn.recvfrom(100)
                        if reply:
                            conn.sendall(reply) if scheme == "tcp" else conn.sendto(reply, peer)
                    if scheme == "tcp":
                        conn.recv(100)
                        conn.close()

                thread = threading.Thread(target=device, daemon=True)
                thread.start()
                r = run_cli(cli_exe, ["--json", "--timeout", "700", "replay", str(rec), f"{scheme}:127.0.0.1:{server.getsockname()[1]}"])
                thread.join(timeout=5)
            j = json.loads(r.stdout)
            if answers:
                assert r.returncode == 3 and j["byte_exact"] is False, f"{scheme}: the unrecorded reply went unnoticed: {j}"
                assert (j["mismatch_exchange"], j["mismatch_seq"], j["actual_hex"]) == (2, 3, b"what?".hex()), j
            else:
                assert r.returncode == 0 and j["exchanges_replayed"] == 2, f"{scheme}: {r.returncode} {j}"


def check_empty_datagram_is_an_answer(cli_exe: str, tmp: Path) -> None:
    """Over UDP a device can answer with an empty datagram. That is not the same as no answer."""
    silence, empty = tmp / "no-answer.jsonl", tmp / "empty-answer.jsonl"
    write_verified_pairs_recording(empty, [(b"NOTE", b"")])
    lines = empty.read_text(encoding="utf-8").splitlines()
    del lines[-2]
    entries_sha, payload_sha = compute_hashes(lines)
    lines[-1] = json.dumps({**json.loads(lines[-1]), "entry_count": 1, "entries_sha256": entries_sha, "payload_sha256": payload_sha})
    silence.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    for rec, answers, expected_rc in ((silence, False, 0), (silence, True, 3), (empty, True, 0)):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))

            def device() -> None:
                _, peer = server.recvfrom(100)
                if answers:
                    server.sendto(b"", peer)

            thread = threading.Thread(target=device, daemon=True)
            thread.start()
            r = run_cli(cli_exe, ["--json", "--timeout", "700", "replay", str(rec), f"udp:127.0.0.1:{server.getsockname()[1]}"])
            thread.join(timeout=5)
        j = json.loads(r.stdout)
        assert r.returncode == expected_rc and j["byte_exact"] is (expected_rc == 0), (rec.name, answers, r.returncode, j)
        if expected_rc == 3:
            assert (j["mismatch_exchange"], j["mismatch_seq"], j["actual_hex"]) == (1, 1, ""), j


def suspend(proc: subprocess.Popen, on: bool) -> None:
    if os.name == "nt":
        ntdll = ctypes.WinDLL("ntdll")
        (ntdll.NtSuspendProcess if on else ntdll.NtResumeProcess)(ctypes.c_void_p(int(proc._handle)))
    else:
        proc.send_signal(signal.SIGSTOP if on else signal.SIGCONT)
    time.sleep(0.1)


def check_surplus_is_a_mismatch(cli_exe: str, tmp: Path) -> None:
    """What a device sends beyond a recorded reply differs from the recording, even if it looks like the next reply."""
    block = b"x" * 512  # as much as is read at once
    cases = [
        ("tcp", [(b"A", block), (b"B", b"OK")], [block + b"OK"]),
        ("udp", [(b"A", b"one"), (b"B", b"two")], [b"one", b"two"]),
    ]
    # The same after the last request, where no next reply shows it.
    line = block[1:] + b"\n"
    cases += [
        ("tcp", [(b"A", line)], [line + b"OK\n"]),
        ("udp", [(b"A", b"one")], [b"one", b"two"]),
        ("udp", [(b"A", b"one")], [b"one", b""]),
    ]
    if os.name == "posix":
        cases.append(("pty", [(b"A", block), (b"B", b"OK")], [block + b"OK"]))
    wrong = []
    for transport, recorded, sent in cases:
        rec = tmp / "surplus.jsonl"
        write_verified_pairs_recording(rec, recorded)
        if transport == "pty":
            master, slave = os.openpty()
            _configure_raw_pty(slave)
            uri = f"serial:{os.ttyname(slave)}@115200,8N1,none"
        else:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM)
            server.bind(("127.0.0.1", 0))
            server.settimeout(20)
            uri = f"{transport}:127.0.0.1:{server.getsockname()[1]}"
            if transport == "tcp":
                server.listen(1)
        proc = subprocess.Popen([cli_exe, "--json", "--timeout", "2000", "replay", str(rec), uri], text=True, stdout=subprocess.PIPE)
        try:
            # The device answers the first request with all of this, and no other request. pl-cli stands still meanwhile, so
            # that all of it has come before the next request.
            if transport == "tcp":
                channel, _ = server.accept()
                assert channel.recv(1) == b"A"
                answer = channel.sendall
            elif transport == "udp":
                _, peer = server.recvfrom(100)
                answer = lambda data: server.sendto(data, peer)
            else:
                assert os.read(master, 1) == b"A"
                answer = lambda data: os.write(master, data)
            suspend(proc, True)
            for part in sent:
                answer(part)
            suspend(proc, False)
            j = json.loads(proc.communicate(timeout=20)[0])
        finally:
            proc.kill()
            proc.communicate()
            if transport == "pty":
                os.close(master)
                os.close(slave)
            else:
                server.close()
        first = recorded[0][1]
        got = (proc.returncode, j["byte_exact"], j.get("mismatch_exchange"), j.get("mismatch_byte_offset"), j.get("mismatch_seq"), j.get("expected_hex"), j.get("actual_hex"))
        if got != (3, False, 1, len(first), 2, first.hex(), b"".join(sent).hex()):
            wrong.append(f"{transport}, {len(recorded)} recorded, {[len(p) for p in sent]} bytes sent: {str(got[:5])}")
    assert not wrong, "; ".join(wrong)


def check_requests_sent_at_once(cli_exe: str, tmp: Path) -> None:
    """A program sent several requests at once: an answer that comes earlier than in the recording is no surplus."""
    rec = tmp / "at-once.jsonl"
    pairs, window = [], []
    for n in range(500):
        q, r = [b"Q%d.%d" % (n, i) for i in range(4)], [b"R%d.%d" % (n, i) for i in range(4)]
        pairs += [(q[0], []), (q[1], [r[0], r[1]])]
        window += [(q[0], []), (q[1], [r[0]]), (q[2], [r[1], r[2]]), (q[3], [r[3]])]
    cases = [
        ("two at once", pairs, b"R", b"", (0, True, None, None, None)),
        ("a window", window, b"R", b"", (0, True, None, None, None)),
        ("another answer", [(b"Qa", []), (b"Qb", [b"Rb"])], b"X", b"", (3, False, 2, 0, 3)),
        ("one answer too many", [(b"Qa", []), (b"Qb", [b"Ra"])], b"R", b"more", (3, False, 2, 2, 3)),
    ]
    wrong = []
    for name, recorded, answer, more, want in cases:
        write_verified_pairs_recording(rec, recorded)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(20)

            def device() -> None:  # answers each request at once, and the first one with `more` too
                for n in range(len(recorded)):
                    request, peer = server.recvfrom(100)
                    server.sendto(answer + request[1:], peer)
                    if n == 0 and more:
                        server.sendto(more, peer)

            thread = threading.Thread(target=device, daemon=True)
            thread.start()
            r = run_cli(cli_exe, ["--json", "--timeout", "5000", "replay", str(rec), f"udp:127.0.0.1:{server.getsockname()[1]}"])
            thread.join(20)
        j = json.loads(r.stdout)
        got = (r.returncode, j.get("byte_exact"), j.get("mismatch_exchange"), j.get("mismatch_byte_offset"), j.get("mismatch_seq"))
        if got != want:
            wrong.append(f"{name}: {got} instead of {want}")
    assert not wrong, "; ".join(wrong)


def check_early_replies_over_a_stream(cli_exe: str, tmp: Path) -> None:
    """The same over a stream, where two replies arrive as one. The recording shows where that can happen."""
    rec = tmp / "early.jsonl"
    several_lines = [(b"Q0\nQ1\n", b"R0\n"), (b"Q2\n", b"R1\nR2\n"), (b"Q3\n", b"R3\n")]
    several_entries = [(b"A", []), (b"B", b"1"), (b"C", b"23"), (b"D", b"4")]
    one_by_one = [(b"Q0\n", b"R0\n"), (b"Q1\n", b"R1\n")]
    passed = (0, True, None, None, None, None)
    # What the device waits for and then sends at once, and what replay says.
    cases = [
        ("several lines", several_lines, [(b"Q0\nQ1\n", b"R0\nR1\n"), (b"Q2\n", b"R2\n"), (b"Q3\n", b"R3\n")], passed),
        ("several entries", several_entries, [(b"AB", b"12"), (b"C", b"3"), (b"D", b"4")], passed),
        ("a part of the next reply", several_lines, [(b"Q0\nQ1\n", b"R0\nR"), (b"Q2\n", b"1\nR2\n"), (b"Q3\n", b"R3\n")], passed),
        ("one by one, as recorded", several_lines, [(b"Q0\nQ1\n", b"R0\n"), (b"Q2\n", b"R1\nR2\n"), (b"Q3\n", b"R3\n")], passed),
        ("another early reply", several_lines, [(b"Q0\nQ1\n", b"R0\nX1\n"), (b"Q2\n", b"")], (3, False, 2, 0, "52310a52320a", "58310a")),
        ("one reply too many", several_lines, [(b"Q0\nQ1\n", b"R0\nR1\n"), (b"Q2\n", b"R2\n"), (b"Q3\n", b"R3\nR4\n")],
         (3, False, 3, 3, "52330a", "52330a52340a")),
        ("a reply to the last request", [*several_lines[:2], (b"Q3\n", [])], [(b"Q0\nQ1\n", b"R0\nR1\nR2\nR3\n"), (b"Q2\nQ3\n", b"")],
         (3, False, 3, 0, "", "52330a")),
        ("every request has its reply", one_by_one, [(b"Q0\n", b"R0\nR1\n")], (3, False, 1, 3, "52300a", "52300a52310a")),
    ]
    wrong = []
    for transport in ["tcp", *(["pty"] if os.name == "posix" else [])]:
        for name, recorded, script, want in cases:
            write_verified_pairs_recording(rec, recorded)
            if transport == "tcp":
                server = socket.create_server(("127.0.0.1", 0))
                server.settimeout(20)
                uri = f"tcp:127.0.0.1:{server.getsockname()[1]}"
            else:
                master, slave = os.openpty()
                _configure_raw_pty(slave)
                uri = f"serial:{os.ttyname(slave)}@115200,8N1,none"

            def device() -> None:
                if transport == "tcp":
                    channel, _ = server.accept()
                    receive, send = channel.recv, channel.sendall
                else:
                    channel = None
                    receive, send = lambda size: os.read(master, size), lambda data: os.write(master, data)
                try:
                    for expected, answer in script:
                        got = b""
                        while len(got) < len(expected) and (more := receive(len(expected) - len(got))):
                            got += more
                        if got != expected:
                            return
                        send(answer)
                    done.wait(20)  # the connection stays open until replay has ended
                except OSError:
                    pass  # it has left
                finally:
                    if channel:
                        channel.close()

            done = threading.Event()
            thread = threading.Thread(target=device, daemon=True)
            thread.start()
            r = run_cli(cli_exe, ["--json", "--timeout", "2000", "replay", str(rec), uri])
            done.set()
            if transport == "tcp":
                thread.join(20)
                server.close()
            else:
                os.close(slave)
                thread.join(20)
                os.close(master)
            j = json.loads(r.stdout)
            got = (r.returncode, *(j.get(key) for key in ("byte_exact", "mismatch_exchange", "mismatch_byte_offset", "expected_hex", "actual_hex")))
            if got != want:
                wrong.append(f"{transport}, {name}: {got} instead of {want}")
    assert not wrong, "; ".join(wrong)


def check_many_short_exchanges(cli_exe: str, tmp: Path) -> None:
    """A device that answers as recorded passes, also if each reply comes in one piece right after its request."""
    rec = tmp / "short-exchanges.jsonl"
    write_verified_pairs_recording(rec, [(b"Q%d\n" % n, b"R%d\n" % n) for n in range(1000)])
    for transport in ("tcp", "udp"):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(20)

            def device() -> None:
                if transport == "tcp":
                    server.listen(1)
                    ready.set()
                    channel, _ = server.accept()
                    channel.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    with channel, channel.makefile("rb") as requests:
                        for request in requests:
                            channel.sendall(b"R" + request[1:])
                else:
                    ready.set()
                    for _ in range(1000):
                        request, peer = server.recvfrom(100)
                        server.sendto(b"R" + request[1:], peer)

            ready = threading.Event()
            thread = threading.Thread(target=device, daemon=True)
            thread.start()
            assert ready.wait(20)
            r = run_cli(cli_exe, ["--json", "replay", str(rec), f"{transport}:127.0.0.1:{server.getsockname()[1]}"])
            assert r.returncode == 0 and json.loads(r.stdout)["byte_exact"] is True, f"{transport}: {r.stdout[:300]}"
            thread.join(20)


def check_record_keeps_long_replies_whole(cli_exe: str, tmp: Path) -> None:
    """A reply of several lines that is longer than what is read at once belongs to its command, and replay then finds the same device."""
    reply = b"status\r\n" + b"x" * 1100 + b"\r\nready\r\n"
    rec, commands = tmp / "long-replies.jsonl", tmp / "long-replies.txt"
    commands.write_text("A\nB\nC\n", encoding="utf-8")
    with socket.create_server(("127.0.0.1", 0)) as server:

        def device() -> None:
            for _ in range(2):  # record, and then replay
                channel, _ = server.accept()
                with channel:
                    try:
                        while channel.recv(100):
                            channel.sendall(reply)
                    except OSError:
                        pass  # pl-cli has left without reading all

        threading.Thread(target=device, daemon=True).start()
        uri = f"tcp:127.0.0.1:{server.getsockname()[1]}"
        r = run_cli(cli_exe, ["--json", "record", str(rec), uri, "--commands", str(commands)])
        assert r.returncode == 0, (r.returncode, r.stdout)
        entries = [json.loads(line) for line in rec.read_text(encoding="utf-8").splitlines()[1:-1]]
        lengths = [len(e["payload_hex"]) // 2 for e in entries if e["direction"] == 1]
        assert lengths == [len(reply)] * 3, f"{lengths} instead of three replies of {len(reply)} bytes"
        r = run_cli(cli_exe, ["--json", "replay", str(rec), uri])
        assert r.returncode == 0, (r.returncode, r.stdout)


def check_record_waits_for_the_next_line(cli_exe: str, tmp: Path) -> None:
    """A device that pauses for 20 ms after each line: its reply belongs to its command as a whole."""
    # Use a profile with 250 ms idle_gap_ms so 25 ms VM/scheduler pauses do not falsely end a 20 ms multi-line reply.
    base_profile = Path(__file__).resolve().parent.parent / "profiles" / "reference-label-printer.json"
    prof_data = json.loads(base_profile.read_text(encoding="utf-8"))
    prof_data["session"]["idle_gap_ms"] = 250
    wide_prof = tmp / "pausing-profile.json"
    wide_prof.write_text(json.dumps(prof_data), encoding="utf-8")
    record_from_a_pausing_device(cli_exe, tmp, ["--profile-file", str(wide_prof)], 0.20)
    # Without a profile a reply is over after 50 ms. repeat_tests.py takes the processors away for longer than that.
    if "PL_TEST_UNDER_LOAD" not in os.environ:
        record_from_a_pausing_device(cli_exe, tmp, [], 0.04)


TRIES_WITH_PAUSES = 30


def record_from_a_pausing_device(cli_exe: str, tmp: Path, options: list[str], longest_valid_s: float) -> None:
    rec, commands = tmp / "pausing.jsonl", tmp / "pausing.txt"
    commands.write_text("A\nB\nC\n", encoding="utf-8")
    replies = [[letter + b" 1\r\n", letter + b" 2\r\n", letter + b" 3\r\n"] for letter in (b"A", b"B", b"C")]
    for transport in ["tcp", *(["pty"] if os.name == "posix" else [])]:
        longest_pause = 0.0
        for _ in range(TRIES_WITH_PAUSES):
            pauses = [0.0]
            if transport == "tcp":
                server = socket.create_server(("127.0.0.1", 0))
                server.settimeout(20)
                uri = f"tcp:127.0.0.1:{server.getsockname()[1]}"
            else:
                master, slave = os.openpty()
                _configure_raw_pty(slave)
                uri = f"serial:{os.ttyname(slave)}@115200,8N1,none"

            def device() -> None:
                if transport == "tcp":
                    channel, _ = server.accept()
                    channel.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    receive, send = channel.recv, channel.sendall
                else:
                    channel = None
                    receive, send = lambda size: os.read(master, size), lambda data: os.write(master, data)
                try:
                    for lines in replies:
                        got = b""
                        while not got.endswith(b"\n"):
                            more = receive(1)
                            if not more:
                                return
                            got += more
                        began = 0.0
                        for line in lines:
                            while began and time.monotonic() < began + 0.02:
                                pass  # macOS makes a sleep of 20 ms last up to 80
                            send(line)
                            now = time.monotonic()
                            pauses.append(now - began if began else 0.0)
                            began = now
                except OSError:
                    pass  # record has left
                finally:
                    if channel:
                        channel.close()

            thread = threading.Thread(target=device, daemon=True)
            thread.start()
            r = run_cli(cli_exe, ["--json", *options, "--timeout", "5000", "--commands", str(commands), "record", str(rec), uri])
            if transport == "tcp":
                thread.join(20)
                server.close()
            else:
                os.close(slave)
                thread.join(20)
                os.close(master)
            longest_pause = max(pauses)
            if longest_pause < longest_valid_s:
                break  # otherwise the device itself was held up for so long that its reply was over
        else:
            raise AssertionError(f"{transport} {options}: all {TRIES_WITH_PAUSES} tries are void. In the last one, the device paused for {longest_pause:.3f} s")
        assert r.returncode == 0, f"{transport}: {r}"
        got = [bytes.fromhex(e["payload_hex"]) for e in map(json.loads, rec.read_text(encoding="utf-8").splitlines()) if e.get("direction") == 1]
        assert got == [b"".join(lines) for lines in replies], f"{transport}: {got}"


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: test_cli_record_replay.py <path-to-pl-cli>", file=sys.stderr)
        return 2
    cli_exe = sys.argv[1]
    transports = [
        "sim-tcp:192.0.2.10:9100",
        "sim-serial:ref-lp1@115200,8N1,none",
        "sim-usb:usbprint:ref-lp1",
    ]

    with tempfile.TemporaryDirectory(prefix="pl_rec_replay_") as tmpdir:
        tmp = Path(tmpdir)
        for idx, uri in enumerate(transports):
            rec_path = tmp / f"session_{idx}.jsonl"
            r_rec = run_cli(cli_exe, ["--json", "record", str(rec_path), uri])
            assert r_rec.returncode == 0, f"record failed ({uri}): {r_rec.returncode} {r_rec.stdout} {r_rec.stderr}"
            rec_j = json.loads(r_rec.stdout)
            assert rec_j["ok"] is True
            assert rec_j["commands"] == 6
            assert rec_j["entries"] == 12
            assert rec_j["tx_bytes"] > 0 and rec_j["rx_bytes"] > 0

            raw = rec_path.read_bytes().decode("utf-8")
            assert raw.endswith("\n") and "\r\n" not in raw, "Expected LF-only JSONL"
            lines = raw[:-1].split("\n")
            assert len(lines) == 14, f"Expected 1 header + 12 entries + 1 footer, got {len(lines)}"
            hdr = json.loads(lines[0])
            ftr = json.loads(lines[-1])
            assert hdr["record_type"] == "pl_session_header"
            assert hdr["format_version"] == 1
            assert ftr["record_type"] == "pl_session_footer"
            assert ftr["entry_count"] == 12

            for e_line in lines[1:-1]:
                e = json.loads(e_line)
                assert e["redacted"] is False, f"Unexpected redaction in reference session: {e}"

            exp_esha, exp_psha = compute_hashes(lines)
            assert exp_esha == ftr["entries_sha256"] == rec_j["entries_sha256"], "entries_sha256 mismatch"
            assert exp_psha == ftr["payload_sha256"] == rec_j["payload_sha256"], "payload_sha256 mismatch"

            r_rep = run_cli(cli_exe, ["--json", "replay", str(rec_path)])
            assert r_rep.returncode == 0, f"replay failed ({uri}): {r_rep.returncode} {r_rep.stdout} {r_rep.stderr}"
            rep_j = json.loads(r_rep.stdout)
            assert rep_j["ok"] is True
            assert rep_j["byte_exact"] is True
            assert rep_j["exchanges_replayed"] == 6
            assert rep_j["entries_verified"] == 12
            assert rep_j["entries_sha256"] == exp_esha
            assert rep_j["payload_sha256"] == exp_psha

        # Tamper tests against the first recorded session
        base_lines = (tmp / "session_0.jsonl").read_bytes().decode("utf-8")[:-1].split("\n")

        # 1. Flip one nibble in the first Rx payload_hex
        t1_lines = list(base_lines)
        rx_entry = json.loads(t1_lines[2])
        ph = rx_entry["payload_hex"]
        rx_entry["payload_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
        t1_lines[2] = json.dumps(rx_entry, separators=(",", ":"))
        t1 = tmp / "tamper_flip.jsonl"
        t1.write_bytes(("\n".join(t1_lines) + "\n").encode("utf-8"))
        r1 = run_cli(cli_exe, ["--json", "replay", str(t1)])
        assert r1.returncode == 3, f"Expected exit 3 on flipped nibble, got {r1.returncode}: {r1.stdout}"
        assert json.loads(r1.stdout)["ok"] is False

        # 2. Truncated footer
        t2 = tmp / "tamper_no_footer.jsonl"
        t2.write_bytes(("\n".join(base_lines[:-1]) + "\n").encode("utf-8"))
        r2 = run_cli(cli_exe, ["--json", "replay", str(t2)])
        assert r2.returncode == 3, f"Expected exit 3 on missing footer, got {r2.returncode}: {r2.stdout}"
        assert json.loads(r2.stdout)["ok"] is False

        # 3. Trailing garbage line appended after footer
        t3 = tmp / "tamper_trailing.jsonl"
        t3.write_bytes(("\n".join(base_lines + ["{}"]) + "\n").encode("utf-8"))
        r3 = run_cli(cli_exe, ["--json", "replay", str(t3)])
        assert r3.returncode == 3, f"Expected exit 3 on trailing line, got {r3.returncode}: {r3.stdout}"
        assert json.loads(r3.stdout)["ok"] is False

        # 4. Forged valid SHA-256 footer with mutated Rx payload (caught by live replay mismatch)
        t4_lines = list(base_lines)
        rx4 = json.loads(t4_lines[2])
        rx4["payload_hex"] = bytes(b"FORGED\r\n").hex()
        t4_lines[2] = json.dumps(rx4, separators=(",", ":"))
        new_esha, new_psha = compute_hashes(t4_lines)
        ftr4 = json.loads(t4_lines[-1])
        ftr4["entries_sha256"] = new_esha
        ftr4["payload_sha256"] = new_psha
        t4_lines[-1] = json.dumps(ftr4, separators=(",", ":"))
        t4 = tmp / "tamper_forged_hash.jsonl"
        t4.write_bytes(("\n".join(t4_lines) + "\n").encode("utf-8"))
        r4_txt = run_cli(cli_exe, ["replay", str(t4)])
        assert r4_txt.returncode == 3, f"Expected exit 3 on human forged-hash mismatch, got {r4_txt.returncode}: {r4_txt.stdout}"
        assert "exchange 1, byte offset 0" in r4_txt.stdout, f"Missing human mismatch detail: {r4_txt.stdout!r}"
        r4 = run_cli(cli_exe, ["--json", "replay", str(t4)])
        assert r4.returncode == 3, f"Expected exit 3 on forged-hash live mismatch, got {r4.returncode}: {r4.stdout}"
        j4 = json.loads(r4.stdout)
        assert j4["ok"] is False and j4.get("byte_exact") is False, f"Expected byte_exact=false: {j4}"
        assert j4.get("mismatch_exchange") == 1 and j4.get("mismatch_byte_offset") == 0, j4
        assert "exchange 1, byte offset 0" in j4.get("error", ""), j4

        # 4b. Second-exchange non-zero byte offset mismatch (exchange 2, byte offset 4)
        t4b_lines = list(base_lines)
        rx4b = json.loads(t4b_lines[4])
        orig4b = bytearray(bytes.fromhex(rx4b["payload_hex"]))
        assert len(orig4b) > 4, f"Expected second reply > 4 bytes, got {orig4b!r}"
        orig4b[4] ^= 0x01
        rx4b["payload_hex"] = bytes(orig4b).hex()
        t4b_lines[4] = json.dumps(rx4b, separators=(",", ":"))
        esha4b, psha4b = compute_hashes(t4b_lines)
        ftr4b = json.loads(t4b_lines[-1])
        ftr4b["entries_sha256"] = esha4b
        ftr4b["payload_sha256"] = psha4b
        t4b_lines[-1] = json.dumps(ftr4b, separators=(",", ":"))
        t4b = tmp / "tamper_forged_ex2_off4.jsonl"
        t4b.write_bytes(("\n".join(t4b_lines) + "\n").encode("utf-8"))
        r4b_txt = run_cli(cli_exe, ["replay", str(t4b)])
        assert r4b_txt.returncode == 3, f"Expected exit 3 on ex2/off4 human mismatch, got {r4b_txt.returncode}: {r4b_txt.stdout}"
        assert "exchange 2, byte offset 4" in r4b_txt.stdout, f"Missing human mismatch detail: {r4b_txt.stdout!r}"
        r4b = run_cli(cli_exe, ["--json", "replay", str(t4b)])
        assert r4b.returncode == 3, f"Expected exit 3 on ex2/off4 json mismatch, got {r4b.returncode}: {r4b.stdout}"
        j4b = json.loads(r4b.stdout)
        assert j4b["ok"] is False and j4b.get("byte_exact") is False, j4b
        assert j4b.get("mismatch_exchange") == 2 and j4b.get("mismatch_byte_offset") == 4, j4b
        assert "exchange 2, byte offset 4" in j4b.get("error", ""), j4b

        # 5. User-supplied --commands file (N=3 commands != default 6)
        cmd3 = tmp / "user_cmds.txt"
        cmd3.write_bytes(b"@ID?\n\n@SET media.darkness=27\r\n@GET media.darkness\n")
        rec3 = tmp / "session_cmd3.jsonl"
        r_c3 = run_cli(cli_exe, ["--json", "--commands", str(cmd3), "record", str(rec3), transports[0]])
        assert r_c3.returncode == 0, f"--commands record failed: {r_c3.returncode} {r_c3.stdout} {r_c3.stderr}"
        j_c3 = json.loads(r_c3.stdout)
        assert j_c3["ok"] is True and j_c3["commands"] == 3 and j_c3["entries"] == 6, j_c3
        r_c3_rep = run_cli(cli_exe, ["--json", "replay", str(rec3)])
        assert r_c3_rep.returncode == 0, f"--commands replay failed: {r_c3_rep.returncode} {r_c3_rep.stdout}"
        j_c3_rep = json.loads(r_c3_rep.stdout)
        assert j_c3_rep["ok"] is True and j_c3_rep["byte_exact"] is True and j_c3_rep["exchanges_replayed"] == 3, j_c3_rep

        # Empty and missing --commands files exit 2
        empty_cmd = tmp / "empty_cmds.txt"
        empty_cmd.write_bytes(b"\n\r\n")
        assert run_cli(cli_exe, ["--json", "--commands", str(empty_cmd), "record", str(tmp / "e.jsonl"), transports[0]]).returncode == 2
        assert run_cli(cli_exe, ["--json", "--commands", str(tmp / "missing_cmds.txt"), "record", str(tmp / "m.jsonl"), transports[0]]).returncode == 2

        failures = []
        for check in (check_long_recording, check_reply_in_parts, check_slow_reply, check_last_request_without_reply, check_empty_datagram_is_an_answer,
                      check_surplus_is_a_mismatch, check_requests_sent_at_once, check_early_replies_over_a_stream, check_many_short_exchanges,
                      check_record_keeps_long_replies_whole, check_record_waits_for_the_next_line):
            try:
                check(cli_exe, tmp)
            except AssertionError as exc:
                failures.append(f"{check.__name__}: {exc}")
        assert not failures, "\n".join(failures)

    print("CLI_RECORD_REPLAY_PASSED (transports=3, exchanges=6, user_commands=3, tamper_cases=4, long_recording=1200, reply_in_parts=ok, slow_reply=ok, unrecorded_reply=noticed, surplus=noticed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
