#!/usr/bin/env python3
"""
Verify fields that grow, counters, and the commands that find, show and remove rules
(`pl-cli recording allow --max-length`, `--count-from`, `--learn`, `show`, `forbid`, `diff`)
over TCP, UDP, and on POSIX a terminal.

Usage: test_cli_growing.py <path-to-pl-cli> [--old-cli <path-to-v0.12.0-pl-cli>]
"""
from __future__ import annotations

import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_cli_rules import crc16_ccitt_false, make_scale_rep, make_scale_req, run_cli, verify_old_cli_refuses
from test_cli_serve import FaultClient, LoopServer, _configure_raw_pty, run_with_faults, write_verified_pairs_recording

WAIT_S = 15.0
MEMORY_LIMIT = 256 * 1024 * 1024


def signed(body: str) -> bytes:
    data = body.encode("ascii")
    return data + f"{crc16_ccitt_false(data):04X}\r\n".encode("ascii")


def make_req(seq: int) -> bytes:
    return signed(f"JOB? SEQ={seq} C=")


def make_rep(seq: int, jobs: int | str) -> bytes:
    return signed(f"SEQ={seq} JOBS={jobs} OK C=")


def ok_json(cli_exe: str, *args: str) -> dict:
    r = run_cli(cli_exe, ["--json", *args], timeout=120)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout)


def allow_growing(cli_exe: str, rec: Path) -> None:
    crc = ["--after", "C=", "--length", "4", "--kind", "checksum", "--algorithm", "crc16", "--encoding", "hex_upper", "--cover-offset", "0"]
    for rule in (
        ["--direction", "tx", "--after", "SEQ=", "--kind", "digits", "--max-length", "4"],
        ["--direction", "tx", *crc],
        ["--direction", "rx", "--after", "SEQ=", "--kind", "digits", "--max-length", "4", "--from-request", "9"],
        ["--direction", "rx", "--after", "JOBS=", "--kind", "digits", "--max-length", "4", "--count-from", "9995"],
        ["--direction", "rx", *crc],
    ):
        done = ok_json(cli_exe, "recording", "allow", str(rec), *rule)
        assert done["format_version"] == 3, done


def record_growing(cli_exe: str, rec: Path, transport: str, exchanges: int) -> None:
    write_verified_pairs_recording(rec, [(make_req(n), make_rep(n, 8 + n)) for n in range(1, exchanges + 1)],
                                   target_uri=f"{'udp' if transport == 'udp' else 'tcp'}:127.0.0.1:9100", profile_id="counter-test")
    allow_growing(cli_exe, rec)


def replay_against(cli_exe: str, rec: Path, transport: str, replies: list[bytes]) -> tuple[int, dict]:
    """Replay `rec` against a device that answers each line with the next of `replies`."""
    if transport == "pty":
        master, slave = os.openpty()
        _configure_raw_pty(master)
        _configure_raw_pty(slave)
        uri = f"serial:{os.ttyname(slave)}@115200,8N1,none"
    else:
        device = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM)
        device.bind(("127.0.0.1", 0))
        device.settimeout(WAIT_S)
        uri = f"{transport}:127.0.0.1:{device.getsockname()[1]}"
        if transport == "tcp":
            device.listen(1)

    def answer() -> None:
        channel = device.accept()[0] if transport == "tcp" else None
        try:
            for reply in replies:
                if transport == "udp":
                    device.sendto(reply, device.recvfrom(4096)[1])
                    continue
                got = b""
                while not got.endswith(b"\n"):
                    if channel:
                        channel.settimeout(WAIT_S)
                        more = channel.recv(1)
                    else:
                        more = os.read(master, 1) if select.select([master], [], [], WAIT_S)[0] else b""
                    if not more:
                        return
                    got += more
                if channel:
                    channel.sendall(reply)
                else:
                    os.write(master, reply)
            if channel:
                channel.recv(1)  # until the program leaves
        except OSError:
            pass  # the program has left
        finally:
            if channel:
                channel.close()

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    try:
        r = run_cli(cli_exe, ["--json", "--timeout", "10000", "replay", str(rec), uri])
    finally:
        thread.join(WAIT_S + 5)
        if transport == "pty":
            os.close(slave)
            os.close(master)
        else:
            device.close()
    return r.returncode, json.loads(r.stdout)


def test_replay(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = tmp / f"grow-replay-{transport}.jsonl"
    record_growing(cli_exe, rec, transport, 2)
    for first, second in ((9, 10), (123, 1234), (1, 9999)):
        code, said = replay_against(cli_exe, rec, transport, [make_rep(1, first), make_rep(2, second)])
        assert code == 0 and said["ok"] is True, (transport, first, second, said)
        assert said["byte_exact"] is ((first, second) == (9, 10)), (transport, first, second, said)  # as recorded

    wrong_crc = bytearray(make_rep(2, 1234))
    wrong_crc[-3] = ord("0") if wrong_crc[-3] != ord("0") else ord("1")
    for reply, kind in (
        (bytes(wrong_crc), "checksum"),
        (b"SEQ=2 JOBS=1234\r\n", "digits"),  # ends without the space that ends the number
        (make_rep(2, 12345), "digits"),
        (make_rep(2, ""), "digits"),
        (make_rep(2, "1x"), "digits"),
    ):
        code, said = replay_against(cli_exe, rec, transport, [make_rep(1, 10), reply])
        assert code == 3 and said["mismatch_exchange"] == 2 and said["rule"]["kind"] == kind, (transport, reply, code, said)


def test_serve(cli_exe: str, tmp: Path, transport: str) -> None:
    rec = tmp / f"grow-serve-{transport}.jsonl"
    record_growing(cli_exe, rec, transport, 1)
    # Twenty clients one after another: the number rises over all of them, and starts again at zero after 9999.
    with LoopServer(cli_exe, rec, transport, "--count", "20", timeout_ms=20000) as server:
        for n in range(20):
            seq = 7 * 3 ** (n % 7)  # one to four digits
            expected = make_rep(seq, (9995 + n) % 10000)
            client = FaultClient(server.ready)
            got = b"".join(client.ask(make_req(seq), len(expected), wait_s=WAIT_S))
            assert got == expected, (transport, n, got, expected, client.ended)
            if transport == "udp" and n == 3:  # a repeated request gets the same number, and does not count
                again = b"".join(client.ask(make_req(seq), len(expected), wait_s=WAIT_S))
                assert again == expected, (n, again, expected)
            client.close()
        code, lines, summary = server.finish()
        assert code == 0 and len(lines) == summary["clients_complete"] == 20, (transport, code, lines, summary)

    two = tmp / f"grow-serve-two-{transport}.jsonl"
    record_growing(cli_exe, two, transport, 2)
    if transport != "udp":
        # Both requests in one piece: the device must not take a part of the second for the first.
        expected = make_rep(1234, 9995) + make_rep(5, 9996)

        def both_at_once(client: FaultClient) -> None:
            got = b"".join(client.ask(make_req(1234) + make_req(5), len(expected), wait_s=WAIT_S))
            assert got == expected, (transport, got, expected, client.ended)

        code, said = run_with_faults(cli_exe, two, transport, [], both_at_once, timeout_ms=20000)
        assert code == 0 and said["ok"] is True, (transport, code, said)

        # A field may be long. Its bytes come one at a time, because the next request may follow its end at once.
        long_field = tmp / f"grow-serve-long-{transport}.jsonl"
        write_verified_pairs_recording(long_field, [(b"9;", b"FIRST\n"), (b"8;", b"SECOND\n")], target_uri="tcp:127.0.0.1:9100")
        for exchange in ("1", "2"):
            ok_json(cli_exe, "recording", "allow", str(long_field), "--exchange", exchange, "--direction", "tx",
                    "--offset", "0", "--length", "1", "--kind", "digits", "--max-length", "65536")

        def long_numbers(client: FaultClient) -> None:
            started = time.monotonic()
            requests = b"7" * 65536 + b";" + b"6" * 65536 + b";"
            if transport == "pty":
                while requests:  # the terminal takes no more until the program has read some of it
                    assert select.select([], [client.fd], [], WAIT_S)[1], (transport, len(requests), client.ended)
                    requests = requests[os.write(client.fd, requests[:1024]):]
            else:
                client.sock.settimeout(WAIT_S)
                client.sock.sendall(requests)
            got = b"".join(client.ask(b"", 13, wait_s=WAIT_S))
            assert got == b"FIRST\nSECOND\n", (transport, got, client.ended)
            print(f"LONG_FIELD_OK transport={transport} bytes=131074 seconds={time.monotonic() - started:.2f}")

        code, said = run_with_faults(cli_exe, long_field, transport, [], long_numbers, timeout_ms=20000)
        assert code == 0 and said["ok"] is True, (transport, code, said)

    # The digest comes after the number, and the fault after the digest.
    def damaged(client: FaultClient) -> None:
        good = make_rep(42, 9995)
        got = b"".join(client.ask(make_req(42), len(good), wait_s=WAIT_S))
        assert len(got) == len(good) and got != good, (transport, got)

    run_with_faults(cli_exe, rec, transport, ["--fault", "byte_corruption", "--max-activations", "1"], damaged, timeout_ms=20000)

    wrong_crc = bytearray(make_req(1234))
    wrong_crc[-3] = ord("0") if wrong_crc[-3] != ord("0") else ord("1")
    for request, kind in ((bytes(wrong_crc), "checksum"), (b"JOB? SEQ=1234\r\n", "digits"), (make_req(12345), "digits")):
        # A first datagram that does not fit may be from anybody, so the fault is in the second request.
        def wrong_second(client: FaultClient) -> None:
            good = make_rep(1, 9995)
            assert b"".join(client.ask(make_req(1), len(good), wait_s=WAIT_S)) == good, client.ended
            client.ask(request, 1, wait_s=1.0)

        code, said = run_with_faults(cli_exe, two, transport, [], wrong_second, timeout_ms=20000)
        assert code == 3 and said["mismatch_exchange"] == 2 and said["rule"]["kind"] == kind, (transport, request, code, said)


def test_refused_rules(cli_exe: str, tmp: Path) -> None:
    rec = tmp / "refused.jsonl"
    write_verified_pairs_recording(rec, [(b"N=1\n", b"N=12A;X=9 1")], target_uri="tcp:127.0.0.1:9100")
    before = rec.read_bytes()
    for rule in (
        ["--after", "X=9 ", "--kind", "digits", "--max-length", "3"],  # nothing ends it
        ["--after", "N=", "--length", "1", "--kind", "digits", "--max-length", "3", "--direction", "rx"],  # a digit would end it
        ["--after", "N=", "--length", "2", "--kind", "hex", "--max-length", "3", "--direction", "rx"],  # and here the A
        ["--after", "X=", "--kind", "digits", "--max-length", "1", "--min-length", "2"],
        ["--after", "X=", "--kind", "digits", "--min-length", "1"],
        ["--after", "X=", "--kind", "digits", "--max-length", "70000"],
        ["--after", "X=", "--kind", "any", "--max-length", "3"],
        ["--after", "X=", "--kind", "any", "--length", "1", "--count-from", "5"],
        ["--after", "N=", "--direction", "tx", "--kind", "digits", "--max-length", "3", "--count-from", "5"],
    ):
        r = run_cli(cli_exe, ["--json", "recording", "allow", str(rec), *rule])
        assert r.returncode == 2 and rec.read_bytes() == before, (rule, r.returncode, r.stdout, r.stderr)


def learn(cli_exe: str, code: int, *args: str) -> dict:
    r = run_cli(cli_exe, ["--json", "recording", "allow", "--learn", *args])
    assert r.returncode == code, (args, r.returncode, r.stdout, r.stderr)
    said = json.loads(r.stdout)
    assert said["ok"] is (code == 0) and (said["unexplained"] == []) is (code == 0), said
    return said


def fields(said: dict) -> list[tuple]:
    """Exchange, side, the bytes of the first recording, kind, whether it grows, and what fills it."""
    return [(r["exchange"], r["direction"], bytes.fromhex(r["first_hex"]), r["rule"]["kind"], "max_length" in r["rule"], r["rule"].get("fill"))
            for r in sorted(said["rules"], key=lambda r: (r["exchange"], r["direction"], r["entry"], r["rule"]["offset"]))]


def test_learn(cli_exe: str, tmp: Path) -> None:
    # The printer of the README: its counters pass from one digit to three.
    state = ["--virtual-state", str(tmp / "learn-state.json")]
    ok_json(cli_exe, *state, "virtual", "create", "sim-tcp:192.0.2.10:9100", "--name", "lp", "--firmware", "1.0.0")
    ok_json(cli_exe, *state, "virtual", "create", "sim-tcp:192.0.2.10:9100", "--name", "lp-new", "--firmware", "1.1.0")
    commands = tmp / "learn-commands.txt"
    commands.write_text("@ID?\n@PRINT 1\n@STAT?\n", encoding="utf-8")

    def record(name: str, device: str = "lp") -> str:
        ok_json(cli_exe, *state, "--commands", str(commands), "record", str(tmp / name), device)
        return str(tmp / name)

    three = [record("printer-1.jsonl"), record("printer-2.jsonl")]
    ok_json(cli_exe, *state, "send", "lp", "@PRINT 8")
    three.append(record("printer-3.jsonl"))
    nothing = learn(cli_exe, 0, *three)
    assert "file" not in nothing and len(list(tmp.glob("printer-*"))) == 3, nothing
    assert all(kind == "digits" and grows for _, _, _, kind, grows, _ in fields(nothing)), nothing
    assert {(e, d) for e, d, *_ in fields(nothing)} >= {(3, "rx")}, nothing
    learned = tmp / "learned.jsonl"
    said = learn(cli_exe, 0, *three, "--output", str(learned))
    assert said["file"] == str(learned) and said["format_version"] == 3, said
    ok_json(cli_exe, *state, "send", "lp", "@PRINT 100")
    fourth = record("printer-4.jsonl")
    assert ok_json(cli_exe, "recording", "diff", str(learned), fourth)["equal"] is True

    # An output that is one of the recordings is refused.
    before = Path(three[1]).read_bytes()
    r = run_cli(cli_exe, ["--json", "recording", "allow", "--learn", *three, "--output", three[1]])
    assert r.returncode == 2 and Path(three[1]).read_bytes() == before, (r.returncode, r.stdout)

    # A new firmware is named, not marked, and the file is written all the same.
    other = record("firmware.jsonl", "lp-new")
    named = tmp / "named.jsonl"
    said = learn(cli_exe, 3, three[0], other, "--output", str(named))
    assert named.exists() and [(u["exchange"], u["direction"]) for u in said["unexplained"]] == [(1, "rx")], said
    left = said["unexplained"][0]
    assert b"1.0.0" in bytes.fromhex(left["first_hex"]) and b"1.1.0" in bytes.fromhex(left["other_hex"]), said
    assert all(exchange != 1 for exchange, *_ in fields(said)), said

    # The scale of the rules test: number, clock, weight, and CRC-16 are whole fields, and the reply repeats the number.
    def scale(name: str, seq: int, clock: str, weight: str) -> str:
        path = tmp / f"scale-{name}.jsonl"
        write_verified_pairs_recording(path, [(make_scale_req(seq), make_scale_rep(seq, clock, weight))], target_uri="tcp:127.0.0.1:9100")
        return str(path)

    scales = [scale("1", 1, "09:15:00", "010.00"), scale("2", 2, "09:15:07", "010.25"), scale("3", 13, "09:16:01", "099.75")]
    said = learn(cli_exe, 0, *scales, "--output", str(tmp / "scale-learned.jsonl"))
    found = fields(said)
    assert (1, "tx", b"0001", "digits", False, None) in found and (1, "rx", b"0001", "digits", False, "request") in found, found
    assert sum(kind == "checksum" and len(first) == 4 for _, _, first, kind, *_ in found) == 2, found
    marked = b"".join(first for _, side, first, kind, *_ in found if side == "rx" and kind != "checksum")
    assert marked == b"000109150001000", (marked, found)
    fourth = scale("4", 9041, "23:59:58", "734.02")
    assert ok_json(cli_exe, "recording", "diff", str(tmp / "scale-learned.jsonl"), fourth)["equal"] is True

    # One recording is one exchange longer.
    longer = tmp / "longer.jsonl"
    write_verified_pairs_recording(longer, [(make_scale_req(1), make_scale_rep(1, "09:15:00", "010.00")), (b"BYE\r\n", b"OK\r\n")],
                                   target_uri="tcp:127.0.0.1:9100")
    learn(cli_exe, 3, scales[0], str(longer))
    assert run_cli(cli_exe, ["recording", "allow", "--learn", scales[0]]).returncode == 2


def test_show_and_forbid(cli_exe: str, tmp: Path) -> None:
    rec = tmp / "shown.jsonl"
    ok_json(cli_exe, "record", str(rec), "sim-tcp:192.0.2.10:9100")
    original = rec.read_bytes()
    ok_json(cli_exe, "recording", "allow", str(rec), "--after", "FW=", "--length", "5", "--kind", "any")
    ok_json(cli_exe, "recording", "allow", str(rec), "--after", "JOBS=", "--kind", "digits", "--max-length", "6")
    shown = ok_json(cli_exe, "recording", "show", str(rec))
    ruled = [e for e in shown["entries"] if e["rules"]]
    assert shown["format_version"] == 3 and shown["rule_count"] == sum(len(e["rules"]) for e in ruled) >= 2, shown
    assert len(shown["entries"]) == 12 and shown["exchange_count"] == 6, shown
    plain = run_cli(cli_exe, ["recording", "show", str(rec)]).stdout
    assert "FW=1.0.0" in plain and plain.count("\n") >= 12 + shown["rule_count"], plain

    for entry in ruled:
        for rule in entry["rules"]:
            assert rec.read_bytes() != original
            where = ["--entry", str(entry["entry"])] if entry is ruled[0] else ["--exchange", str(entry["exchange"]), "--direction", entry["direction"]]
            ok_json(cli_exe, "recording", "forbid", str(rec), *where, "--offset", str(rule["offset"]))
    assert rec.read_bytes() == original, "removing the last rule must give back the recording of format 1"
    for wrong in (["--exchange", "1", "--direction", "rx", "--offset", "0"], ["--entry", "2"], ["--exchange", "99", "--direction", "rx", "--offset", "0"]):
        assert run_cli(cli_exe, ["recording", "forbid", str(rec), *wrong]).returncode == 2, wrong
    assert rec.read_bytes() == original

    # A redacted entry stays redacted.
    lines = original.decode("utf-8").splitlines()
    secret = json.loads(lines[1])
    secret["redacted"], secret["payload_hex"] = True, b"[REDACTED]".hex()
    rec.write_text("\n".join([lines[0], json.dumps(secret, separators=(",", ":")), *lines[2:]]) + "\n", encoding="utf-8", newline="\n")
    ok_json(cli_exe, "recording", "seal", str(rec), "--accept-edited-bytes")
    first = ok_json(cli_exe, "recording", "show", str(rec))["entries"][0]
    assert first["redacted"] is True and bytes.fromhex(first["payload_hex"]) == b"[REDACTED]", first


def peak_memory_of(cli_exe: str, args: list[str]) -> tuple[int, str, int]:
    """Exit code, output, and the largest working set of one run."""
    with tempfile.TemporaryFile() as out, subprocess.Popen([cli_exe, *args], stdout=out) as proc:
        if os.name == "nt":
            import ctypes
            proc.wait(timeout=120)
            counters = (ctypes.c_size_t * 10)()  # PROCESS_MEMORY_COUNTERS: two DWORDs, then sizes; the first is the peak
            query = ctypes.windll.kernel32.K32GetProcessMemoryInfo
            query.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
            assert query(int(proc._handle), counters, 8 + 8 * ctypes.sizeof(ctypes.c_size_t))
            peak = counters[1] if ctypes.sizeof(ctypes.c_size_t) == 8 else counters[2]
        else:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            peak = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        out.seek(0)
        return proc.returncode, out.read().decode("utf-8"), peak


def test_diff_of_long_recordings(cli_exe: str, tmp: Path) -> None:
    pairs = [(f"READ {n % 7}\r\n".encode(), f"VALUE {n * 7919 % 10007}\r\n".encode()) for n in range(5000)]
    changed = [(b"HELLO\r\n", b"READY\r\n"), *pairs[:-1], (pairs[-1][0], b"VALUE X\r\n")]
    old, new = tmp / "long-old.jsonl", tmp / "long-new.jsonl"
    write_verified_pairs_recording(old, pairs, target_uri="tcp:127.0.0.1:9100")
    write_verified_pairs_recording(new, changed, target_uri="tcp:127.0.0.1:9100")
    code, out, peak = peak_memory_of(cli_exe, ["--json", "recording", "diff", str(old), str(new)])
    said = json.loads(out)
    assert code == 3 and said["difference_count"] == 2, (code, out[:2000])
    assert [d["kind"] for d in said["differences"]] == ["added", "changed"], said["differences"]
    print(f"DIFF_5000_OK differences=2 peak_mib={peak / 1048576:.0f}")
    if b"__asan_init" not in Path(cli_exe).read_bytes():  # which keeps freed memory
        assert peak < MEMORY_LIMIT, f"diff took {peak} bytes"


def verify_growing_fields(cli_exe: str, tmp: Path) -> list[str]:
    transports = ["tcp", "udp", *(["pty"] if os.name == "posix" else [])]
    for transport in transports:
        test_replay(cli_exe, tmp, transport)
        test_serve(cli_exe, tmp, transport)
    test_refused_rules(cli_exe, tmp)
    test_learn(cli_exe, tmp)
    test_show_and_forbid(cli_exe, tmp)
    test_diff_of_long_recordings(cli_exe, tmp)
    return transports


def main() -> int:
    if len(sys.argv) != 2 and not (len(sys.argv) == 4 and sys.argv[2] == "--old-cli"):
        print("Usage: test_cli_growing.py <path-to-pl-cli> [--old-cli <path-to-v0.12.0-pl-cli>]", file=sys.stderr)
        return 2
    cli_exe = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="pl_cli_growing_") as td:
        if len(sys.argv) == 4:
            verify_old_cli_refuses(cli_exe, str(Path(sys.argv[3]).resolve()), Path(td), 3,
                                   ["--after", "JOBS=", "--kind", "digits", "--max-length", "6"])
            print("OLD_CLI_REFUSES_FORMAT3_OK")
            return 0
        transports = verify_growing_fields(cli_exe, Path(td))
    print(f"CLI_GROWING_FIELDS_OK transports={','.join(transports)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
