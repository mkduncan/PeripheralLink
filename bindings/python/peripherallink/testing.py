"""A recorded device in place of the real one, for the tests of a program that talks to it.

    def test_reads_the_weight():
        with peripherallink.testing.serve("scale.jsonl") as scale:
            assert my_program.read_weight(scale.address) == "12.5 kg"

`python -m peripherallink record` makes the recording, `recording allow --learn` finds the fields that change, and
`peripherallink.testing.diff(old, new)` compares two recordings under the old recording's rules. pytest needs no
setting for this, and other test runners work too.
"""
from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

__all__ = ["Difference", "RecordedDevice", "diff", "serve"]

_PL_CLI = Path(__file__).with_name("pl-cli.exe" if os.name == "nt" else "pl-cli")
# A program under test may stand at a breakpoint for a while. The device ends with its test in any case.
_TIMEOUT_MS = 300_000
# After the test, a device over UDP listens for one more second for a request too many.
_LISTENS_S = 2.0


@dataclass(frozen=True)
class RecordedDevice:
    address: str
    """Such as `127.0.0.1:49152`, or over a terminal the path of its port, such as `/dev/pts/3`."""
    uri: str
    """The same as an address of the SDK, such as `tcp:127.0.0.1:49152`."""


@dataclass(frozen=True)
class Difference:
    kind: str
    """`"changed"`, `"added"`, or `"removed"`."""
    old_exchange: int | None
    new_exchange: int | None
    side: str | None
    """`"reply"`, `"request"`, or `None` for added/removed exchanges."""
    byte_offset: int
    expected: bytes
    actual: bytes
    rule: str | None = None


def diff(old: str | os.PathLike[str], new: str | os.PathLike[str]) -> list[Difference]:
    """Compare two recordings using the rules of `old`. Returns an empty list when equal.

    Raises `ValueError` if either file is missing, damaged, tampered, or of an unknown format.
    """
    proc = subprocess.run(
        [str(_PL_CLI), "--json", "recording", "diff", os.fspath(old), os.fspath(new)],
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        raise ValueError(f"pl-cli recording diff failed (exit {proc.returncode}): {proc.stderr or proc.stdout}") from exc
    if proc.returncode == 2 or proc.returncode not in (0, 3):
        raise ValueError(data.get("error") or f"cannot diff recordings (exit {proc.returncode})")
    out: list[Difference] = []
    for item in data.get("differences", []):
        kind = item["kind"]
        expected = bytes.fromhex(item["expected_hex"]) if "expected_hex" in item else (
            bytes.fromhex(item["request_hex"]) if kind == "removed" and "request_hex" in item else b""
        )
        actual = bytes.fromhex(item["actual_hex"]) if "actual_hex" in item else (
            bytes.fromhex(item["request_hex"]) if kind == "added" and "request_hex" in item else b""
        )
        out.append(
            Difference(
                kind=kind,
                old_exchange=item.get("old_exchange"),
                new_exchange=item.get("new_exchange"),
                side=item.get("side"),
                byte_offset=int(item.get("mismatch_byte_offset", 0)),
                expected=expected,
                actual=actual,
                rule=item.get("rule_description"),
            )
        )
    return out


@contextlib.contextmanager
def serve(recording: str | os.PathLike[str], *, transport: str = "tcp", fault: str | None = None) -> Iterator[RecordedDevice]:
    """The recorded device, for one connection of the program, on a free port of this computer.

    Honours the recording's rules (with request echo, UTC clock, counter, and checksums). At the end it raises an
    `AssertionError` that names the exchange if the program has sent something else than in the recording or outside
    what its rules allow, or more, or less. `transport` is `tcp`, `udp`, or on Linux and macOS `terminal`. `fault` is
    a name from `python -m peripherallink fault list`, such as `accept_never_reply`; what the program sends after it
    is not judged.
    """
    if transport not in ("tcp", "udp", "terminal"):
        raise ValueError(f"transport is {transport!r}, not tcp, udp, or terminal")
    where = ["--pty"] if transport == "terminal" else [f"--{transport}", "127.0.0.1:0"]
    command = [str(_PL_CLI), "--json", "--timeout", str(_TIMEOUT_MS), "serve", os.fspath(recording), *where,
               "--loop", "--count", "1", "--until-stdin-ends", *(["--fault", fault] if fault is not None else [])]
    # When this process ends, however it does, so does its end of the pipe, and with it the device.
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")
    try:
        ready = json.loads(process.stdout.readline())
        if ready.get("event") != "ready":
            raise ValueError(f"cannot serve {os.fspath(recording)}: {ready['error']}")
        address = ready["endpoint"]
        failure = None
        try:
            yield RecordedDevice(address, f"serial:{address}@115200,8N1,none" if transport == "terminal" else f"{transport}:{address}")
        except Exception as error:
            failure = error
        problem, only_less = _judge(_result(process))
        if failure is not None and (problem is None or only_less):
            raise failure  # a test that breaks off has not sent everything, and that is not why
        if problem is not None:
            raise AssertionError(problem) from failure
    finally:
        process.kill()
        process.communicate()


def _result(process: subprocess.Popen[str]) -> dict:
    try:
        process.wait(_LISTENS_S)
    except subprocess.TimeoutExpired:  # the program has never come, or keeps its connection
        if os.name == "posix":
            process.send_signal(signal.SIGINT)  # another process that the test has started can hold the pipe open
    lines, _ = process.communicate(timeout=30)
    return json.loads(lines.splitlines()[0])


def _judge(result: dict) -> tuple[str | None, bool]:
    """What the program did otherwise than in the recording, and whether it has only sent too little."""
    if result.get("event") == "loop_done":
        return "exchange 1: the program has not sent anything", True
    if result["ok"]:
        return None, False
    if "mismatch_exchange" not in result:  # it left before it had the reply
        return result["error"], True
    exchange = f"exchange {result['mismatch_exchange']}"
    sent, recorded = bytes.fromhex(result["actual_hex"]), bytes.fromhex(result["expected_hex"])
    if result.get("extra_request"):
        return f"{exchange} is not in the recording: the program has sent {sent!r}", False
    if result.get("incomplete"):
        return f"{exchange}: the program has sent {f'only {sent!r}' if sent else 'nothing'} instead of {recorded!r}", True
    if rule_desc := result.get("rule_description"):
        detail = rule_desc
        if csum_hex := result.get("expected_checksum_hex"):
            detail += f" (expected {bytes.fromhex(csum_hex)!r})"
        return f"{exchange}: the program has sent {sent!r}, outside allowed rule {detail}", False
    return f"{exchange}: the program has sent {sent!r} instead of {recorded!r}", False
