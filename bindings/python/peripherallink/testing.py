"""A recorded device in place of the real one, for the tests of a program that talks to it.

    def test_reads_the_weight():
        with peripherallink.testing.serve("scale.jsonl") as scale:
            assert my_program.read_weight(scale.address) == "12.5 kg"

`python -m peripherallink record` makes the recording. Two or more of the same conversation give `learn` the fields that
change, `show` lists the messages with their rules, `forbid` takes a rule back, and `diff` compares two recordings under
the rules of the first. pytest needs no setting for this, and other test runners work too.
"""
from __future__ import annotations

import contextlib
import json
import mmap
import os
import signal
import subprocess
import tempfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["Difference", "Learned", "LearnedRule", "Message", "RecordedDevice", "Unexplained", "diff", "forbid", "learn", "serve", "show"]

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
    unused: list[bytes] = field(default_factory=list, compare=False)
    """With `any_order`, and after the `with` block: the requests of the recording that never came."""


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


@dataclass(frozen=True)
class LearnedRule:
    exchange: int
    direction: str
    """`"tx"` for the request and `"rx"` for the reply."""
    entry: int
    rule: dict
    """As in the recording, with its `offset` in the entry, its `length`, and its `kind`."""
    first: bytes
    """What the field holds in the first recording."""
    other: bytes
    """And in one where it is something else."""


@dataclass(frozen=True)
class Unexplained:
    exchange: int
    direction: str
    offset: int
    reason: str
    first: bytes
    other: bytes


@dataclass(frozen=True)
class Learned:
    rules: list[LearnedRule]
    unexplained: list[Unexplained]
    """What differs and fits no rule, such as a new firmware version."""


@dataclass(frozen=True)
class Message:
    exchange: int
    direction: str
    """`"tx"` for the request and `"rx"` for the reply."""
    entry: int
    payload: bytes
    redacted: bool
    rules: list[dict]
    pieces: list[tuple[int, float]] = field(default_factory=list)
    """Of a reply that came with pauses: how many bytes came at once, and how many seconds after the first ones."""


def learn(recordings: Iterable[str | os.PathLike[str]], output: str | os.PathLike[str] | None = None) -> Learned:
    """Find the rules in two or more recordings of the same conversation.

    With `output`, writes the first recording with these rules to that file, also when something is left unexplained.
    The same as `recording allow --learn`. Raises `ValueError` if a file is no recording or has rules already, or if
    `output` is one of them.
    """
    files = [os.path.abspath(recording) for recording in recordings]
    data = _recording("allow", "--learn", *files, *([] if output is None else ["--output", os.path.abspath(output)]))

    def common(item: dict) -> dict:
        return {"exchange": item["exchange"], "direction": item["direction"],
                "first": bytes.fromhex(item["first_hex"]), "other": bytes.fromhex(item["other_hex"])}

    return Learned([LearnedRule(entry=item["entry"], rule=item["rule"], **common(item)) for item in data["rules"]],
                   [Unexplained(offset=item["offset"], reason=item["reason"], **common(item)) for item in data["unexplained"]])


def show(recording: str | os.PathLike[str]) -> list[Message]:
    """The messages of a recording with their rules. Raises `ValueError` if the file is not a recording."""
    return [Message(item["exchange"], item["direction"], item["entry"], bytes.fromhex(item["payload_hex"]), item["redacted"], item["rules"],
                    [(size, after_us / 1e6) for size, after_us in item["pieces"]])
            for item in _recording("show", os.path.abspath(recording))["entries"]]


def forbid(recording: str | os.PathLike[str], *, offset: int, entry: int | None = None, exchange: int | None = None,
           direction: str | None = None) -> str:
    """Take back the rule that begins at `offset`, and return its description. The file is written anew.

    Name the message by its `entry`, or by `exchange` and `direction` (`"tx"` or `"rx"`), as `show` gives them. Raises
    `ValueError` if there is no such rule, or if another rule needs it.
    """
    names = {"--entry": entry, "--exchange": exchange, "--direction": direction, "--offset": offset}
    given = [text for name, value in names.items() if value is not None for text in (name, str(value))]
    return _recording("forbid", os.path.abspath(recording), *given)["removed"]


def _recording(*command: str) -> dict:
    """What `pl-cli recording` says. Its exit code is 3 if recordings differ."""
    with tempfile.TemporaryFile() as said:  # a long recording would be in memory twice on its way through a pipe
        proc = subprocess.run([str(_PL_CLI), "--json", "recording", *command], stdout=said, stderr=subprocess.PIPE, encoding="utf-8", timeout=120)
        try:
            # Read as usual, the bytes of the file would stay with the process on macOS, also when nobody needs them any more.
            with mmap.mmap(said.fileno(), 0, access=mmap.ACCESS_READ) as answer:
                text = str(answer, "utf-8")
            data = json.loads(text)
        except ValueError as exc:  # also if there is no answer
            said.seek(0)
            raise ValueError(f"pl-cli recording {command[0]} failed (exit {proc.returncode}): "
                             f"{proc.stderr or said.read().decode('utf-8', 'replace')}") from exc
    if proc.returncode not in (0, 3):
        raise ValueError(data.get("error") or f"pl-cli recording {command[0]} failed (exit {proc.returncode})")
    return data


def diff(old: str | os.PathLike[str], new: str | os.PathLike[str]) -> list[Difference]:
    """Compare two recordings using the rules of `old`. Returns an empty list when equal.

    Raises `ValueError` if either file is missing, damaged, tampered, or of an unknown format.
    """
    data = _recording("diff", os.fspath(old), os.fspath(new))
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
def serve(recording: str | os.PathLike[str], *, transport: str = "tcp", fault: str | None = None,
          any_order: bool = False, recorded_times: bool = False, speed: float = 1.0) -> Iterator[RecordedDevice]:
    """The recorded device, for one connection of the program, on a free port of this computer.

    Honours the recording's rules (with request echo, UTC clock, counter, and checksums). At the end it raises an
    `AssertionError` that names the exchange if the program has sent something else than in the recording or outside
    what its rules allow, or more, or less. `transport` is `tcp`, `udp`, or on Linux and macOS `terminal`. `fault` is
    a name from `python -m peripherallink fault list`, such as `accept_never_reply`; what the program sends after it
    is not judged.

    With `any_order`, the program may send the requests of the recording in any order and as often as it likes, also over
    several connections. A request gets its recorded answers one after another, and then the last one again. Only a
    request that is not in the recording fails the test; `unused` lists those that never came.

    With `recorded_times`, as much time passes before each reply, and within it, as the device took in the recording, or
    `speed` times less. Without it, a reply comes at once.
    """
    if transport not in ("tcp", "udp", "terminal"):
        raise ValueError(f"transport is {transport!r}, not tcp, udp, or terminal")
    if speed != 1 and not recorded_times:
        raise ValueError("speed needs recorded_times=True")
    where = ["--pty"] if transport == "terminal" else [f"--{transport}", "127.0.0.1:0"]
    command = [str(_PL_CLI), "--json", "--timeout", str(_TIMEOUT_MS), "serve", os.fspath(recording), *where,
               "--loop", "--until-stdin-ends", *(["--any-order"] if any_order else ["--count", "1"]),
               *(["--recorded-times", "--speed", str(speed)] if recorded_times else []),
               *(["--fault", fault] if fault is not None else [])]
    # When this process ends, however it does, so does its end of the pipe, and with it the device.
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")
    try:
        ready = json.loads(process.stdout.readline())
        if ready.get("event") != "ready":
            raise ValueError(f"cannot serve {os.fspath(recording)}: {ready['error']}")
        address = ready["endpoint"]
        failure = None
        device = RecordedDevice(address, f"serial:{address}@115200,8N1,none" if transport == "terminal" else f"{transport}:{address}")
        try:
            yield device
        except Exception as error:
            failure = error
        if any_order:
            *results, end = _all_results(process)
            device.unused.extend(bytes.fromhex(request["request_hex"]) for request in end["unused_requests"])
            problem, only_less = next((_judge_any_order(result) for result in results if not result["ok"]), (None, False))
        else:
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


def _all_results(process: subprocess.Popen[str]) -> list[dict]:
    """One for each client, and the end of the loop."""
    if os.name == "posix":
        process.send_signal(signal.SIGINT)  # another process that the test has started can hold the pipe open
    lines, _ = process.communicate(timeout=30)
    return [json.loads(line) for line in lines.splitlines()]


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
    if detail := _rule(result):
        return f"{exchange}: the program has sent {sent!r}, outside allowed rule {detail}", False
    return f"{exchange}: the program has sent {sent!r} instead of {recorded!r}", False


def _judge_any_order(result: dict) -> tuple[str, bool]:
    if "actual_hex" not in result:  # it left before it had the reply
        return result["error"], True
    sent = bytes.fromhex(result["actual_hex"])
    if "mismatch_exchange" not in result:
        return f"the program has sent {sent!r}, and the recording has no request", False
    like = f"exchange {result['mismatch_exchange']}, {bytes.fromhex(result['expected_hex'])!r}"
    if result["incomplete"]:
        return f"the program has sent only {sent!r}, the beginning of {like}", True
    if detail := _rule(result):
        like += f", but outside allowed rule {detail}"
    return f"the program has sent {sent!r}, which is not in the recording; most like it is {like}", False


def _rule(result: dict) -> str | None:
    description = result.get("rule_description")
    if description and (checksum := result.get("expected_checksum_hex")):
        description += f" (expected {bytes.fromhex(checksum)!r})"
    return description
