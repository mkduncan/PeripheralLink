#!/usr/bin/env python3
"""
Says whether a branch changes the terminal code for Linux and macOS, or its tests.

`.github/workflows/macos-terminal.yml` asks this for a draft, because macOS machines are scarce and most changes of
`pl-cli` have nothing to do with terminals. It counts as such a change if a changed line

  - is in one of the tests in TESTS, in that workflow, or in this script; or
  - names a terminal function, class, or variable (TERMINAL), in one of the files in SOURCES; or
  - is in a part of such a file that is compiled only outside Windows and names one.

Usage: changes_terminal_code.py --base origin/main    prints `terminal=true` or `terminal=false` (also to $GITHUB_OUTPUT)
       changes_terminal_code.py --self-test           needs the full history
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ".github/workflows/macos-terminal.yml"
TESTS = (
    "scripts/test_cli_any_order.py",
    "scripts/test_cli_ask_device.py",
    "scripts/test_cli_growing.py",
    "scripts/test_cli_long_recordings.py",
    "scripts/test_cli_record_proxy.py",
    "scripts/test_cli_record_replay.py",
    "scripts/test_cli_recorded_times.py",
    "scripts/test_cli_rules.py",
    "scripts/test_cli_send.py",
    "scripts/test_cli_serve.py",
    "scripts/test_cli_terminal.py",
    "scripts/test_pty_serial.py",
    "scripts/test_real_record_replay.py",
)
WHOLE_FILES = (WORKFLOW, "scripts/changes_terminal_code.py", *TESTS)
SOURCES = (
    "src/cli/main.cpp",
    "src/cli/net.hpp",
    "src/cli/proxy.hpp",
    "src/cli/terminal.cpp",
    "src/cli/terminal.hpp",
    "src/providers/serial/serial_provider.cpp",
)
TERMINAL = re.compile(
    r"\b(?:termios|tc[gs]etattr|tcflush|tcdrain|tcsendbreak|TIOC\w+|posix_openpt|posix_fd|open_pty|make_raw|drop_unread"
    r"|RawConsole|RawPort|raw_port|PortWatch|port_watch|VisitorInput|PtyProgramPort|serve_pty|use_pty)\b"
)
DIRECTIVE = re.compile(r"\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)")
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, encoding="utf-8").stdout


def branches(kind: str, condition: str) -> tuple[str, str]:
    """For which system the lines after an #if are, and those after its #else."""
    if "_WIN32" in condition:
        return ("posix", "windows") if kind == "ifndef" or re.search(r"!\s*defined", condition) else ("windows", "posix")
    if kind != "ifndef" and re.search(r"__APPLE__|__linux__", condition):
        return "posix", "any"
    return "any", "any"


def terminal_lines(text: str) -> set[int]:
    found: set[int] = set()
    part: list[int] = []  # the lines from the outermost #if, #elif, or #else that begins a part for Linux and macOS
    names_one = False
    open_ifs: list[tuple[str, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if TERMINAL.search(line):
            found.add(number)
            names_one = True
        if any(now == "posix" for now, _ in open_ifs):
            part.append(number)
        directive = DIRECTIVE.match(line)
        if not directive:
            continue
        kind, condition = directive.groups()
        if kind == "endif":
            open_ifs.pop()
        elif kind in ("else", "elif"):
            otherwise = open_ifs[-1][1]
            open_ifs[-1] = branches(kind, condition) if kind == "elif" and otherwise == "any" else (otherwise, otherwise)
        else:
            open_ifs.append(branches(kind, condition))
        if not any(now == "posix" for now, _ in open_ifs):
            if names_one:
                found.update(part)
            part, names_one = [], False
        elif not part:
            part, names_one = [number], bool(TERMINAL.search(line))
    return found


def changed_lines(old: str, new: str, path: str) -> tuple[set[int], set[int]]:
    """The numbers of the lines that are gone from the old version, and of those that are new in the new one."""
    gone: set[int] = set()
    added: set[int] = set()
    for line in git("diff", "--unified=0", "--no-renames", "--no-ext-diff", old, new, "--", path).splitlines():
        if hunk := HUNK.match(line):
            start, count, new_start, new_count = (int(n) if n is not None else 1 for n in hunk.groups())
            gone.update(range(start, start + count))
            added.update(range(new_start, new_start + new_count))
    return gone, added


def terminal_changes(old: str, new: str) -> list[str]:
    reasons: list[str] = []
    for path in git("diff", "--name-only", "--no-renames", old, new).splitlines():
        if path in WHOLE_FILES:
            reasons.append(path)
        elif path in SOURCES:
            for version, lines in zip((old, new), changed_lines(old, new, path)):
                if lines:
                    hit = sorted(lines & terminal_lines(git("show", f"{version}:{path}")))
                    if hit:
                        reasons.append(f"{path}:{hit[0]} ({'removed' if version == old else 'added'})")
    return reasons


def self_test() -> None:
    workflow = (ROOT / WORKFLOW).read_text(encoding="utf-8")
    paths = re.findall(r"^      - (\S+)$", workflow.split("paths:", 1)[1].split("\n\n", 1)[0], re.MULTILINE)
    assert sorted(paths) == sorted((*WHOLE_FILES, *SOURCES)), f"{WORKFLOW} has to start for these files and no others: {paths}"

    text = "\n".join((
        "int shared;",                      # 1
        "#ifdef _WIN32",
        "int windows;",                     # 3
        "#else",
        "int first;",                       # 5: named by line 7
        "#ifdef __linux__",
        "    tcflush(port, TCIFLUSH);",
        "#endif",
        "#endif",                           # 9
        "#ifndef _WIN32",
        "int sockets_only;",                # 11
        "#else",
        "int windows_again;",               # 13
        "#endif",
        "if (opt.serve_pty) return;",       # 15
    ))
    assert terminal_lines(text) == {4, 5, 6, 7, 8, 9, 15}, sorted(terminal_lines(text))
    # The directive that begins a part belongs to it: changing only that one can take the part away from macOS.
    for lines, expected in (
        (("#ifndef _WIN32", "make_raw(tio);", "#endif"), {1, 2, 3}),
        (("#if !defined(_WIN32) && defined(__linux__)", "make_raw(tio);", "#endif"), {1, 2, 3}),
        (("#ifdef _WIN32", "int windows;", "#elif defined(__linux__)", "make_raw(tio);", "#endif"), {3, 4, 5}),
        (("#ifdef PL_OPTION", "int option;", "#elif defined(__linux__)", "make_raw(tio);", "#endif"), {3, 4, 5}),
        (("make_raw(tio);", "#ifndef _WIN32", "int sockets_only;", "#endif"), {1}),
    ):
        assert terminal_lines("\n".join(lines)) == expected, (lines, sorted(terminal_lines("\n".join(lines))))

    # What commits of this repository changed, without their tests.
    for commit, expected in (
        ("3d98047685637bb02edf1aa27aac1e4c8abd1a4b", True),   # keeps the port raw on macOS
        ("946ed1d", True),    # only main.cpp: the first request of the next terminal client
        ("75f48d3", False),   # main.cpp and proxy.hpp: how long the proxy waits
        ("411b458", False),   # only main.cpp: the time limit over UDP
        ("5d6a8e4", False),   # only documents
    ):
        changes = [c for c in terminal_changes(f"{commit}^", commit) if c not in TESTS]
        assert bool(changes) is expected, f"{commit}: expected terminal={expected}, found {changes}"
    # A test counts as a whole.
    assert "scripts/test_cli_serve.py" in terminal_changes("8e65ff9^", "8e65ff9")
    print("CHANGES_TERMINAL_CODE_SELF_TEST_OK")


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--base", help="compare HEAD with the point where it left this branch")
    mode.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return 0
    changes = terminal_changes(git("merge-base", args.base, "HEAD").strip(), "HEAD")
    for change in changes:
        print(f"Terminal code or its tests: {change}")
    result = f"terminal={'true' if changes else 'false'}"
    print(result)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as f:
            f.write(result + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
