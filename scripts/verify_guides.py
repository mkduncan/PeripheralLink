#!/usr/bin/env python3
"""
Check that every code block of the guides either runs or says why it does not.

A comment directly before the block says what it is:
  <!-- pl-guide:file NAME -->                a file that the following blocks need
  <!-- pl-guide:shell [expect="TEXT"] -->    runs in bash on Linux and macOS, and in PowerShell on Windows
  <!-- pl-guide:bash [expect="TEXT"] -->     runs on Linux and macOS
  <!-- pl-guide:powershell [expect="TEXT"] -->  runs on Windows
  <!-- pl-not-run: REASON -->                cannot run in CI, and why

--check only looks at the comments. verify_readme_commands.py calls run_guides() with the SDK that it
has unpacked. Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

GUIDES = Path(__file__).resolve().parent.parent / "docs" / "guides"
KINDS = ("file", "shell", "bash", "powershell")
FENCE_LANGUAGES = {"shell": ("bash", "powershell"), "bash": ("bash",), "powershell": ("powershell",)}
MIN_REASON = 20
BLOCK_TIMEOUT_S = 300

_FENCE = re.compile(r"^[ \t]*```(.*)$")
_COMMENT = re.compile(r"^[ \t]*<!--\s*(.*?)\s*-->[ \t]*$")
_GUIDE = re.compile(r'^pl-guide:([a-z]+)(?:\s+([A-Za-z0-9._-]+))?(?:\s+expect="([^"]*)")?$')


@dataclass
class Block:
    line: int
    kind: str  # one of KINDS, or "not-run"
    name: str
    expect: str
    reason: str
    body: str


def read_blocks(guide: Path) -> tuple[list[Block], list[str]]:
    lines = guide.read_text(encoding="utf-8").splitlines()
    blocks: list[Block] = []
    errs: list[str] = []
    at = 0
    while at < len(lines):
        fence = _FENCE.match(lines[at])
        if not fence:
            at += 1
            continue
        start = at
        where = f"{guide.name}:{start + 1}"
        end = next((i for i in range(start + 1, len(lines)) if _FENCE.match(lines[i])), None)
        if end is None or lines[end].strip() != "```":
            errs.append(f"{where}: the block has no end")
            break
        indent = len(lines[start]) - len(lines[start].lstrip())
        body = "\n".join(ln[indent:] if not ln[:indent].strip() else ln for ln in lines[start + 1 : end])
        at = end + 1

        before = start - 1
        while before >= 0 and not lines[before].strip():
            before -= 1
        comment = _COMMENT.match(lines[before]) if before >= 0 else None
        text = comment.group(1) if comment else ""
        if text.startswith("pl-not-run:"):
            reason = text[len("pl-not-run:") :].strip()
            if len(reason) < MIN_REASON:
                errs.append(f"{where}: 'pl-not-run' needs a reason of at least {MIN_REASON} characters, got {reason!r}")
            blocks.append(Block(start + 1, "not-run", "", "", reason, body))
            continue
        marked = _GUIDE.match(text)
        if not marked or marked.group(1) not in KINDS:
            errs.append(f"{where}: a block needs a comment 'pl-guide:<{'|'.join(KINDS)}>' or 'pl-not-run: <reason>' before it, got {text!r}")
            continue
        kind, name, expect = marked.group(1), marked.group(2) or "", marked.group(3) or ""
        if (kind == "file") != bool(name):
            errs.append(f"{where}: 'pl-guide:file' needs a file name, and no other kind takes one")
        language = fence.group(1).strip()
        if kind in FENCE_LANGUAGES and language not in FENCE_LANGUAGES[kind]:
            errs.append(f"{where}: a '{kind}' block is marked as {language!r}")
        if not body.strip():
            errs.append(f"{where}: the block is empty")
        blocks.append(Block(start + 1, kind, name, expect, "", body))
    return blocks, errs


def check_guides(guides: Path) -> tuple[dict[str, list[Block]], list[str]]:
    found: dict[str, list[Block]] = {}
    errs: list[str] = []
    for guide in sorted(guides.glob("*.md")):
        found[guide.name], guide_errs = read_blocks(guide)
        errs.extend(guide_errs)
    if not found:
        errs.append(f"no guides in {guides}")
    return found, errs


def run_guides(
    guides: Path,
    sdk_root: Path,
    is_windows: bool,
    env: dict[str, str],
    shell_cmd: Callable[[str, bool], list[str]],
) -> tuple[list[str], dict[str, int]]:
    """Run the blocks of each guide in an empty folder of its own, in their order."""
    found, errs = check_guides(guides)
    counts = {"ran": 0, "files": 0, "not_run": 0, "other_system": 0}
    if errs:
        return errs, counts
    run_env = env.copy()
    run_env["PATH"] = str(sdk_root / "bin") + os.pathsep + run_env.get("PATH", "")
    run_env["PL_SDK_DIR"] = str(sdk_root)
    here = ("shell", "powershell" if is_windows else "bash")
    for name, blocks in found.items():
        with tempfile.TemporaryDirectory(prefix="pl_guide_") as td:
            for block in blocks:
                where = f"{name}:{block.line}"
                if block.kind == "not-run":
                    counts["not_run"] += 1
                    print(f"GUIDE_BLOCK_NOT_RUN {where} reason={block.reason!r}")
                elif block.kind == "file":
                    (Path(td) / block.name).write_text(block.body + "\n", encoding="utf-8")
                    counts["files"] += 1
                elif block.kind not in here:
                    counts["other_system"] += 1
                else:
                    ran = subprocess.run(
                        shell_cmd(block.body, is_windows), cwd=td, env=run_env, text=True,
                        encoding="utf-8", errors="replace", capture_output=True, timeout=BLOCK_TIMEOUT_S,
                    )
                    if ran.returncode != 0 or block.expect not in ran.stdout:
                        errs.append(
                            f"[guides] {where} rc={ran.returncode} expected={block.expect!r} "
                            f"stdout={ran.stdout[-3000:]!r} stderr={ran.stderr[-3000:]!r}"
                        )
                        break
                    counts["ran"] += 1
                    print(f"GUIDE_BLOCK_OK {where}")
    return errs, counts


def wrong_command_is_noticed(
    guides: Path, sdk_root: Path, is_windows: bool, env: dict[str, str], shell_cmd: Callable[[str, bool], list[str]]
) -> bool:
    """Run the profile guide with a command that pl-cli does not have."""
    right = (guides / "writing-device-profile.md").read_text(encoding="utf-8")
    wrong = right.replace("my-device.profile.json send ", "my-device.profile.json transmit ")
    with tempfile.TemporaryDirectory(prefix="pl_guide_wrong_") as td:
        (Path(td) / "guide.md").write_text(wrong, encoding="utf-8")
        return wrong != right and bool(run_guides(Path(td), sdk_root, is_windows, env, shell_cmd)[0])


_GOOD = """text

<!-- pl-guide:file a.txt -->
```text
one
```

<!-- pl-guide:shell expect="one" -->
```bash
echo one
```

- item

  <!-- pl-not-run: needs a virtual machine of its own -->
  ```cmd
  pnputil /add-driver x.inf
  ```
"""

_BAD = {
    "no comment": _GOOD.replace('<!-- pl-guide:shell expect="one" -->\n', ""),
    "no reason": _GOOD.replace("needs a virtual machine of its own", ""),
    "a short reason": _GOOD.replace("needs a virtual machine of its own", "cannot run"),
    "an unknown kind": _GOOD.replace("pl-guide:shell", "pl-guide:zsh"),
    "a file without a name": _GOOD.replace("pl-guide:file a.txt", "pl-guide:file"),
    "bash marked as PowerShell": _GOOD.replace("```bash", "```powershell").replace("pl-guide:shell", "pl-guide:bash"),
    "a block without an end": _GOOD.replace("echo one\n```", "echo one\n"),
}


def self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="pl_guides_self_") as td:
        guide = Path(td) / "guide.md"
        guide.write_text(_GOOD, encoding="utf-8")
        blocks, errs = read_blocks(guide)
        if errs or [b.kind for b in blocks] != ["file", "shell", "not-run"] or blocks[2].body != "pnputil /add-driver x.inf":
            print(f"SELF-TEST FAIL: the good guide gave {blocks} {errs}", file=sys.stderr)
            return 1
        for what, text in _BAD.items():
            if text == _GOOD:
                print(f"SELF-TEST FAIL: {what!r} changes nothing", file=sys.stderr)
                return 1
            guide.write_text(text, encoding="utf-8")
            if not read_blocks(guide)[1]:
                print(f"SELF-TEST FAIL: a guide with {what} passed", file=sys.stderr)
                return 1
    print(f"GUIDE_BLOCKS_SELF_TEST_OK good=pass refused={len(_BAD)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Check that every block of the guides runs or says why it does not.")
    ap.add_argument("--guides", default=str(GUIDES))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test and self_test() != 0:
        return 1
    found, errs = check_guides(Path(args.guides))
    for err in errs:
        print(f"ERROR: {err}", file=sys.stderr)
    if errs:
        return 1
    blocks = [b for guide in found.values() for b in guide]
    not_run = sum(b.kind == "not-run" for b in blocks)
    print(f"GUIDE_BLOCKS_OK guides={len(found)} blocks={len(blocks)} not_run={not_run}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
