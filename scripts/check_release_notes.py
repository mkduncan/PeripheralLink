#!/usr/bin/env python3
"""
Validate release notes and PR bodies before publishing:
- Rejects control characters (except \n, \r, \t) and non-ASCII bytes (including mojibake).
- Rejects placeholder markers (TBD, TODO, PLACEHOLDER) and empty URL lines.
- Optionally verifies every cited GitHub Actions run URL and bare 10-11 digit run ID
  completed with conclusion == "success" (via `gh api`).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

RUN_URL_RE = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/actions/runs/(\d+)")
HEX_SHA_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
BARE_ID_RE = re.compile(r"(?<![A-Za-z0-9_./:-])(\d{10,11})(?![A-Za-z0-9_.-])")
PLACEHOLDER_RE = re.compile(r"\b(TBD|TODO|PLACEHOLDER|FIXME)\b")


def check_text_encoding(text: str) -> list[str]:
    errs: list[str] = []
    for i, ch in enumerate(text):
        o = ord(ch)
        if o < 32 and ch not in "\n\r\t":
            errs.append(f"control char 0x{o:02x} at offset {i}")
        elif o > 127:
            errs.append(f"non-ASCII char U+{o:04X} at offset {i}")
        if len(errs) >= 10:
            break
    if PLACEHOLDER_RE.search(text):
        errs.append("contains placeholder token (TBD/TODO/PLACEHOLDER/FIXME)")
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.rstrip().endswith(":**") or line.rstrip().endswith(": `") or "actions/runs/ " in line:
            errs.append(f"line {lineno}: appears to have an empty value or run URL")
    return errs


def extract_run_refs(text: str) -> tuple[set[tuple[str, str]], set[str]]:
    urls = {(m.group(1), m.group(2)) for m in RUN_URL_RE.finditer(text)}
    url_ids = {rid for _, rid in urls}
    scrubbed = RUN_URL_RE.sub(" ", text)
    scrubbed = HEX_SHA_RE.sub(" ", scrubbed)
    bare = {m.group(1) for m in BARE_ID_RE.finditer(scrubbed)} - url_ids
    return urls, bare


def check_run_succeeded(repo: str, run_id: str) -> tuple[bool, str]:
    p = subprocess.run(
        ["gh", "api", f"repos/{repo}/actions/runs/{run_id}"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return False, "not_found"
    data = json.loads(p.stdout)
    conc = str(data.get("conclusion") or data.get("status") or "unknown")
    return conc == "success", conc


def verify_file(path: Path, repos: list[str], online: bool) -> list[str]:
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"invalid UTF-8: {exc}"]
    errs = check_text_encoding(text)
    if not text.strip():
        errs.append("file is empty")
    if online:
        urls, bare = extract_run_refs(text)
        for repo, rid in sorted(urls):
            ok, conc = check_run_succeeded(repo, rid)
            if not ok:
                errs.append(f"cited run URL {repo}/actions/runs/{rid} did not succeed (got {conc})")
        for rid in sorted(bare):
            found_ok = False
            found_bad = None
            for repo in repos:
                ok, conc = check_run_succeeded(repo, rid)
                if ok:
                    found_ok = True
                    break
                if conc != "not_found":
                    found_bad = f"{repo}:{conc}"
            if not found_ok:
                errs.append(f"cited bare run ID {rid} did not succeed ({found_bad or 'not found in configured repos'})")
    return errs


def run_self_test() -> int:
    # 1. Clean ASCII with valid run URL & bare ID passes offline checks
    good = "Release v0.2.1\n- CI: https://github.com/org/repo/actions/runs/50328192311 (see 50311844841)\n"
    assert not check_text_encoding(good), f"expected clean text, got {check_text_encoding(good)}"
    urls, bare = extract_run_refs(good)
    assert urls == {("org/repo", "50328192311")}, urls
    assert bare == {"50311844841"}, bare

    # 2. Non-ASCII em-dash and mojibake fail
    assert check_text_encoding("complete \u2014 test"), "em-dash must fail"
    assert check_text_encoding("complete \u00e2\u0080\u0094 test"), "mojibake must fail"

    # 3. Control char fails
    assert check_text_encoding("bad\x07bell"), "control char must fail"

    # 4. Placeholder fails
    assert check_text_encoding("Coverage: TBD"), "TBD must fail"

    # 5. SHA-256 hex digest with 10 consecutive digits is NOT misread as a bare run ID
    sha_text = "sha256: 01234567890abcdef0123456789abcdef0123456789abcdef0123456789abcde\n"
    _, bare_sha = extract_run_refs(sha_text)
    assert not bare_sha, f"hex sha leaked bare id: {bare_sha}"

    print("CHECK_RELEASE_NOTES_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?")
    ap.add_argument("--repo", action="append", default=[], help="owner/repo to check bare run IDs against")
    ap.add_argument("--online", action="store_true", help="verify every cited run URL and bare run ID via gh api")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.file:
        ap.error("file is required unless --self-test is passed")
    errs = verify_file(Path(args.file), args.repo, args.online)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"CHECK_RELEASE_NOTES_OK: {args.file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
