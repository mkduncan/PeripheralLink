#!/usr/bin/env python3
"""
Validate release notes and PR bodies before publishing:
- Rejects control characters (except \n, \r, \t) and non-ASCII bytes (including mojibake).
- Rejects placeholder markers (TBD, TODO, PLACEHOLDER, FIXME) and empty URL lines.
- Optionally (--online) verifies every cited GitHub Actions run URL and bare 10-11 digit
  run ID completed with conclusion == "success" (via `gh api`).
- Optionally (--online) compares each cited run's head_sha against the commit SHA named in
  the text (inline on the same segment/line, inherited from a section heading for the
  primary repo, or supplied via --expected-commit).
- Optionally (--changelog / --release-repo) compares each CHANGELOG.md release heading
  date (`## [X.Y.Z] - YYYY-MM-DD`) against that release's UTC publication date on GitHub.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

RUN_URL_RE = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/actions/runs/(\d+)")
HEX_SHA_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
BARE_ID_RE = re.compile(r"(?<![A-Za-z0-9_./:-])(\d{10,11})(?![A-Za-z0-9_.-])")
PLACEHOLDER_RE = re.compile(r"\b(TBD|TODO|PLACEHOLDER|FIXME)\b")
INLINE_COMMIT_RE = re.compile(
    r"(?:commit|@|tag(?:ged)?\s+commit|exact(?:\s+`?[A-Za-z0-9._/-]+`?)?\s+commit)\s+`?([0-9a-fA-F]{7,40})`?",
    re.IGNORECASE,
)
BACKTICK_SHA_RE = re.compile(r"`([0-9a-fA-F]{7,40})`")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
CHANGELOG_ENTRY_RE = re.compile(r"^## \[([^\]]+)\]\s*-\s*(\d{4}-\d{2}-\d{2})\b", re.MULTILINE)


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


def _is_sha_like(tok: str) -> bool:
    if len(tok) < 7 or len(tok) > 40:
        return False
    # Ignore pure decimal numbers (run IDs) mistaken for hex SHAs.
    return bool(re.search(r"[0-9a-fA-F]", tok)) and not tok.isdigit()


def extract_run_commit_checks(
    text: str,
    primary_repo: str | None = None,
    expected_commit: str | None = None,
) -> list[tuple[str, str, str, str]]:
    """
    Return list of (repo, run_id, expected_sha_prefix, source_desc) pairs found in text.
    """
    checks: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    heading_commit: str | None = None
    heading_level = 0

    for lineno, line in enumerate(text.splitlines(), 1):
        hm = HEADING_RE.match(line)
        if hm:
            lvl = len(hm.group(1))
            htxt = hm.group(2)
            cm = INLINE_COMMIT_RE.search(htxt)
            if cm and _is_sha_like(cm.group(1)):
                heading_commit = cm.group(1).lower()
                heading_level = lvl
            elif lvl <= heading_level:
                heading_commit = None
                heading_level = 0
            continue

        # Match URL run refs first.
        line_matches = list(RUN_URL_RE.finditer(line))
        url_ids_on_line: set[str] = set()
        for idx, m in enumerate(line_matches):
            repo, rid = m.group(1), m.group(2)
            url_ids_on_line.add(rid)
            # Scope inline lookup to text since previous URL or semicolon on this line.
            prev_end = line_matches[idx - 1].end() if idx > 0 else 0
            seg_start = line.rfind(";", prev_end, m.start())
            if seg_start != -1:
                prev_end = seg_start + 1
            prefix_seg = line[prev_end:m.start()]
            sha: str | None = None
            source = ""
            inline_hits = [c.group(1).lower() for c in INLINE_COMMIT_RE.finditer(prefix_seg) if _is_sha_like(c.group(1))]
            if inline_hits:
                sha = inline_hits[-1]
                source = f"line {lineno} inline commit"
            else:
                # Otherwise accept a backticked SHA in the same comma/paren clause, skipping
                # "pinned ... <sha>" sibling SHAs that describe a dependency rather than the run.
                comma_pos = prefix_seg.rfind(",")
                tail = prefix_seg[comma_pos + 1:] if comma_pos != -1 else prefix_seg
                tail_no_pin = re.sub(r"\bpinned\b[^),;]*", " ", tail, flags=re.IGNORECASE)
                bt_hits = [b.group(1).lower() for b in BACKTICK_SHA_RE.finditer(tail_no_pin) if _is_sha_like(b.group(1))]
                if not bt_hits and len(prefix_seg.strip()) <= 180:
                    prefix_no_pin = re.sub(r"\bpinned\b[^),;]*", " ", prefix_seg, flags=re.IGNORECASE)
                    bt_hits = [b.group(1).lower() for b in BACKTICK_SHA_RE.finditer(prefix_no_pin) if _is_sha_like(b.group(1))]
                if bt_hits and len(prefix_seg.strip()) <= 180:
                    sha = bt_hits[-1]
                    source = f"line {lineno} backtick commit"
                elif primary_repo and repo.lower() == primary_repo.lower():
                    if expected_commit:
                        sha = expected_commit.lower()
                        source = f"line {lineno} --expected-commit"
                    elif heading_commit:
                        sha = heading_commit
                        source = f"line {lineno} section heading commit"

            if sha:
                key = (repo, rid, sha)
                if key not in seen:
                    seen.add(key)
                    checks.append((repo, rid, sha, source))

        # Also match bare 10-11 digit run IDs on the line paired with an inline commit.
        scrub_line = RUN_URL_RE.sub(lambda mm: " " * (mm.end() - mm.start()), line)
        scrub_line = HEX_SHA_RE.sub(lambda mm: " " * (mm.end() - mm.start()), scrub_line)
        bare_matches = [bm for bm in BARE_ID_RE.finditer(scrub_line) if bm.group(1) not in url_ids_on_line]
        for idx, bm in enumerate(bare_matches):
            rid = bm.group(1)
            prev_end = bare_matches[idx - 1].end() if idx > 0 else 0
            seg_start = line.rfind(";", prev_end, bm.start())
            if seg_start != -1:
                prev_end = seg_start + 1
            prefix_seg = line[prev_end:bm.start()]
            sha: str | None = None
            source = ""
            inline_hits = [c.group(1).lower() for c in INLINE_COMMIT_RE.finditer(prefix_seg) if _is_sha_like(c.group(1))]
            if inline_hits:
                sha = inline_hits[-1]
                source = f"line {lineno} bare-ID inline commit"
            else:
                comma_pos = prefix_seg.rfind(",")
                tail = prefix_seg[comma_pos + 1:] if comma_pos != -1 else prefix_seg
                tail_no_pin = re.sub(r"\bpinned\b[^),;]*", " ", tail, flags=re.IGNORECASE)
                bt_hits = [b.group(1).lower() for b in BACKTICK_SHA_RE.finditer(tail_no_pin) if _is_sha_like(b.group(1))]
                if bt_hits and len(prefix_seg.strip()) <= 180:
                    sha = bt_hits[-1]
                    source = f"line {lineno} bare-ID backtick commit"
            if sha:
                key = ("", rid, sha)
                if key not in seen:
                    seen.add(key)
                    checks.append(("", rid, sha, source))

    return checks


def parse_changelog_dates(changelog_text: str) -> dict[str, str]:
    dates: dict[str, str] = {}
    for m in CHANGELOG_ENTRY_RE.finditer(changelog_text):
        ver = m.group(1).strip()
        if ver.lower() == "unreleased":
            continue
        dates[ver.lstrip("v")] = m.group(2)
    return dates


def check_changelog_dates(
    changelog_dates: dict[str, str],
    published_dates: dict[str, str],
    changelog_name: str = "CHANGELOG.md",
    expected_version: str | None = None,
    expected_publish_date: str | None = None,
) -> list[str]:
    errs: list[str] = []
    for ver, cl_date in sorted(changelog_dates.items()):
        pub_raw = published_dates.get(ver)
        if not pub_raw:
            continue
        pub_date = pub_raw[:10]
        if cl_date != pub_date:
            errs.append(
                f"{changelog_name} [{ver}] date {cl_date} != GitHub release v{ver} "
                f"UTC publication date {pub_date}"
            )
    if expected_version is not None:
        exp_ver = expected_version.strip().lstrip("v")
        exp_date = (
            expected_publish_date.strip()[:10]
            if expected_publish_date
            else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        )
        if exp_ver not in changelog_dates:
            errs.append(f"{changelog_name} missing dated section for [{exp_ver}]")
        elif changelog_dates[exp_ver] != exp_date:
            errs.append(
                f"{changelog_name} [{exp_ver}] date {changelog_dates[exp_ver]} != "
                f"UTC publication date {exp_date}"
            )
    return errs


def parse_paginated_json_list(raw_text: str) -> list[dict]:
    """Parse single array, concatenated multi-page arrays, or --slurp nested arrays."""
    decoder = json.JSONDecoder()
    idx = 0
    n = len(raw_text)
    items: list[dict] = []
    while idx < n:
        while idx < n and raw_text[idx].isspace():
            idx += 1
        if idx >= n:
            break
        obj, end = decoder.raw_decode(raw_text, idx)
        idx = end
        if not isinstance(obj, list):
            raise json.JSONDecodeError("expected JSON array page", raw_text, idx)
        for entry in obj:
            if isinstance(entry, list):
                for inner in entry:
                    if not isinstance(inner, dict):
                        raise json.JSONDecodeError("expected object inside nested array", raw_text, idx)
                    items.append(inner)
            elif isinstance(entry, dict):
                items.append(entry)
            else:
                raise json.JSONDecodeError("expected object or array page", raw_text, idx)
    return items


def parse_iso_to_utc_date(raw_iso: str) -> str:
    txt = raw_iso.strip()
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(txt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d")


def resolve_release_reference_date(
    rel: dict,
    tag_date_fetcher: Callable[[str], str | None] | None = None,
) -> str:
    tag = str(rel.get("tag_name") or "").strip()
    if tag and tag_date_fetcher is not None:
        tdate = tag_date_fetcher(tag)
        if tdate:
            return parse_iso_to_utc_date(tdate)
    pub = str(rel.get("published_at") or "").strip()
    return parse_iso_to_utc_date(pub) if pub else ""


def _fetch_annotated_tag_date(release_repo: str, tag: str) -> str | None:
    p_ref = subprocess.run(
        ["gh", "api", f"repos/{release_repo}/git/ref/tags/{tag}"],
        capture_output=True,
        text=True,
    )
    if p_ref.returncode != 0:
        return None
    try:
        ref_obj = json.loads(p_ref.stdout).get("object") or {}
    except json.JSONDecodeError:
        return None
    if ref_obj.get("type") != "tag" or not ref_obj.get("sha"):
        return None
    p_tag = subprocess.run(
        ["gh", "api", f"repos/{release_repo}/git/tags/{ref_obj['sha']}"],
        capture_output=True,
        text=True,
    )
    if p_tag.returncode != 0:
        return None
    try:
        tagger = json.loads(p_tag.stdout).get("tagger") or {}
    except json.JSONDecodeError:
        return None
    raw_date = str(tagger.get("date") or "").strip()
    return raw_date or None


def fetch_published_release_dates(release_repo: str) -> tuple[dict[str, str], str | None]:
    p = subprocess.run(
        ["gh", "api", f"repos/{release_repo}/releases", "--paginate", "--slurp"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return {}, f"failed to list releases for {release_repo}: {p.stderr.strip()}"
    try:
        items = parse_paginated_json_list(p.stdout)
    except json.JSONDecodeError as exc:
        return {}, f"invalid JSON listing releases for {release_repo}: {exc}"
    out: dict[str, str] = {}
    for rel in items:
        if rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        if not tag:
            continue
        ref_date = resolve_release_reference_date(
            rel,
            tag_date_fetcher=lambda t: _fetch_annotated_tag_date(release_repo, t),
        )
        if ref_date:
            out[tag.lstrip("v")] = ref_date
    return out, None


RECORDED_TREE_RE = re.compile(r"\[tree=([0-9a-f]{40})\]")
PR_EVENTS = frozenset({"pull_request", "pull_request_target"})


def extract_recorded_trees(jobs: list[dict]) -> set[str]:
    trees: set[str] = set()
    for j in jobs:
        if j.get("conclusion") != "success":
            continue
        for m in RECORDED_TREE_RE.finditer(str(j.get("name") or "")):
            trees.add(m.group(1))
    return trees


def fetch_run_meta(repo: str, run_id: str) -> tuple[bool, str, str, str]:
    p = subprocess.run(
        ["gh", "api", f"repos/{repo}/actions/runs/{run_id}"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return False, "not_found", "", ""
    data = json.loads(p.stdout)
    conc = str(data.get("conclusion") or data.get("status") or "unknown")
    head_sha = str(data.get("head_sha") or "")
    event = str(data.get("event") or "")
    return conc == "success", conc, head_sha, event


def fetch_run_info(repo: str, run_id: str) -> tuple[bool, str, str]:
    ok, conc, head_sha, _ = fetch_run_meta(repo, run_id)
    return ok, conc, head_sha


def fetch_run_recorded_tree(repo: str, run_id: str) -> str:
    p = subprocess.run(
        ["gh", "api", f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return ""
    try:
        jobs = list(json.loads(p.stdout).get("jobs", []))
    except json.JSONDecodeError:
        return ""
    recorded = extract_recorded_trees(jobs)
    return next(iter(recorded)) if len(recorded) == 1 else ""


def fetch_commit_tree_sha(repo: str, sha: str) -> str:
    p = subprocess.run(
        ["gh", "api", f"repos/{repo}/commits/{sha}", "--jq", ".commit.tree.sha"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return ""
    return p.stdout.strip()


def verify_run_commits(
    checks: list[tuple[str, str, str, str]],
    fetcher: Callable[[str, str], tuple[bool, str, str]],
    repos: list[str] | None = None,
    tree_fetcher: Callable[[str, str], str] | None = None,
    event_fetcher: Callable[[str, str], str] | None = None,
    run_tree_fetcher: Callable[[str, str], str] | None = None,
) -> list[str]:
    errs: list[str] = []
    tree_cache: dict[tuple[str, str], str] = {}

    def _get_tree(repo_name: str, commit_sha: str) -> str:
        if tree_fetcher is None or not repo_name or not commit_sha:
            return ""
        k = (repo_name, commit_sha)
        if k not in tree_cache:
            tree_cache[k] = tree_fetcher(repo_name, commit_sha)
        return tree_cache[k]

    for repo, rid, expected_hex, source in checks:
        resolved_repo = repo
        conc = "not_found"
        head_sha = ""
        if resolved_repo:
            _, conc, head_sha = fetcher(resolved_repo, rid)
        else:
            for cand in (repos or []):
                _, c_conc, c_sha = fetcher(cand, rid)
                if c_sha:
                    resolved_repo = cand
                    conc = c_conc
                    head_sha = c_sha
                    break
        label = f"{resolved_repo}/actions/runs/{rid}" if resolved_repo else f"bare run {rid}"
        if not head_sha:
            errs.append(f"cited run {label} ({source}) has no head_sha (status={conc})")
            continue
        run_event = event_fetcher(resolved_repo, rid) if (event_fetcher is not None and resolved_repo) else ""
        if run_event in PR_EVENTS:
            t_run = run_tree_fetcher(resolved_repo, rid) if run_tree_fetcher is not None else ""
            t_exp = _get_tree(resolved_repo, expected_hex)
            if t_run and t_exp and t_run == t_exp:
                continue
            errs.append(
                f"cited PR run {label} checked-out tree {t_run or '<unrecorded>'} "
                f"does not match {expected_hex} tree {t_exp or '<unknown>'} ({source})"
            )
            continue
        if not head_sha.lower().startswith(expected_hex.lower()):
            if tree_fetcher is not None and resolved_repo:
                t_run = _get_tree(resolved_repo, head_sha)
                t_exp = _get_tree(resolved_repo, expected_hex)
                if t_run and t_exp and t_run == t_exp:
                    continue
            errs.append(
                f"cited run {label} ran on commit {head_sha}, "
                f"not {expected_hex} ({source})"
            )
    return errs


def verify_file(
    path: Path,
    repos: list[str],
    online: bool,
    primary_repo: str | None = None,
    expected_commit: str | None = None,
    changelog_path: Path | None = None,
    release_repo: str | None = None,
    changelog_dates_json: Path | None = None,
    expected_version: str | None = None,
    expected_publish_date: str | None = None,
) -> list[str]:
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"invalid UTF-8: {exc}"]
    errs = check_text_encoding(text)
    if not text.strip():
        errs.append("file is empty")

    if online:
        cache: dict[tuple[str, str], tuple[bool, str, str, str]] = {}

        def cached_fetch_meta(repo: str, rid: str) -> tuple[bool, str, str, str]:
            key = (repo, rid)
            if key not in cache:
                cache[key] = fetch_run_meta(repo, rid)
            return cache[key]

        def cached_fetch(repo: str, rid: str) -> tuple[bool, str, str]:
            ok, conc, head_sha, _ = cached_fetch_meta(repo, rid)
            return ok, conc, head_sha

        def cached_event(repo: str, rid: str) -> str:
            return cached_fetch_meta(repo, rid)[3]

        urls, bare = extract_run_refs(text)
        for repo, rid in sorted(urls):
            ok, conc, _ = cached_fetch(repo, rid)
            if not ok:
                errs.append(f"cited run URL {repo}/actions/runs/{rid} did not succeed (got {conc})")
        for rid in sorted(bare):
            found_ok = False
            found_bad = None
            for repo in repos:
                ok, conc, _ = cached_fetch(repo, rid)
                if ok:
                    found_ok = True
                    break
                if conc != "not_found":
                    found_bad = f"{repo}:{conc}"
            if not found_ok:
                errs.append(
                    f"cited bare run ID {rid} did not succeed ({found_bad or 'not found in configured repos'})"
                )

        commit_checks = extract_run_commit_checks(
            text,
            primary_repo=primary_repo or (repos[0] if repos else None),
            expected_commit=expected_commit,
        )
        errs.extend(
            verify_run_commits(
                commit_checks,
                cached_fetch,
                repos=repos or ([primary_repo] if primary_repo else []),
                tree_fetcher=fetch_commit_tree_sha,
                event_fetcher=cached_event,
                run_tree_fetcher=fetch_run_recorded_tree,
            )
        )

    if changelog_path is not None:
        cl_text = changelog_path.read_text(encoding="utf-8")
        cl_dates = parse_changelog_dates(cl_text)
        if changelog_dates_json is not None:
            pub_dates = json.loads(changelog_dates_json.read_text(encoding="utf-8"))
            errs.extend(
                check_changelog_dates(
                    cl_dates,
                    pub_dates,
                    str(changelog_path),
                    expected_version=expected_version,
                    expected_publish_date=expected_publish_date,
                )
            )
        elif online and release_repo:
            pub_dates, fetch_err = fetch_published_release_dates(release_repo)
            if fetch_err:
                errs.append(fetch_err)
            else:
                errs.extend(
                    check_changelog_dates(
                        cl_dates,
                        pub_dates,
                        str(changelog_path),
                        expected_version=expected_version,
                        expected_publish_date=expected_publish_date,
                    )
                )
        elif expected_version is not None:
            errs.extend(
                check_changelog_dates(
                    cl_dates,
                    {},
                    str(changelog_path),
                    expected_version=expected_version,
                    expected_publish_date=expected_publish_date,
                )
            )

    return errs


def run_self_test() -> int:
    # 1. Clean ASCII with valid run URL & bare ID passes offline checks.
    good = "Release v0.2.1\n- CI: https://github.com/org/repo/actions/runs/50328192311 (see 50311844841)\n"
    assert not check_text_encoding(good), f"expected clean text, got {check_text_encoding(good)}"
    urls, bare = extract_run_refs(good)
    assert urls == {("org/repo", "50328192311")}, urls
    assert bare == {"50311844841"}, bare

    # 2. Non-ASCII em-dash and mojibake fail.
    assert check_text_encoding("complete \u2014 test"), "em-dash must fail"
    assert check_text_encoding("complete \u00e2\u0080\u0094 test"), "mojibake must fail"

    # 3. Control char fails.
    assert check_text_encoding("bad\x07bell"), "control char must fail"

    # 4. Placeholder fails.
    assert check_text_encoding("Coverage: TBD"), "TBD must fail"

    # 5. SHA-256 hex digest with 10 consecutive digits is NOT misread as a bare run ID.
    sha_text = "sha256: 01234567890abcdef0123456789abcdef0123456789abcdef0123456789abcde\n"
    _, bare_sha = extract_run_refs(sha_text)
    assert not bare_sha, f"hex sha leaked bare id: {bare_sha}"

    # 6. Commit mismatch check: planted wrong inline commit fails; matching commit passes.
    fake_runs = {
        ("org/sdk", "50500000001"): (True, "success", "1234567890abcdef1234567890abcdef12345678"),
        ("org/lab", "50500000002"): (True, "success", "fedcba0987654321fedcba0987654321fedcba09"),
    }
    def fake_fetch(repo: str, rid: str) -> tuple[bool, str, str]:
        return fake_runs.get((repo, rid), (False, "not_found", ""))

    ok_notes = (
        "### Verified Release Gate (`main` commit `1234567890abcdef1234567890abcdef12345678`)\n"
        "- **CI:** https://github.com/org/sdk/actions/runs/50500000001\n"
        "- **Companion lab (`fedcba0`):** https://github.com/org/lab/actions/runs/50500000002\n"
    )
    ok_checks = extract_run_commit_checks(ok_notes, primary_repo="org/sdk")
    assert len(ok_checks) == 2, f"expected 2 commit checks, got {ok_checks}"
    assert not verify_run_commits(ok_checks, fake_fetch), f"unexpected mismatch: {ok_checks}"

    bad_inline = "- **CI (exact commit `deadbee`):** https://github.com/org/sdk/actions/runs/50500000001\n"
    bad_inline_errs = verify_run_commits(extract_run_commit_checks(bad_inline, primary_repo="org/sdk"), fake_fetch)
    assert len(bad_inline_errs) == 1 and "deadbee" in bad_inline_errs[0], bad_inline_errs

    bad_heading = (
        "### Verified Release Gate (`main` commit `aaaaaaa`)\n"
        "- **CI:** https://github.com/org/sdk/actions/runs/50500000001\n"
    )
    bad_heading_errs = verify_run_commits(extract_run_commit_checks(bad_heading, primary_repo="org/sdk"), fake_fetch)
    assert len(bad_heading_errs) == 1 and "aaaaaaa" in bad_heading_errs[0], bad_heading_errs

    # Companion repo under primary heading must NOT falsely inherit primary repo's heading commit.
    cross_repo = (
        "### Verified Release Gate (`main` commit `1234567`)\n"
        "- **CI:** https://github.com/org/sdk/actions/runs/50500000001\n"
        "- **Lab:** https://github.com/org/lab/actions/runs/50500000002\n"
    )
    cross_checks = extract_run_commit_checks(cross_repo, primary_repo="org/sdk")
    assert not verify_run_commits(cross_checks, fake_fetch), cross_checks

    # Companion line with "(<sha>, pinned SDK <other_sha>):" must check <sha>, not <other_sha>.
    pin_line = "- **Companion lab (`fedcba0`, pinned `SDK v0.3.1` `deadbee`):** CI https://github.com/org/lab/actions/runs/50500000002\n"
    pin_checks = extract_run_commit_checks(pin_line, primary_repo="org/sdk")
    assert pin_checks and pin_checks[0][2] == "fedcba0", f"pinned SHA leaked: {pin_checks}"
    assert not verify_run_commits(pin_checks, fake_fetch), pin_checks

    # Bare run ID with wrong inline commit fails; matching bare run ID passes.
    bare_bad = "- **CI (commit `deadbee`):** run 50500000001\n"
    bare_bad_errs = verify_run_commits(
        extract_run_commit_checks(bare_bad, primary_repo="org/sdk"),
        fake_fetch,
        repos=["org/sdk", "org/lab"],
    )
    assert len(bare_bad_errs) == 1 and "deadbee" in bare_bad_errs[0], bare_bad_errs

    bare_good = "- **CI (commit `1234567`):** run 50500000001\n"
    assert not verify_run_commits(
        extract_run_commit_checks(bare_good, primary_repo="org/sdk"),
        fake_fetch,
        repos=["org/sdk", "org/lab"],
    )

    # 7. Changelog date check: planted wrong date fails; matching UTC publication date passes.
    cl_bad = "## [Unreleased]\n\n## [0.1.0] - 2026-12-07\n"
    cl_good = "## [Unreleased]\n\n## [0.1.0] - 2026-12-09\n"
    pub = {"0.1.0": "2026-12-09T00:21:12Z"}
    assert not check_changelog_dates(parse_changelog_dates(cl_good), pub), "matching date must pass"
    bad_date_errs = check_changelog_dates(parse_changelog_dates(cl_bad), pub)
    assert len(bad_date_errs) == 1 and "2026-12-07" in bad_date_errs[0] and "2026-12-09" in bad_date_errs[0], bad_date_errs

    # 8. Expected publication date check for an upcoming/tag version.
    cl_upcoming_bad = "## [Unreleased]\n\n## [0.5.1] - 2026-12-20\n"
    cl_upcoming_good = "## [Unreleased]\n\n## [0.5.1] - 2026-12-21\n"
    exp_bad = check_changelog_dates(
        parse_changelog_dates(cl_upcoming_bad),
        {},
        expected_version="0.5.1",
        expected_publish_date="2026-12-21",
    )
    assert len(exp_bad) == 1 and "2026-12-20" in exp_bad[0] and "2026-12-21" in exp_bad[0], exp_bad
    exp_missing = check_changelog_dates(
        parse_changelog_dates(cl_upcoming_good),
        {},
        expected_version="0.5.2",
        expected_publish_date="2026-12-21",
    )
    assert len(exp_missing) == 1 and "missing dated section for [0.5.2]" in exp_missing[0], exp_missing
    assert not check_changelog_dates(
        parse_changelog_dates(cl_upcoming_good),
        {},
        expected_version="v0.5.1",
        expected_publish_date="2026-12-21",
    ), "matching expected publication date must pass"

    # 9. Paginated release list parsing: concatenated pages and --slurp nested pages.
    p_concat = parse_paginated_json_list('[{"tag_name":"v0.5.0"}]\n[{"tag_name":"v0.6.1"}]')
    p_slurp = parse_paginated_json_list('[[{"tag_name":"v0.5.0"}],[{"tag_name":"v0.6.1"}]]')
    assert [x["tag_name"] for x in p_concat] == ["v0.5.0", "v0.6.1"], p_concat
    assert [x["tag_name"] for x in p_slurp] == ["v0.5.0", "v0.6.1"], p_slurp

    # 10. Annotated tag UTC date wins when release finishes the next day.
    next_day_rel = {"tag_name": "v0.7.1", "published_at": "2026-12-23T00:40:00Z"}
    ref_day = resolve_release_reference_date(
        next_day_rel,
        tag_date_fetcher=lambda _t: "2026-12-22T23:55:00Z",
    )
    assert ref_day == "2026-12-22", f"expected tag UTC day 2026-12-22, got {ref_day}"
    assert not check_changelog_dates(
        parse_changelog_dates("## [0.7.1] - 2026-12-22\n"),
        {"0.7.1": ref_day},
    ), "tag day must pass even when published next UTC day"
    nd_errs = check_changelog_dates(
        parse_changelog_dates("## [0.7.1] - 2026-12-23\n"),
        {"0.7.1": ref_day},
    )
    assert len(nd_errs) == 1 and "2026-12-22" in nd_errs[0], nd_errs
    # Non-UTC tagger offset converts accurately to UTC day.
    assert parse_iso_to_utc_date("2026-12-22T20:30:00-05:00") == "2026-12-23"

    # 11. Same-tree fallback in verify_run_commits: matching tree passes, different tree fails.
    fake_trees = {
        ("org/sdk", "1234567890abcdef1234567890abcdef12345678"): "tree_same_111",
        ("org/sdk", "aaaaaaa"): "tree_same_111",
        ("org/sdk", "bbbbbbb"): "tree_diff_222",
    }
    tf = lambda repo, sha: fake_trees.get((repo, sha), "")
    same_tree_line = "- **CI (commit `aaaaaaa`):** https://github.com/org/sdk/actions/runs/50500000001\n"
    assert not verify_run_commits(
        extract_run_commit_checks(same_tree_line, primary_repo="org/sdk"),
        fake_fetch,
        tree_fetcher=tf,
    ), "same-tree commit should pass"
    diff_tree_line = "- **CI (commit `bbbbbbb`):** https://github.com/org/sdk/actions/runs/50500000001\n"
    diff_tree_errs = verify_run_commits(
        extract_run_commit_checks(diff_tree_line, primary_repo="org/sdk"),
        fake_fetch,
        tree_fetcher=tf,
    )
    assert len(diff_tree_errs) == 1 and "bbbbbbb" in diff_tree_errs[0], diff_tree_errs

    # Behind-base PR run: checked-out tree governs, NOT head_sha.
    pr_head_sha = "abcdef1234567890abcdef1234567890abcdef12"
    main_merge_sha = "fedcba9876543210fedcba9876543210fedcba98"
    t_head = "1" * 40
    t_merge = "2" * 40
    pr_runs = {
        ("org/sdk", "50500000099"): (True, "success", pr_head_sha),
    }
    pr_trees_12 = {
        ("org/sdk", pr_head_sha): t_head,
        ("org/sdk", pr_head_sha[:7]): t_head,
        ("org/sdk", main_merge_sha): t_merge,
        ("org/sdk", main_merge_sha[:7]): t_merge,
    }
    pr_fetch_12 = lambda r, rid: pr_runs.get((r, rid), (False, "not_found", ""))
    pr_tf_12 = lambda r, sha: pr_trees_12.get((r, sha), "")
    pr_ev_12 = lambda _r, _rid: "pull_request"

    pr_ok_line = f"- **CI (commit `{main_merge_sha[:7]}`):** https://github.com/org/sdk/actions/runs/50500000099\n"
    assert not verify_run_commits(
        extract_run_commit_checks(pr_ok_line, primary_repo="org/sdk"),
        pr_fetch_12,
        tree_fetcher=pr_tf_12,
        event_fetcher=pr_ev_12,
        run_tree_fetcher=lambda _r, _rid: t_merge,
    ), "behind-base PR run matching merge tree must pass"

    pr_bad_head_line = f"- **CI (commit `{pr_head_sha[:7]}`):** https://github.com/org/sdk/actions/runs/50500000099\n"
    pr_bad_head_errs = verify_run_commits(
        extract_run_commit_checks(pr_bad_head_line, primary_repo="org/sdk"),
        pr_fetch_12,
        tree_fetcher=pr_tf_12,
        event_fetcher=pr_ev_12,
        run_tree_fetcher=lambda _r, _rid: t_merge,
    )
    assert len(pr_bad_head_errs) == 1 and "checked-out tree" in pr_bad_head_errs[0], pr_bad_head_errs

    pr_unrec_errs = verify_run_commits(
        extract_run_commit_checks(pr_bad_head_line, primary_repo="org/sdk"),
        pr_fetch_12,
        tree_fetcher=pr_tf_12,
        event_fetcher=pr_ev_12,
        run_tree_fetcher=lambda _r, _rid: "",
    )
    assert len(pr_unrec_errs) == 1 and "<unrecorded>" in pr_unrec_errs[0], pr_unrec_errs

    print("CHECK_RELEASE_NOTES_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?")
    ap.add_argument("--repo", action="append", default=[], help="owner/repo to check bare run IDs against")
    ap.add_argument("--primary-repo", default=None, help="owner/repo owning section-heading/expected commits")
    ap.add_argument("--expected-commit", default=None, help="expected commit SHA for primary-repo run URLs")
    ap.add_argument("--changelog", default=None, help="path to CHANGELOG.md to compare against release UTC dates")
    ap.add_argument("--release-repo", default=None, help="owner/repo to fetch published release dates from")
    ap.add_argument("--changelog-dates-json", default=None, help="offline JSON map of version->UTC date for testing")
    ap.add_argument("--expected-version", default=None, help="version whose CHANGELOG.md date must match --expected-publish-date")
    ap.add_argument("--expected-publish-date", default=None, help="expected UTC YYYY-MM-DD publication date (defaults to today UTC when --expected-version is set)")
    ap.add_argument("--online", action="store_true", help="verify every cited run URL, bare ID, commit, and release date via gh api")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.file:
        ap.error("file is required unless --self-test is passed")
    errs = verify_file(
        Path(args.file),
        args.repo,
        args.online,
        primary_repo=args.primary_repo,
        expected_commit=args.expected_commit,
        changelog_path=Path(args.changelog) if args.changelog else None,
        release_repo=args.release_repo,
        changelog_dates_json=Path(args.changelog_dates_json) if args.changelog_dates_json else None,
        expected_version=args.expected_version,
        expected_publish_date=args.expected_publish_date,
    )
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"CHECK_RELEASE_NOTES_OK: {args.file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
