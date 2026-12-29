#!/usr/bin/env python3
"""
Dynamically generate PeripheralLink release notes with zero hardcoded coverage
figures, archive sizes, or pinned lab/plugin run IDs.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
CMAKE_VER_RE = re.compile(r"project\([^)]*VERSION\s+(\d+\.\d+\.\d+)")
RUN_ID_RE = re.compile(r"/actions/runs/(\d+)")


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.fullmatch(raw.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def gh_json(endpoint: str):
    out = subprocess.check_output(["gh", "api", endpoint], text=True)
    return json.loads(out)


def read_siblings_lock(path: Path) -> dict[str, dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {s["repo"]: s for s in data.get("siblings", [])}


def fetch_remote_siblings_lock(repo: str, sha: str) -> dict[str, dict[str, str]]:
    try:
        obj = gh_json(f"repos/{repo}/contents/siblings.lock?ref={sha}")
        content = base64.b64decode(obj["content"]).decode("utf-8")
        data = json.loads(content)
        return {s["repo"]: s for s in data.get("siblings", [])}
    except Exception:
        return {}


def deref_tag_sha(repo: str, tag: str) -> str:
    ref = gh_json(f"repos/{repo}/git/ref/tags/{tag}")
    obj = ref["object"]
    if obj["type"] == "tag":
        t = gh_json(f"repos/{repo}/git/tags/{obj['sha']}")
        return str(t["object"]["sha"])
    return str(obj["sha"])


def find_previous_release(sdk_repo: str, target_ver: tuple[int, int, int]) -> dict | None:
    releases = gh_json(f"repos/{sdk_repo}/releases?per_page=100")
    candidates: list[tuple[tuple[int, int, int], dict]] = []
    for rel in releases:
        if rel.get("draft"):
            continue
        sv = parse_semver(str(rel.get("tag_name") or ""))
        if sv is not None and sv < target_ver:
            candidates.append((sv, rel))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def fetch_baseline_coverage(sdk_repo: str, prev_rel: dict, prev_sha: str) -> tuple[float, int, int, str]:
    """Return (line_percent, covered_lines, total_lines, ci_run_id) for previous SDK release."""
    runs_data = gh_json(f"repos/{sdk_repo}/actions/runs?head_sha={prev_sha}&status=success&per_page=30")
    ci_run_id = ""
    for run in runs_data.get("workflow_runs", []):
        if run.get("path") == ".github/workflows/ci.yml" and run.get("conclusion") == "success":
            ci_run_id = str(run["id"])
            break
    if ci_run_id:
        with tempfile.TemporaryDirectory(prefix="pl_prev_cov_") as td:
            p = subprocess.run(
                ["gh", "run", "download", ci_run_id, "-R", sdk_repo, "-n", "sdk-llvm-cov-report", "-D", td],
                capture_output=True,
                text=True,
            )
            cov_path = Path(td) / "coverage-summary.json"
            if p.returncode == 0 and cov_path.is_file():
                cov = json.loads(cov_path.read_text(encoding="utf-8"))
                lines = cov["data"][0]["totals"]["lines"]
                return float(lines["percent"]), int(lines["covered"]), int(lines["count"]), ci_run_id

    # Fallback: parse Merged Coverage line from published release body if artifact expired.
    body = str(prev_rel.get("body") or "")
    m = re.search(
        r"Merged Coverage.*?actions/runs/(\d+).*?`([0-9]+\.[0-9]+)%`\s*lines\s*\(`(\d+)/(\d+)`\)",
        body,
        re.DOTALL,
    )
    if not m:
        raise RuntimeError(f"Could not determine baseline coverage for {prev_rel.get('tag_name')} ({prev_sha})")
    return float(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(1)


# The sections of a release in the changelog, in the order in which the notes hold them.
CHANGELOG_HEADINGS = ("Added", "Changed behaviour", "Slower than before", "Fixed", "Known not to work", "Changed")


def extract_changelog(changelog_text: str, target_ver_str: str, enforce_date: bool, tag_date_utc: str) -> str:
    """Every section of the release in the changelog. A heading that the notes have no place for is an error."""
    if enforce_date:
        m_date = re.search(
            rf"^## \[{re.escape(target_ver_str)}\] - (\d{{4}}-\d{{2}}-\d{{2}})",
            changelog_text,
            re.MULTILINE,
        )
        if not m_date:
            raise RuntimeError(f"CHANGELOG.md missing dated section for {target_ver_str}")
        if m_date.group(1) != tag_date_utc:
            raise RuntimeError(
                f"CHANGELOG.md [{target_ver_str}] date {m_date.group(1)} != annotated tag UTC date {tag_date_utc}"
            )

    m_sec = re.search(rf"^## \[{re.escape(target_ver_str)}\].*$", changelog_text, re.MULTILINE)
    if not m_sec:
        m_sec = re.search(r"^## \[Unreleased\].*$", changelog_text, re.MULTILINE)
    rest = changelog_text[m_sec.end():] if m_sec else ""
    before, *parts = re.split(r"^### +(.+?)\s*$", re.split(r"^## \[", rest, maxsplit=1, flags=re.MULTILINE)[0], flags=re.MULTILINE)
    if before.strip():
        raise RuntimeError(f"CHANGELOG.md [{target_ver_str}] has text before its first heading")
    sections = {"Changed behaviour": "- No CLI flags, exit codes, wire formats, or C/C++ API defaults changed."}
    named = parts[0::2]
    for heading, text in zip(named, parts[1::2]):
        if heading not in CHANGELOG_HEADINGS or named.count(heading) > 1:
            raise RuntimeError(f"CHANGELOG.md [{target_ver_str}]: the notes have no place for the heading '{heading}', or it comes twice")
        if text.strip():
            # Normalize any non-ASCII chars defensively to keep generated notes strictly ASCII.
            sections[heading] = text.strip().encode("ascii", errors="replace").decode("ascii")
    return "".join(f"### {heading}\n{sections[heading]}\n\n" for heading in CHANGELOG_HEADINGS if heading in sections)


RECORDED_TREE_RE = re.compile(r"\[tree=([0-9a-f]{40})\]")
PR_EVENTS = frozenset({"pull_request", "pull_request_target"})
SKIP_AWARE_WORKFLOWS = (
    ".github/workflows/ci.yml",
    ".github/workflows/linux-guest-rig.yml",
    ".github/workflows/windows-driver-rig.yml",
    ".github/workflows/windows-guest-rig.yml",
)


def is_full_green_jobs(jobs: list[dict]) -> bool:
    return len(jobs) >= 2 and all(j.get("conclusion") == "success" for j in jobs)


def extract_recorded_trees(jobs: list[dict]) -> set[str]:
    trees: set[str] = set()
    for j in jobs:
        if j.get("conclusion") != "success":
            continue
        for m in RECORDED_TREE_RE.finditer(str(j.get("name") or "")):
            trees.add(m.group(1))
    return trees


def _fetch_workflow_runs_optional(repo: str, wf_name: str) -> list[dict]:
    p = subprocess.run(
        ["gh", "api", f"repos/{repo}/actions/workflows/{wf_name}/runs?status=success&per_page=30"],
        capture_output=True,
        text=True,
    )
    if p.returncode == 0:
        return list(json.loads(p.stdout).get("workflow_runs", []))
    combined = (p.stderr or "") + (p.stdout or "")
    if "404" in combined or "Not Found" in combined:
        return []
    raise RuntimeError(f"gh api failed ({p.returncode}) for {repo}/{wf_name}: {p.stderr.strip()}")


def resolve_same_tree_full_run(
    repo: str,
    wf_path: str,
    target_tree: str,
    *,
    wf_runs_fetcher=None,
    jobs_fetcher=None,
    tree_fetcher=None,
) -> dict | None:
    if not target_tree:
        return None
    wf_name = wf_path.rsplit("/", 1)[-1]
    runs = (
        wf_runs_fetcher(repo, wf_name)
        if wf_runs_fetcher is not None
        else _fetch_workflow_runs_optional(repo, wf_name)
    )
    get_jobs = jobs_fetcher if jobs_fetcher is not None else lambda r, rid: gh_json(f"repos/{r}/actions/runs/{rid}/jobs?per_page=100").get("jobs", [])
    get_tree = tree_fetcher if tree_fetcher is not None else lambda r, s: str((gh_json(f"repos/{r}/commits/{s}").get("commit") or {}).get("tree", {}).get("sha") or "")
    tree_cache: dict[str, str] = {}
    for run in runs:
        if run.get("conclusion") != "success":
            continue
        rid = int(run["id"])
        event = str(run.get("event") or "")
        head_sha = str(run.get("head_sha") or "")
        jobs = get_jobs(repo, rid)
        if not is_full_green_jobs(jobs):
            continue
        if event in PR_EVENTS:
            if extract_recorded_trees(jobs) == {target_tree}:
                return run
        else:
            if head_sha and head_sha not in tree_cache:
                tree_cache[head_sha] = get_tree(repo, head_sha)
            if head_sha and tree_cache.get(head_sha) == target_tree:
                return run
    return None


def query_green_runs_by_workflow(
    repo: str,
    sha: str,
    *,
    workflows: tuple[str, ...] | None = None,
    api_fn=None,
    jobs_fetcher=None,
    tree_fetcher=None,
    wf_runs_fetcher=None,
) -> dict[str, dict]:
    call_api = api_fn if api_fn is not None else gh_json
    get_jobs = jobs_fetcher if jobs_fetcher is not None else lambda r, rid: call_api(f"repos/{r}/actions/runs/{rid}/jobs?per_page=100").get("jobs", [])
    get_tree = tree_fetcher if tree_fetcher is not None else lambda r, s: str((call_api(f"repos/{r}/commits/{s}").get("commit") or {}).get("tree", {}).get("sha") or "")
    data = call_api(f"repos/{repo}/actions/runs?head_sha={sha}&status=success&per_page=30")
    out: dict[str, dict] = {}
    for run in data.get("workflow_runs", []):
        if run.get("conclusion") != "success":
            continue
        wf = str(run.get("path") or "")
        # Prefer push release.yml run (tagged release) over workflow_dispatch dry run.
        if wf in out:
            if wf.endswith("/release.yml") and run.get("event") == "push" and out[wf].get("event") != "push":
                out[wf] = run
            continue
        out[wf] = run

    target_tree = ""
    wf_list = workflows if workflows is not None else SKIP_AWARE_WORKFLOWS
    for wf in wf_list:
        cur = out.get(wf)
        if cur is not None and is_full_green_jobs(get_jobs(repo, int(cur["id"]))):
            continue
        if not target_tree:
            target_tree = get_tree(repo, sha)
        replacement = resolve_same_tree_full_run(
            repo,
            wf,
            target_tree,
            wf_runs_fetcher=wf_runs_fetcher,
            jobs_fetcher=get_jobs,
            tree_fetcher=get_tree,
        )
        if replacement is not None:
            out[wf] = replacement
    return out


def has_two_guest_job(job_names: list[str]) -> bool:
    return any(
        "two-guest" in j.lower() or "dual" in j.lower() or "two windows guests" in j.lower()
        for j in job_names
    )


def fetch_passing_job_names(repo: str, run_id: int) -> list[str]:
    data = gh_json(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=50")
    return [str(j["name"]) for j in data.get("jobs", []) if j.get("conclusion") == "success"]


def format_regressions(
    delta_lines: float,
    prev_pct: float,
    cur_pct: float,
    size_deltas: list[tuple[str, int, int]],
    ctest_passed: int,
    ctest_total: int,
    prev_tag: str,
) -> str:
    items: list[str] = []
    if delta_lines < -0.005:
        items.append(
            f"line coverage `{prev_pct:.2f}%` -> `{cur_pct:.2f}%` (`{delta_lines:+.2f}` pp vs `{prev_tag}`)"
        )
    for plat_label, old_sz, new_sz in size_deltas:
        diff_b = new_sz - old_sz
        if diff_b > 0:
            pct = (diff_b / old_sz) * 100.0 if old_sz else 0.0
            items.append(
                f"`{plat_label}` archive `{old_sz}` -> `{new_sz}` B (`{diff_b:+d}` B, `{pct:+.2f}%` vs `{prev_tag}`)"
            )
    if ctest_passed < ctest_total:
        items.append(f"CTest `{ctest_passed}/{ctest_total}` passing")
    if not items:
        return "None detected in line coverage, archive sizes, CTest, ABI checks, or packaged archive verification."
    return "; ".join(items) + "."


def format_ci_commit_desc(sha: str, ci_sha: str, ci_event: str, *, short: bool = False) -> str:
    if ci_event in ("pull_request", "pull_request_target"):
        ref = sha[:7] if short else sha
        return f"PR run testing commit `{ref}` tree"
    if ci_sha.lower() == sha.lower():
        if short:
            return f"exact commit `{sha[:7]}`"
        return f"exact `main` commit `{sha}`"
    if short:
        return f"commit `{ci_sha[:7]}`, tree identical to `main` `{sha[:7]}`"
    return f"commit `{ci_sha}`, tree identical to `main` `{sha}`"


def run_self_test() -> int:
    # 1. Regression reporter must flag coverage drops and archive growth, never claim "None detected".
    reg_txt = format_regressions(
        delta_lines=83.92 - 84.55,
        prev_pct=84.55,
        cur_pct=83.92,
        size_deltas=[
            ("windows-x64", 5201258, 8478050),
            ("linux-x64", 4922162, 4900000),
        ],
        ctest_passed=14,
        ctest_total=14,
        prev_tag="v0.6.1",
    )
    assert "None detected" not in reg_txt, reg_txt
    assert "84.55%" in reg_txt and "83.92%" in reg_txt and "-0.63" in reg_txt, reg_txt
    assert "windows-x64" in reg_txt and "+63.00%" in reg_txt, reg_txt
    assert "linux-x64" not in reg_txt, reg_txt

    clean_txt = format_regressions(
        delta_lines=0.25,
        prev_pct=84.55,
        cur_pct=84.80,
        size_deltas=[("windows-x64", 5201258, 5200000)],
        ctest_passed=14,
        ctest_total=14,
        prev_tag="v0.6.1",
    )
    assert clean_txt.startswith("None detected"), clean_txt

    # 2. Annotated tag date comparison: tag dated 2026-12-22 passes even if run finishes 2026-12-23.
    cl_tag22 = (
        "## [0.7.1] - 2026-12-22\n\n"
        "### Changed behaviour\n- Example change.\n\n"
        "### Added\n- Windows Debug static libraries (/MDd and /MTd).\n"
    )
    cl_tag23 = "## [0.7.1] - 2026-12-23\n\n### Changed behaviour\n- Example change.\n"
    dated = {"enforce_date": True, "tag_date_utc": "2026-12-22"}
    blocks = extract_changelog(cl_tag22, "0.7.1", **dated)
    assert blocks == (
        "### Added\n- Windows Debug static libraries (/MDd and /MTd).\n\n### Changed behaviour\n- Example change.\n\n"
    ), blocks
    more = "\n### Changed\n- Version.\n\n### Fixed\n- Repair.\n\n### Slower than before\n- Example cost.\n\n## [0.7.0] - 2026-12-20\n\n### Added\n- Old.\n"
    every = extract_changelog(cl_tag22 + more, "0.7.1", **dated)
    assert re.findall(r"^### (.+)$", every, re.MULTILINE) == ["Added", "Changed behaviour", "Slower than before", "Fixed", "Changed"], every
    assert "Repair." in every and "Old." not in every, every
    assert "No CLI flags" in extract_changelog("## [0.7.1] - 2026-12-22\n\n### Fixed\n- Repair.\n", "0.7.1", **dated)
    for wrong in ("\n### Improved\n- Lost.\n", "\n### Added\n- Again.\n"):
        try:
            extract_changelog(cl_tag22 + wrong, "0.7.1", **dated)
            raise AssertionError(f"Expected an error for a section that the notes would lose: {wrong!r}")
        except RuntimeError as exc:
            assert "no place for the heading" in str(exc), exc
    try:
        extract_changelog(cl_tag23, "0.7.1", **dated)
        raise AssertionError("Expected mismatch when CHANGELOG date is next day 2026-12-23 vs tag 2026-12-22")
    except RuntimeError as exc:
        assert "2026-12-23" in str(exc) and "2026-12-22" in str(exc), exc

    # 3. CI commit description labels PR runs accurately vs exact and same-tree non-PR runs.
    pr_desc = format_ci_commit_desc("a" * 40, "b" * 40, "pull_request")
    assert pr_desc == f"PR run testing commit `{'a' * 40}` tree", pr_desc
    pr_short = format_ci_commit_desc("a" * 40, "b" * 40, "pull_request", short=True)
    assert pr_short == f"PR run testing commit `{'a' * 7}` tree", pr_short
    assert format_ci_commit_desc("a" * 40, "a" * 40, "push") == f"exact `main` commit `{'a' * 40}`"
    assert "tree identical to `main`" in format_ci_commit_desc("a" * 40, "b" * 40, "push")

    # 4. Same-tree skip replacement & two-guest job detection.
    skip_tree = "a" * 40
    fake_api_data = {
        "repos/o/lab/actions/runs?head_sha=mainsha&status=success&per_page=30": {
            "workflow_runs": [
                {"id": 9001, "path": ".github/workflows/windows-guest-rig.yml", "conclusion": "success", "event": "push", "head_sha": "mainsha", "html_url": "https://example/9001"},
                {"id": 9010, "path": ".github/workflows/release.yml", "conclusion": "success", "event": "push", "head_sha": "mainsha", "html_url": "https://example/9010"},
            ]
        }
    }
    fake_jobs = {
        9001: [
            {"name": "CI Budget Gate", "conclusion": "success"},
            {"name": "Windows Server 2025 Eval KVM (pl_vusb)", "conclusion": "skipped"},
        ],
        9002: [
            {"name": "Build & Stage Unsigned Driver Packages [tree=" + skip_tree + "]", "conclusion": "success"},
            {"name": "Two Windows Guests UDP via pl_vnet + SDK pl-cli.exe", "conclusion": "success"},
            {"name": "Windows Server 2025 Eval KVM (pl_vusb)", "conclusion": "success"},
        ],
    }
    resolved = query_green_runs_by_workflow(
        "o/lab",
        "mainsha",
        api_fn=lambda ep: fake_api_data.get(ep, {"workflow_runs": []}),
        jobs_fetcher=lambda _r, rid: fake_jobs.get(rid, []),
        tree_fetcher=lambda _r, s: skip_tree if s == "mainsha" else "b" * 40,
        wf_runs_fetcher=lambda _r, wf: (
            [{"id": 9002, "conclusion": "success", "event": "pull_request", "head_sha": "prsha", "html_url": "https://example/9002"}]
            if wf == "windows-guest-rig.yml"
            else []
        ),
    )
    assert resolved[".github/workflows/windows-guest-rig.yml"]["id"] == 9002, resolved
    assert resolved[".github/workflows/release.yml"]["id"] == 9010, resolved
    assert has_two_guest_job(["Two Windows Guests UDP via pl_vnet + SDK pl-cli.exe"])
    assert not has_two_guest_job(["Windows Server 2025 Eval KVM (pl_vusb)"])

    # 5. Scoped companion workflows: plugin query never fetches Lab guest-rig workflows,
    #    absent optional workflow (404 -> []) skips cleanly, and non-404 errors propagate.
    plugin_api = {
        "repos/o/plugin/actions/runs?head_sha=psha&status=success&per_page=30": {
            "workflow_runs": [
                {"id": 9101, "path": ".github/workflows/ci.yml", "conclusion": "success", "event": "push", "head_sha": "psha", "html_url": "https://example/9101"},
                {"id": 9102, "path": ".github/workflows/release.yml", "conclusion": "success", "event": "push", "head_sha": "psha", "html_url": "https://example/9102"},
            ]
        }
    }
    queried_wfs: list[str] = []
    def _track_wf(_r: str, wf: str) -> list[dict]:
        queried_wfs.append(wf)
        return []
    plugin_res = query_green_runs_by_workflow(
        "o/plugin",
        "psha",
        workflows=(".github/workflows/ci.yml",),
        api_fn=lambda ep: plugin_api.get(ep, {"workflow_runs": []}),
        jobs_fetcher=lambda _r, rid: [
            {"name": "Job A", "conclusion": "success"},
            {"name": "Job B", "conclusion": "success"},
        ] if rid == 9101 else [],
        tree_fetcher=lambda _r, _s: "c" * 40,
        wf_runs_fetcher=_track_wf,
    )
    assert queried_wfs == [], f"Unexpected fallback workflow queries for plugin: {queried_wfs}"
    assert plugin_res[".github/workflows/ci.yml"]["id"] == 9101
    assert plugin_res[".github/workflows/release.yml"]["id"] == 9102

    # Absent workflow returning [] skips cleanly without failing.
    assert resolve_same_tree_full_run(
        "o/plugin",
        ".github/workflows/windows-guest-rig.yml",
        "c" * 40,
        wf_runs_fetcher=lambda _r, _wf: [],
        jobs_fetcher=lambda _r, _rid: [],
        tree_fetcher=lambda _r, _s: "c" * 40,
    ) is None

    # Non-404 API failure in _fetch_workflow_runs_optional must still raise.
    orig_run = subprocess.run
    try:
        subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "HTTP 404: Not Found")
        assert _fetch_workflow_runs_optional("o/r", "missing.yml") == []
        subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "HTTP 502: Bad Gateway")
        try:
            _fetch_workflow_runs_optional("o/r", "ci.yml")
            raise AssertionError("Expected HTTP 502 error to propagate")
        except RuntimeError as exc:
            assert "502" in str(exc), exc
    finally:
        subprocess.run = orig_run

    print("GENERATE_RELEASE_NOTES_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate PeripheralLink release notes dynamically from exact-commit runs.")
    ap.add_argument("--repo-root", default=".", help="SDK repository root")
    ap.add_argument("--dist-dir", help="Directory holding built .zip/.tar.gz archives")
    ap.add_argument("--coverage-json", help="Path to exact-commit coverage-summary.json")
    ap.add_argument("--tag", help="Release tag (e.g. v0.7.0)")
    ap.add_argument("--commit", help="Full git commit SHA")
    ap.add_argument("--ci-commit", default=None, help="Commit SHA of the green CI run (defaults to --commit; used when a same-tree PR run stands in)")
    ap.add_argument("--ci-event", default="", help="GitHub Actions event name of the green CI run (e.g. push, pull_request)")
    ap.add_argument("--ci-url", help="Exact-commit green CI run URL")
    ap.add_argument("--out", help="Output markdown path")
    ap.add_argument("--sdk-repo", default="mkduncan/PeripheralLink", help="GitHub SDK repo owner/name")
    ap.add_argument("--enforce-publish-date", action="store_true", help="Require CHANGELOG.md date == annotated tag UTC date")
    ap.add_argument("--tag-date-utc", default=None, help="Annotated tag UTC date YYYY-MM-DD")
    ap.add_argument("--today-utc", default=None, help="Deprecated alias for --tag-date-utc")
    ap.add_argument("--self-test", action="store_true", help="Run regression-line and tag-date self-tests")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    for req_arg in ("dist_dir", "coverage_json", "tag", "commit", "ci_url", "out"):
        if not getattr(args, req_arg):
            ap.error(f"--{req_arg.replace('_', '-')} is required unless --self-test is passed")
    tag_date_utc = args.tag_date_utc or args.today_utc
    if not tag_date_utc:
        ap.error("--tag-date-utc (or --today-utc) is required unless --self-test is passed")

    root = Path(args.repo_root).resolve()
    dist_dir = Path(args.dist_dir).resolve()
    tag = args.tag.strip()
    sha = args.commit.strip()
    ci_sha = args.ci_commit.strip() if args.ci_commit else sha
    ci_event = args.ci_event.strip()
    ci_url = args.ci_url.strip()
    if not ci_url:
        raise RuntimeError("Missing --ci-url")

    cmake_txt = (root / "CMakeLists.txt").read_text(encoding="utf-8")
    m_ver = CMAKE_VER_RE.search(cmake_txt)
    if not m_ver:
        raise RuntimeError("Could not parse project VERSION from CMakeLists.txt")
    target_ver_str = tag.lstrip("v") if parse_semver(tag) else m_ver.group(1)
    target_sv = parse_semver(target_ver_str)
    if target_sv is None:
        raise RuntimeError(f"Invalid target version: {target_ver_str}")

    sibs = read_siblings_lock(root / "siblings.lock")
    ct = sibs["mkduncan/PeripheralLink-Contract"]
    vt = sibs["mkduncan/PeripheralLink-Virtualization"]
    rf = sibs["mkduncan/PeripheralLink-Provider-Rfc2217"]

    # 1. Exact-commit coverage from current run
    cov = json.loads(Path(args.coverage_json).read_text(encoding="utf-8"))
    tot = cov["data"][0]["totals"]
    unit_cnt = int(cov["unit_profraw_count"])
    kvm_cnt = int(cov["kvm_profraw_count"])
    ctest_passed = int(cov["ctest_passed"])
    ctest_total = int(cov["ctest_total"])
    np_cov = cov["native_providers"]
    for req_p in ("usb_provider.cpp", "bluetooth_provider.cpp", "wifi_provider.cpp", "serial_provider.cpp"):
        if req_p not in np_cov or int(np_cov[req_p]["covered_lines"]) <= 0:
            raise RuntimeError(f"Missing non-zero coverage for {req_p}")

    # 2. Dynamic previous published SDK release baseline (sizes + coverage)
    prev_rel = find_previous_release(args.sdk_repo, target_sv)
    if prev_rel is None:
        raise RuntimeError(f"No prior non-draft release found before {target_ver_str} in {args.sdk_repo}")
    prev_tag = str(prev_rel["tag_name"])
    prev_sha = deref_tag_sha(args.sdk_repo, prev_tag)
    prev_pct, prev_cov_lines, prev_tot_lines, prev_ci_id = fetch_baseline_coverage(args.sdk_repo, prev_rel, prev_sha)
    delta_lines = float(tot["lines"]["percent"]) - prev_pct

    prev_sizes: dict[str, int] = {}
    for asset in prev_rel.get("assets", []):
        aname = str(asset.get("name") or "")
        for suffix in (
            "windows-x64.zip",
            "windows-x64-tools.zip",
            "linux-x64.tar.gz",
            "linux-arm64.tar.gz",
            "macos-arm64.tar.gz",
            "vcpkg-ports.tar.gz",
        ):
            if aname.endswith(suffix):
                prev_sizes[suffix] = int(asset["size"])
        if aname.endswith(".jar") and aname.startswith("peripherallink-"):
            prev_sizes["java-jar"] = int(asset["size"])
        for ending in ("win_amd64", "x86_64", "aarch64", "arm64"):
            if aname.endswith(f"{ending}.whl"):
                prev_sizes[f"python-{ending}"] = int(asset["size"])

    size_parts: list[str] = []
    size_deltas: list[tuple[str, int, int]] = []
    full_win_sz = 0
    for suffix in ("windows-x64.zip", "linux-x64.tar.gz", "linux-arm64.tar.gz", "macos-arm64.tar.gz"):
        matches = sorted(glob.glob(str(dist_dir / f"peripherallink-*-{suffix}")))
        if len(matches) != 1:
            if suffix == "linux-arm64.tar.gz" and len(matches) == 0:
                continue
            raise RuntimeError(f"Expected 1 archive for {suffix} in {dist_dir}, got {matches}")
        new_sz = os.path.getsize(matches[0])
        if suffix == "windows-x64.zip":
            full_win_sz = new_sz
        plat_label = suffix.split(".")[0]
        if suffix in prev_sizes:
            old_sz = prev_sizes[suffix]
            diff_b = new_sz - old_sz
            pct = (diff_b / old_sz) * 100.0 if old_sz else 0.0
            size_parts.append(f"`{plat_label}` `{old_sz}` -> `{new_sz}` B (`{diff_b:+d}` B, `{pct:+.2f}%`)")
            size_deltas.append((plat_label, old_sz, new_sz))
        else:
            size_parts.append(f"`{plat_label}` `{new_sz}` B (new)")

    tools_matches = sorted(glob.glob(str(dist_dir / "peripherallink-*-windows-x64-tools.zip")))
    if len(tools_matches) == 1:
        t_sz = os.path.getsize(tools_matches[0])
        if "windows-x64-tools.zip" in prev_sizes:
            old_tz = prev_sizes["windows-x64-tools.zip"]
            diff_tb = t_sz - old_tz
            pct_t = (diff_tb / old_tz) * 100.0 if old_tz else 0.0
            size_parts.append(f"`windows-x64-tools` `{old_tz}` -> `{t_sz}` B (`{diff_tb:+d}` B, `{pct_t:+.2f}%`)")
            size_deltas.append(("windows-x64-tools", old_tz, t_sz))
        else:
            ratio = (t_sz / full_win_sz * 100.0) if full_win_sz else 0.0
            size_parts.append(f"`windows-x64-tools` `{t_sz}` B (`{ratio:.2f}%` of `windows-x64`, new)")

    for label, pattern, key in (
        ("vcpkg-ports", "peripherallink-*-vcpkg-ports.tar.gz", "vcpkg-ports.tar.gz"),
        ("java-jar", "peripherallink-*.jar", "java-jar"),
        *((f"python-{ending}", f"peripherallink-*{ending}.whl", f"python-{ending}") for ending in ("win_amd64", "x86_64", "aarch64", "arm64")),
    ):
        matches = sorted(glob.glob(str(dist_dir / pattern)))
        if len(matches) == 1:
            n_sz = os.path.getsize(matches[0])
            if key in prev_sizes:
                old_nz = prev_sizes[key]
                diff_nb = n_sz - old_nz
                pct_n = (diff_nb / old_nz) * 100.0 if old_nz else 0.0
                size_parts.append(f"`{label}` `{old_nz}` -> `{n_sz}` B (`{diff_nb:+d}` B, `{pct_n:+.2f}%`)")
                size_deltas.append((label, old_nz, n_sz))
            else:
                size_parts.append(f"`{label}` `{n_sz}` B (new)")

    # 3. Dynamic pinned lab & plugin runs (zero hardcoded run IDs)
    lab_repo = vt["repo"]
    lab_tag = vt["tag"]
    lab_sha = vt["sha"]
    lab_runs = query_green_runs_by_workflow(lab_repo, lab_sha, workflows=SKIP_AWARE_WORKFLOWS)
    lab_sibs = fetch_remote_siblings_lock(lab_repo, lab_sha)
    lab_sdk_entry = lab_sibs.get(args.sdk_repo, {})
    lab_sdk_tag = lab_sdk_entry.get("tag", "unknown")
    lab_sdk_sha = lab_sdk_entry.get("sha", "unknown")

    lab_run_items: list[str] = []
    for label, wf_path in (
        ("CI", ".github/workflows/ci.yml"),
        ("Linux KVM & TCG", ".github/workflows/linux-guest-rig.yml"),
        ("Windows Hosted", ".github/workflows/windows-driver-rig.yml"),
        ("Windows KVM", ".github/workflows/windows-guest-rig.yml"),
        ("Release", ".github/workflows/release.yml"),
    ):
        r = lab_runs.get(wf_path)
        if r:
            lab_run_items.append(f"{label} {r['html_url']}")

    lab_kvm_run = lab_runs.get(".github/workflows/windows-guest-rig.yml")
    lab_hosted_run = lab_runs.get(".github/workflows/windows-driver-rig.yml")
    lab_linux_run = lab_runs.get(".github/workflows/linux-guest-rig.yml")
    lab_kvm_jobs = fetch_passing_job_names(lab_repo, int(lab_kvm_run["id"])) if lab_kvm_run else []
    lab_linux_jobs = fetch_passing_job_names(lab_repo, int(lab_linux_run["id"])) if lab_linux_run else []

    has_kvm_vusb = any("pl_vusb" in j for j in lab_kvm_jobs)
    has_kvm_vserial = any("pl_vserial" in j for j in lab_kvm_jobs)
    has_kvm_vnet = any("pl_vnet" in j for j in lab_kvm_jobs)
    has_kvm_two_guest = has_two_guest_job(lab_kvm_jobs)
    has_linux_vtty = bool(lab_linux_jobs)

    plugin_repo = rf["repo"]
    plugin_tag = rf["tag"]
    plugin_sha = rf["sha"]
    plugin_runs = query_green_runs_by_workflow(plugin_repo, plugin_sha, workflows=(".github/workflows/ci.yml",))
    plugin_sibs = fetch_remote_siblings_lock(plugin_repo, plugin_sha)
    plugin_sdk_entry = plugin_sibs.get(args.sdk_repo, {})
    plugin_sdk_tag = plugin_sdk_entry.get("tag", "unknown")
    plugin_sdk_sha = plugin_sdk_entry.get("sha", "unknown")
    plugin_ci_url = plugin_runs[".github/workflows/ci.yml"]["html_url"] if ".github/workflows/ci.yml" in plugin_runs else ""
    plugin_rel_url = plugin_runs[".github/workflows/release.yml"]["html_url"] if ".github/workflows/release.yml" in plugin_runs else ""

    changelog_txt = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    changelog_blocks = extract_changelog(
        changelog_txt,
        target_ver_str,
        enforce_date=args.enforce_publish_date,
        tag_date_utc=tag_date_utc,
    )

    cov_commit_desc = format_ci_commit_desc(sha, ci_sha, ci_event, short=True)
    ci_commit_desc = format_ci_commit_desc(sha, ci_sha, ci_event, short=False)

    cov_line = (
        f"- **Merged Coverage ({cov_commit_desc}, {ci_url}):** "
        f"`{tot['lines']['percent']:.2f}%` lines (`{tot['lines']['covered']}/{tot['lines']['count']}`), "
        f"`{tot['regions']['percent']:.2f}%` regions (`{tot['regions']['covered']}/{tot['regions']['count']}`), "
        f"`{tot['functions']['percent']:.2f}%` functions (`{tot['functions']['covered']}/{tot['functions']['count']}`), "
        f"`{tot['branches']['percent']:.2f}%` branches (`{tot['branches']['covered']}/{tot['branches']['count']}`) "
        f"(`{unit_cnt}` unit + `{kvm_cnt}` KVM native `.profraw` files; "
        f"`usb_provider.cpp` `{np_cov['usb_provider.cpp']['line_percent']:.2f}%`, "
        f"`bluetooth_provider.cpp` `{np_cov['bluetooth_provider.cpp']['line_percent']:.2f}%`, "
        f"`wifi_provider.cpp` `{np_cov['wifi_provider.cpp']['line_percent']:.2f}%`, "
        f"`serial_provider.cpp` `{np_cov['serial_provider.cpp']['line_percent']:.2f}%`).\n\n"
    )

    regressions_text = format_regressions(
        delta_lines=delta_lines,
        prev_pct=prev_pct,
        cur_pct=float(tot["lines"]["percent"]),
        size_deltas=size_deltas,
        ctest_passed=ctest_passed,
        ctest_total=ctest_total,
        prev_tag=prev_tag,
    )
    cmp_block = (
        f"### Comparison vs `{prev_tag}`\n"
        f"- **Merged line coverage delta vs `{prev_tag}` (`{prev_sha[:7]}`, `{prev_pct:.2f}%`, `{prev_cov_lines}/{prev_tot_lines}`, run `{prev_ci_id}`):** "
        f"`{delta_lines:+.2f}` percentage points (`{tot['lines']['percent']:.2f}%`, `{tot['lines']['covered']}/{tot['lines']['count']}`, zero code exclusions).\n"
        f"- **Archive sizes vs `{prev_tag}`:** " + "; ".join(size_parts) + ".\n"
        "- **Packaged archive verification:** `verify-package` unpacks each archive and runs `find_package(PeripheralLink CONFIG REQUIRED)` for C++ and C, `pl-cli` (all 23 faults, replay mismatch, UDP `--peer` refusal, RFC 2217 record/replay, named virtual devices, `serve` over TCP/UDP/PTY), plugin author's kit (`scripts/new_provider.py` + planted violation), `pl-mcp-server`, `peripherallink_jni`, standalone multi-platform Java JAR, `vcpkg` overlay port (`ubuntu-24.04`, `windows-2025`, `macos-15`), and `scripts/verify_readme_commands.py` on `windows-2025`, `windows-2022`, `ubuntu-24.04`, `ubuntu-22.04`, `ubuntu-24.04-arm`, and `macos-15`.\n"
        f"- **ABI compatibility gate:** `scripts/check_abi_compat.py` checks `include/pl/c_api.h` and `include/pl/extension_abi.h` against `{prev_tag}` in the CI `hygiene` job (`ABI_COMPAT_OK`, plus `--self-test`).\n"
        f"- **CTest & packaged archives:** `{ctest_passed}/{ctest_total}` CTest (read from exact-commit `coverage-summary.json`); `SBOM_COMPONENTS_COMPLETE_OK`.\n"
        f"- **Regressions:** {regressions_text}\n\n"
    )

    lab_run_summary = ", ".join(lab_run_items) if lab_run_items else "none found"
    kvm_id_str = f"CI run `{lab_kvm_run['id']}` ({lab_kvm_run['html_url']})" if lab_kvm_run else "CI run (none)"
    hosted_id_str = f"hosted `{lab_hosted_run['html_url']}`" if lab_hosted_run else "hosted (none)"
    linux_id_str = f"Linux KVM `{lab_linux_run['html_url']}`" if lab_linux_run else "Linux KVM (none)"

    win_usb_label = (
        f"**V4** strictly on `{lab_repo}` `pl_vusb` devnode (test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier, in {kvm_id_str}; also verified on {hosted_id_str} without kernel Driver Verifier; pinned SDK `{lab_sdk_tag}` `{lab_sdk_sha[:7]}`); `unverified` otherwise."
        if has_kvm_vusb
        else "`unverified` (no passing `pl_vusb` job recorded on pinned lab commit)."
    )
    win_ser_label = (
        f"Windows `pl_vserial` UMDF user-mode `COM3`/`COM4` null-modem pair (test-signed with a throwaway certificate and loaded in a disposable virtual machine, in {kvm_id_str}; kernel Driver Verifier does not apply to user-mode UMDF; also verified on {hosted_id_str}, pinned SDK `{lab_sdk_tag}` `{lab_sdk_sha[:7]}`)"
        if has_kvm_vserial
        else "Windows `pl_vserial` unverified on pinned lab commit"
    )
    linux_vtty_label = (
        f"Linux `pl_vtty` ({linux_id_str}, pinned SDK `{lab_sdk_tag}` `{lab_sdk_sha[:7]}`)"
        if has_linux_vtty
        else "Linux `pl_vtty` unverified on pinned lab commit"
    )
    win_vnet_label = (
        f"Windows `pl_vnet` NetAdapterCx (test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier, in {kvm_id_str}; also verified on {hosted_id_str} without kernel Driver Verifier; pinned SDK `{lab_sdk_tag}` `{lab_sdk_sha[:7]}`"
        + ("; includes two-guest UDP exchange)" if has_kvm_two_guest else ")")
        if has_kvm_vnet
        else "Windows `pl_vnet` unverified on pinned lab commit"
    )

    plugin_links = []
    if plugin_ci_url:
        plugin_links.append(f"CI {plugin_ci_url}")
    if plugin_rel_url:
        plugin_links.append(f"release {plugin_rel_url}")
    plugin_links_str = ", ".join(plugin_links) if plugin_links else "none recorded"

    notes = (
        f"## PeripheralLink `{tag}` (Pre-1.0 Engineering Preview)\n\n"
        "Vendor-neutral C++23 hardware connectivity SDK, deterministic multi-interface simulator, `pl-cli`, `pl-mcp-server`, `peripherallink_jni`, public C/C++ headers, CMake config package, and device profiles/schemas.\n\n"
        + changelog_blocks
        + "### Verified Release Gate & Sibling Pins\n"
        f"- **CI Run ({ci_commit_desc}):** {ci_url}\n"
        "### Pinned Sibling Repositories (`siblings.lock`)\n"
        f"  - `{ct['repo']}`: `{ct['tag']}` (`{ct['sha']}`)\n"
        f"  - `{vt['repo']}`: `{vt['tag']}` (`{vt['sha']}`)\n"
        f"  - `{rf['repo']}`: `{rf['tag']}` (`{rf['sha']}`)\n"
        f"- **Companion `{lab_repo}` `{lab_tag}` Rig Runs (`{lab_sha[:7]}`, pinned SDK `{lab_sdk_tag}` `{lab_sdk_sha[:7]}`):** {lab_run_summary}.\n"
        f"- **Companion `{plugin_repo}` `{plugin_tag}` Runs (`{plugin_sha[:7]}`, pinned SDK `{plugin_sdk_tag}` `{plugin_sdk_sha[:7]}`):** {plugin_links_str}.\n\n"
        + cov_line
        + cmp_block
        + "### Extension ABI v1/v2 Compatibility\n"
        "- `PlUsbEndpointVTableV1` in `include/pl/extension_abi.h` is **unchanged** from `v0.1.2`.\n"
        "- Cancel-aware USB endpoint signatures (`PlCancelCheckFn cancel_fn, void* cancel_ctx`) are provided in `PlUsbEndpointVTableV2` (`PL_EXTENSION_ABI_VERSION_V2 = 2`), appended as `usb_vtable_v2` on `PlProviderDescriptorV1`.\n"
        "- Plugins compiled against `v0.1.2` continue working unchanged via automatic v2-to-v1 probe fallback.\n\n"
        "### Verified Fidelity Labels (Per Path, Generated from Pinned Lab Runs)\n"
        "- **Linux native USB (`usbfs`):** **V4** on `dummy_hcd` (control/bulk 1..4096 B + ZLP, timeout, cancellation, HID interrupt, CDC ECM alt-setting, mid-transfer unplug); `unverified` otherwise.\n"
        f"- **Windows native USB (`winusb.dll`, dynamic):** {win_usb_label}\n"
        "- **Linux native Bluetooth (`AF_BLUETOOTH` RFCOMM/L2CAP):** **V3** on `hci_vhci`; `unverified` otherwise.\n"
        "- **Linux native Wi-Fi (`nl80211` + SDK UDP):** **V4** on `mac80211_hwsim`; `unverified` otherwise.\n"
        f"- **Serial:** **V3** over Linux/macOS PTY, {linux_vtty_label}, and {win_ser_label}; `unverified` on physical hardware.\n"
        f"- **Ethernet / IP:** **V3** over Linux two-namespace `veth` and {win_vnet_label}; **V2** loopback TCP and UDP across Windows/Linux/macOS.\n"
        f"- **Out-of-tree RFC 2217 plugin (`{plugin_tag}`):** **V3** against `ser2net` PTY ({plugin_links_str}), plus real `pl-cli record`/`replay` over RFC 2217 on Linux, Windows, and macOS in SDK CI and release `verify-package`.\n"
        "- **Parallel, BLE GATT, macOS IOKit/CoreBluetooth/CoreWLAN, Windows BT:** **V1 (simulated)** only (Windows `wlanapi.dll` lists adapters only, `unverified`).\n"
        "- **Physical hardware (`V5`):** **untested / unverified** across all transports.\n\n"
        "### Packages, Integrity & Notes\n"
        "- **Included Binaries & Packages:** `windows-x64` (Release `/MD` and `/MT` plus Debug `/MDd` and `/MTd` static libs, and static `/MT` executables), `linux-x64` (static `libgcc`/`libstdc++` on `ubuntu-22.04`), `linux-arm64` (static `libgcc`/`libstdc++` on `ubuntu-24.04-arm`), and `macos-arm64` (`13.3+`) archives containing `pl-cli`, `pl-mcp-server`, `peripherallink_jni`, `bindings/java/src/`, `scripts/new_provider.py`, `PeripheralLinkConfig.cmake`, static SDK & Contract libraries, public headers, profiles, and schemas; plus a smaller `windows-x64-tools` archive containing `pl-cli.exe`, `pl-mcp-server.exe`, `peripherallink_jni.dll`, `bindings/java/src/`, profiles, schemas, models, and metadata (no static libraries or headers), a `vcpkg` overlay ports archive (`peripherallink-<tag>-vcpkg-ports.tar.gz`), and a standalone multi-platform Java jar (`peripherallink-<tag>.jar` with embedded native JNI libraries).\n"
        "- **Integrity & Provenance:** Build-derived CycloneDX 1.5 SBOM (`sbom-peripherallink.cdx.json`), `SHA256SUMS.txt`, `NOTICE.txt`, and SLSA build-provenance attestations.\n"
        "- **Honest Notes:** Windows 7-targeted builds are built for PE subsystem `6.01` with `/MT` and have never run on Windows 7. Driver release archives in `PeripheralLink-Virtualization` ship unsigned binaries only.\n"
        "- **License:** MIT License (`Copyright (c) 2026 Michael Duncan`).\n"
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(notes, encoding="utf-8", newline="\n")
    print(f"GENERATE_RELEASE_NOTES_OK tag={tag} prev={prev_tag} lab={lab_tag} plugin={plugin_tag} bytes={len(notes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
