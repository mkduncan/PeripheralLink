#!/usr/bin/env python3
"""
Check that README.md and release notes do not cite an older PeripheralLink SDK,
Virtualization (lab), RFC 2217 plugin, or Contract release than the pinned or
latest published release.

A version below the one that this repository pins is an error. With `--online`,
a version below the latest published release is an error only with
`--release-gate`, and a warning without it: another repository can publish a
release at any time, and no change here has caused that.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SEMVER_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)\b")
VER_TOKEN_RE = re.compile(
    r"(?:releases/download/|peripherallink-provider-rfc2217-|peripherallink-|\bv?)(\d+)\.(\d+)\.(\d+)\b",
    re.IGNORECASE,
)

SDK_CMAKE_VER_RE = re.compile(r"project\([^)]*VERSION\s+(\d+\.\d+\.\d+)")
COMPARISON_HEADING_RE = re.compile(r"^#{1,6}\s+Comparison\s+vs\b", re.IGNORECASE)
ABI_EXEMPT_RE = re.compile(
    r"(PlUsbEndpointVTableV1.*v0\.1\.2|against\s+`?v0\.1\.2`?|check_abi_compat\.py|ABI_COMPAT_OK|Extension ABI v1/v2|"
    r"unchanged\s+from\s+`?v0\.1\.2`?|compiled\s+against\s+`?v0\.1\.2`?|SDK\s+`?v0\.1\.2`?)",
    re.IGNORECASE,
)

COMPONENT_MARKERS = (
    ("plugin", re.compile(r"PeripheralLink-Provider-Rfc2217|peripherallink-provider-rfc2217|RFC\s*2217\s+plugin|\bplugin\b", re.IGNORECASE)),
    ("lab", re.compile(r"PeripheralLink-Virtualization|\blab\b", re.IGNORECASE)),
    ("contract", re.compile(r"PeripheralLink-Contract|\bcontract\b", re.IGNORECASE)),
    ("sdk", re.compile(r"PeripheralLink(?!-)|peripherallink-(?!provider-)|\bSDK\b|releases/download/", re.IGNORECASE)),
)


def parse_semver(s: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.fullmatch(s.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def fmt_ver(v: tuple[int, int, int]) -> str:
    return f"{v[0]}.{v[1]}.{v[2]}"


def max_ver(a: tuple[int, int, int] | None, b: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if a >= b else b


def read_sdk_version(cmake_path: Path) -> tuple[int, int, int] | None:
    if not cmake_path.is_file():
        return None
    txt = cmake_path.read_text(encoding="utf-8")
    m = SDK_CMAKE_VER_RE.search(txt)
    if not m:
        return None
    return parse_semver(m.group(1))


def read_sibling_versions(lock_path: Path) -> dict[str, tuple[int, int, int]]:
    out: dict[str, tuple[int, int, int]] = {}
    if not lock_path.is_file():
        return out
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    mapping = {
        "mkduncan/PeripheralLink-Contract": "contract",
        "mkduncan/PeripheralLink-Virtualization": "lab",
        "mkduncan/PeripheralLink-Provider-Rfc2217": "plugin",
    }
    for sib in data.get("siblings", []):
        comp = mapping.get(sib.get("repo", ""))
        if not comp:
            continue
        parsed = parse_semver(str(sib.get("tag", "")))
        if parsed is not None:
            out[comp] = parsed
    return out


def parse_paginated_releases(raw_text: str) -> list[dict]:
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
                        raise json.JSONDecodeError("expected release object inside nested array", raw_text, idx)
                    items.append(inner)
            elif isinstance(entry, dict):
                items.append(entry)
            else:
                raise json.JSONDecodeError("expected release object or array page", raw_text, idx)
    return items


def fetch_latest_published_version(repo: str) -> tuple[tuple[int, int, int] | None, str | None]:
    p = subprocess.run(
        ["gh", "api", f"repos/{repo}/releases", "--paginate", "--slurp"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return None, f"gh api failed for {repo}: {p.stderr.strip()}"
    try:
        items = parse_paginated_releases(p.stdout)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON listing releases for {repo}: {exc}"
    best: tuple[int, int, int] | None = None
    for rel in items:
        if rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        sv = parse_semver(tag)
        if sv is not None:
            best = max_ver(best, sv)
    return best, None


def _classify_component(line: str, match_start: int, match_text: str) -> str | None:
    low = match_text.lower()
    if low.startswith("peripherallink-provider-rfc2217-"):
        return "plugin"
    if low.startswith("peripherallink-"):
        return "sdk"

    prefix = line[:match_start]
    # Pick the closest preceding component marker on the same line.
    best_comp: str | None = None
    best_end = -1
    for comp, pat in COMPONENT_MARKERS:
        for m in pat.finditer(prefix):
            if m.end() > best_end:
                best_end = m.end()
                best_comp = comp
    # Require marker to be reasonably close (avoid cross-sentence bleed on long table rows).
    if best_comp is not None and (match_start - best_end) <= 80:
        return best_comp
    # Explicitly recognize quickstart download version selectors as SDK versions.
    if re.search(r"\bPL_VERSION\b|^\s*\$ver\s*=", prefix):
        return "sdk"
    return None


def _is_exempt_delta_token(line: str, match_start: int, ver: tuple[int, int, int], in_comparison: bool) -> bool:
    prefix = line[max(0, match_start - 24):match_start]
    if in_comparison and re.search(r"\b(vs|from)\s+`?v?$", prefix, re.IGNORECASE):
        return True
    if ABI_EXEMPT_RE.search(line) and ver == (0, 1, 2):
        return True
    if re.search(r"check_abi_compat\.py.*--baseline-ref\s+`?v?$", prefix, re.IGNORECASE):
        return True
    if re.search(r"\bABI compatibility gate\b|\bABI_COMPAT_OK\b", line, re.IGNORECASE) and re.search(
        r"\b(against|vs)\s+`?v?$", prefix, re.IGNORECASE
    ):
        return True
    # Allow explicit cross-repo attribution describing which SDK commit a pinned lab/plugin release ran.
    if re.search(r"\bpinned\s+`?SDK\s+`?v?$", line[max(0, match_start - 24):match_start], re.IGNORECASE):
        return True
    if in_comparison and re.search(r"\b(delta|sizes)\s+vs\s+`?v?$", line[max(0, match_start - 40):match_start], re.IGNORECASE):
        return True
    # Only skip explicit "Comparison vs X.Y.Z" heading itself; check other lines inside unless explicit delta.
    return False


def scan_file(path: Path, mins: dict[str, tuple[int, int, int]]) -> list[str]:
    errs: list[str] = []
    text = path.read_text(encoding="utf-8")
    in_comparison = False
    comparison_level = 0

    for lineno, line in enumerate(text.splitlines(), 1):
        hm = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hm:
            lvl = len(hm.group(1))
            if COMPARISON_HEADING_RE.match(line):
                in_comparison = True
                comparison_level = lvl
                continue
            if in_comparison and lvl <= comparison_level:
                in_comparison = False
                comparison_level = 0

        for m in VER_TOKEN_RE.finditer(line):
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if _is_exempt_delta_token(line, m.start(), ver, in_comparison):
                continue
            comp = _classify_component(line, m.start(), m.group(0))
            if comp is None or comp not in mins:
                continue
            # Also skip tool versions like "ser2net 4.6.0", "WDK 10.0.26100", "CMake 3.24", "macOS 10.15"
            before_tok = line[max(0, m.start() - 16):m.start()].lower()
            if any(t in before_tok for t in ("ser2net", "gcc", "clang", "cmake", "macos", "xcode", "openjdk", "temurin", "wdk", "kmdf", "umdf", "kernel", "linux ", "ubuntu")):
                continue
            min_v = mins[comp]
            if ver < min_v:
                errs.append(
                    f"{path}:{lineno}: stale {comp} version {fmt_ver(ver)} < required minimum {fmt_ver(min_v)} | {line.strip()[:160]}"
                )
    return errs


def check_files(
    paths: list[Path],
    pinned: dict[str, tuple[int, int, int]],
    published: dict[str, tuple[int, int, int]],
    release_gate: bool,
) -> tuple[list[str], list[str]]:
    """Returns what is wrong, and what is only behind a published release and does not count here."""
    latest = {comp: max_ver(pinned.get(comp), published.get(comp)) for comp in {*pinned, *published}}
    errs = [e for path in paths for e in scan_file(path, latest if release_gate else pinned)]
    if release_gate:
        return errs, []
    # Of the lines that are behind a published release, those that are not behind the pinned one too.
    places = {e.split(" < ", 1)[0] for e in errs}
    return errs, [w for path in paths for w in scan_file(path, latest) if w.split(" < ", 1)[0] not in places]


def run_self_test() -> int:
    mins = {
        "sdk": (0, 7, 0),
        "lab": (0, 6, 0),
        "plugin": (0, 2, 4),
        "contract": (0, 1, 1),
    }
    # Pagination tests: concatenated multi-page arrays and --slurp nested arrays.
    concat_pages = '[{"tag_name":"v0.6.1","draft":false}]\n[{"tag_name":"v0.7.0","draft":false}]'
    slurp_pages = '[[{"tag_name":"v0.6.1","draft":false}],[{"tag_name":"v0.7.0","draft":false}]]'
    for label, payload in (("concat", concat_pages), ("slurp", slurp_pages)):
        parsed = parse_paginated_releases(payload)
        tags = [item.get("tag_name") for item in parsed]
        if tags != ["v0.6.1", "v0.7.0"]:
            print(f"SELF-TEST FAIL: paginated {label} parse returned {tags}", file=sys.stderr)
            return 1

    clean_readme = (
        "# PeripheralLink (`v0.7.0`)\n\n"
        "- Consumes `PeripheralLink-Contract` (`v0.1.1`), `PeripheralLink-Virtualization` (`v0.6.0`), "
        "and `PeripheralLink-Provider-Rfc2217` (`v0.2.4`).\n"
        "- `PlUsbEndpointVTableV1` in `include/pl/extension_abi.h` is unchanged from `v0.1.2`.\n"
        "- Download `peripherallink-v0.7.0-linux-x64.tar.gz`.\n"
        'PL_VERSION="${PL_VERSION:-0.7.0}"\n'
        '$ver = "0.7.0"\n'
    )
    clean_notes = (
        "## PeripheralLink `v0.7.0`\n\n"
        "- Companion `PeripheralLink-Virtualization` `v0.6.0` runs.\n"
        "- Out-of-tree `PeripheralLink-Provider-Rfc2217` `v0.2.4`.\n"
        "- `PeripheralLink-Contract` `v0.1.1`.\n\n"
        "### Comparison vs `v0.6.1`\n"
        "- Line coverage delta vs `v0.6.1`: +0.50 pp.\n"
        "- ABI compatibility gate: `scripts/check_abi_compat.py` checks against `v0.6.1` (`ABI_COMPAT_OK`).\n\n"
        "### Extension ABI v1/v2 Compatibility\n"
        "- Plugins compiled against `v0.1.2` continue working unchanged.\n"
    )

    with tempfile.TemporaryDirectory(prefix="pl_ver_fresh_") as td:
        tmp = Path(td)
        r_clean = tmp / "README.md"
        n_clean = tmp / "notes.md"
        r_clean.write_text(clean_readme, encoding="utf-8")
        n_clean.write_text(clean_notes, encoding="utf-8")

        errs = scan_file(r_clean, mins) + scan_file(n_clean, mins)
        if errs:
            print(f"SELF-TEST FAIL: clean inputs failed: {errs}", file=sys.stderr)
            return 1

        cases = [
            ("stale_sdk_readme", clean_readme.replace("v0.7.0", "v0.6.1", 1), clean_notes, "sdk"),
            ("stale_bash_quickstart", clean_readme.replace("PL_VERSION:-0.7.0", "PL_VERSION:-0.5.0"), clean_notes, "sdk"),
            ("stale_ps_quickstart", clean_readme.replace('$ver = "0.7.0"', '$ver = "0.5.0"'), clean_notes, "sdk"),
            ("stale_lab_notes", clean_readme, clean_notes.replace("PeripheralLink-Virtualization` `v0.6.0`", "PeripheralLink-Virtualization` `v0.5.0`"), "lab"),
            ("stale_plugin_readme", clean_readme.replace("v0.2.4", "v0.2.3"), clean_notes, "plugin"),
            ("stale_contract_notes", clean_readme, clean_notes.replace("v0.1.1", "v0.1.0"), "contract"),
        ]
        for label, r_txt, n_txt, expected_comp in cases:
            rp = tmp / f"{label}_README.md"
            np = tmp / f"{label}_notes.md"
            rp.write_text(r_txt, encoding="utf-8")
            np.write_text(n_txt, encoding="utf-8")
            c_errs = scan_file(rp, mins) + scan_file(np, mins)
            if not c_errs or not any(f"stale {expected_comp} version" in e for e in c_errs):
                print(f"SELF-TEST FAIL: {label} expected stale {expected_comp} error, got: {c_errs}", file=sys.stderr)
                return 1

        # The plugin has published 0.2.5, and this repository still names and pins 0.2.4.
        published = {**mins, "plugin": (0, 2, 5)}
        stale_lab = tmp / "stale_lab_notes_notes.md"
        for label, paths, release_gate, n_errs, n_warnings in (
            ("published elsewhere, release gate", [r_clean, n_clean], True, 2, 0),
            ("published elsewhere, other runs", [r_clean, n_clean], False, 0, 2),
            ("behind the pinned version, other runs", [stale_lab], False, 1, 1),
        ):
            found = check_files(paths, mins, published, release_gate)
            if (len(found[0]), len(found[1])) != (n_errs, n_warnings):
                print(f"SELF-TEST FAIL: {label}: expected {n_errs} errors and {n_warnings} warnings, got: {found}", file=sys.stderr)
                return 1

    release_yml = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"
    calls = [line for line in release_yml.read_text(encoding="utf-8").splitlines() if "check_version_freshness.py --readme" in line]
    if not calls or not all("--online" in line and "--release-gate" in line for line in calls):
        print(f"SELF-TEST FAIL: release.yml has to check with --online --release-gate, got: {calls}", file=sys.stderr)
        return 1

    print(
        "VERSION_FRESHNESS_SELF_TEST_OK "
        "(pagination=pass, clean=pass, stale_sdk=fail, stale_bash_quickstart=fail, "
        "stale_ps_quickstart=fail, stale_lab=fail, stale_plugin=fail, stale_contract=fail, "
        "published_elsewhere_release_gate=fail, published_elsewhere_other_runs=warn)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Fail if README or release notes cite stale PeripheralLink suite versions.")
    ap.add_argument("--readme", help="Path to README.md")
    ap.add_argument("--notes", help="Optional path to generated release notes markdown")
    ap.add_argument("--repo-root", default=".", help="SDK repo root containing CMakeLists.txt and siblings.lock")
    ap.add_argument("--online", action="store_true", help="Also query latest non-draft GitHub releases via gh api")
    ap.add_argument("--release-gate", action="store_true", help="With --online: fail, not warn, if a published release is newer or cannot be looked up")
    ap.add_argument("--sdk-min", help="Override minimum SDK semver (X.Y.Z)")
    ap.add_argument("--lab-min", help="Override minimum Lab semver (X.Y.Z)")
    ap.add_argument("--plugin-min", help="Override minimum RFC 2217 plugin semver (X.Y.Z)")
    ap.add_argument("--contract-min", help="Override minimum Contract semver (X.Y.Z)")
    ap.add_argument("--self-test", action="store_true", help="Run clean + planted stale-version self-test")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.readme and not args.notes:
        ap.error("provide --readme and/or --notes (or --self-test)")

    root = Path(args.repo_root).resolve()
    mins: dict[str, tuple[int, int, int]] = {}
    sdk_local = read_sdk_version(root / "CMakeLists.txt")
    if sdk_local is not None:
        mins["sdk"] = sdk_local
    for comp, ver in read_sibling_versions(root / "siblings.lock").items():
        mins[comp] = max_ver(mins.get(comp), ver)  # type: ignore[assignment]

    published: dict[str, tuple[int, int, int]] = {}
    if args.online:
        repos = {
            "sdk": "mkduncan/PeripheralLink",
            "lab": "mkduncan/PeripheralLink-Virtualization",
            "plugin": "mkduncan/PeripheralLink-Provider-Rfc2217",
            "contract": "mkduncan/PeripheralLink-Contract",
        }
        for comp, repo in repos.items():
            latest, err = fetch_latest_published_version(repo)
            if err and args.release_gate:
                print(f"ERROR: {err}", file=sys.stderr)
                return 2
            if err:
                print(f"::warning::{err}")
            if latest is not None:
                published[comp] = latest

    for comp, raw in (
        ("sdk", args.sdk_min),
        ("lab", args.lab_min),
        ("plugin", args.plugin_min),
        ("contract", args.contract_min),
    ):
        if raw:
            parsed = parse_semver(raw)
            if parsed is None:
                ap.error(f"invalid --{comp}-min semver: {raw}")
            mins[comp] = parsed
            published.pop(comp, None)

    paths = [Path(p) for p in (args.readme, args.notes) if p]
    errs, warnings = check_files(paths, mins, published, args.release_gate)
    for w in warnings:
        print(f"::warning::STALE_VERSION: {w}")
    if errs:
        for e in errs:
            print(f"STALE_VERSION: {e}", file=sys.stderr)
        return 1

    if args.release_gate:
        mins = {comp: max_ver(mins.get(comp), published.get(comp)) for comp in {*mins, *published}}  # type: ignore[misc]
    summary = " ".join(f"{k}>={fmt_ver(v)}" for k, v in sorted(mins.items()))
    print(f"VERSION_FRESHNESS_OK warnings={len(warnings)} {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
