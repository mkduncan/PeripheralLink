#!/usr/bin/env python3
"""
PeripheralLink Identifier, Allowlist, Path, Identity & Secret Hygiene Scanner.

Scans working trees and full Git history (diffs, commit messages, and author/committer
identities) across one or more repositories:
  1. Externalized denylist patterns supplied via --denylist <path> or PL_HYGIENE_DENYLIST
     (keeps proprietary names strictly outside public repositories)
  2. Strict SNMP Private Enterprise Number allowlist (RFC 5612 PEN 32473 only)
  3. Strict USB VID allowlist (hex & JSON decimal; defaults to pid.codes 0x1209)
  4. Strict PCI Vendor ID allowlist (hex & JSON; defaults to PCI-SIG reserved 0x0000, 0xFFFF)
  5. Strict MAC OUI allowlist (RFC 9542 00:00:5E:00:53:xx, LAA unicast, zero/broadcast)
  6. Hardcoded personal user-profile paths (/Users/<user>/, C:\\Users\\<user>\\, /home/<user>/)
  7. References to non-public internal record directories
  8. Private keys, cloud tokens, and signing credentials
  9. Commit author/committer email checks (flags non-noreply personal addresses)
  10. Optional process-language check (--check-process-language)
  11. SHA-256 digests in documents of the working tree that have not 64 digits
  12. Built-in gate self-test (--self-test)

Fails with exit code 1 on any finding.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile

# Build patterns dynamically so self-scanning this script never false-positives
_PEM_KEY_PAT = "BEGIN\\s+(?:RSA|EC|OPENSSH|PRIVATE)\\s+" + "KEY"
_GH_TOK_PAT = "gh" + "p_[A-Za-z0-9]{20,}"
_AWS_KEY_PAT = "AK" + "IA[0-9A-Z]{16}"
_PRIV_DIR_PAT = "priv" + "ate-records"

BUILTIN_FORBIDDEN_PATTERNS = [
    (re.compile(f"({_PEM_KEY_PAT}|{_GH_TOK_PAT}|{_AWS_KEY_PAT})"),
     "Potential secret or private key material"),
    (re.compile(r"(?:[A-Za-z]:\\Users\\|/mnt/[a-z]/Users/|/home/[a-zA-Z0-9._-]+/)[A-Za-z0-9._-]+", re.IGNORECASE),
     "Hardcoded personal/host user path"),
    (re.compile(_PRIV_DIR_PAT, re.IGNORECASE),
     "Reference to non-public internal records directory"),
]

_PROC_PAT = (
    "(?i:dir" + "ective|"
    "aud" + "it-\\d+|"
    + _PRIV_DIR_PAT + "|"
    "mil" + "estone)|"
    "\\bQ" + "[1-5]\\b"
)
PROCESS_LANGUAGE_RE = re.compile(_PROC_PAT)

DIGEST_RE = re.compile(r"\b[0-9a-f]{57,71}\b")
SNMP_PEN_RE = re.compile(r"\b1\.3\.6\.1\.4\.1\.(\d+)\b")
USB_VID_RE = re.compile(r"\bVID[_:= ]+(?:0x)?([0-9A-Fa-f]{4})\b", re.IGNORECASE)
JSON_VID_RE = re.compile(r'"(?:usb_)?vid"\s*:\s*(\d+)\b', re.IGNORECASE)
PCI_VEN_RE = re.compile(r"\bVEN[_:= ]+(?:0x)?([0-9A-Fa-f]{4})\b", re.IGNORECASE)
JSON_PCI_VEN_RE = re.compile(
    r'"(?:pci_)?(?:ven|vendor_id)"\s*:\s*(?:"(?:0x)?([0-9A-Fa-f]{4})"|(\d+)\b)',
    re.IGNORECASE,
)
MAC_ADDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])"
)
NOREPLY_EMAIL_RE = re.compile(
    r"^(?:(?:\d+\+)?[A-Za-z0-9._-]+@users\.noreply\.github\.com|noreply@github\.com)$",
    re.IGNORECASE,
)

# Single immutable published commit (tagged v0.3.1) containing a historical test
# PCI hardware ID in tests/winusb_label_check.hpp; replaced in a subsequent commit.
_HISTORICAL_PCI_VEN_EXEMPTIONS = {
    ("b8a750cb6cc2298bb57fe467de8d027ae8c59afc", "tests/winusb_label_check.hpp"),
}

DEFAULT_ALLOWED_PCI_VENS = {"0000", "FFFF"}

SKIP_DIRS = {".git", "build", "out", "__pycache__", "node_modules"}


def is_allowed_mac(mac_str: str) -> bool:
    sep = ":" if ":" in mac_str else "-"
    parts = mac_str.split(sep)
    if len(parts) != 6:
        return True
    try:
        octets = [int(p, 16) for p in parts]
    except ValueError:
        return True
    # All-zero or broadcast
    if all(b == 0 for b in octets) or all(b == 0xFF for b in octets):
        return True
    # RFC 9542 documentation MACs: 00:00:5E:00:53:00 .. 00:00:5E:00:53:FF
    if octets[:5] == [0x00, 0x00, 0x5E, 0x00, 0x53]:
        return True
    # Locally administered address (U/L bit 1 set: never an IEEE-assigned vendor OUI)
    if (octets[0] & 0x02) == 0x02:
        return True
    return False


def load_denylist(paths: list[str]) -> list[tuple[re.Pattern, str]]:
    loaded: list[tuple[re.Pattern, str]] = []
    for path in paths:
        with open(path, "r", encoding="utf-8") as f:
            for lineno, raw in enumerate(f, start=1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "\t" in line:
                    pat, reason = line.split("\t", 1)
                else:
                    pat, reason = line, f"Denylist match ({os.path.basename(path)}:{lineno})"
                loaded.append((re.compile(pat, flags=re.IGNORECASE), reason.strip()))
    return loaded


def scan_text(
    text: str,
    location: str,
    findings: list[tuple[str, str, str]],
    extra_patterns: list[tuple[re.Pattern, str]],
    allowed_vids: set[str],
    check_process_language: bool,
    allowed_pci_vens: set[str] | None = None,
    skip_pci_ven: bool = False,
) -> None:
    if allowed_pci_vens is None:
        allowed_pci_vens = DEFAULT_ALLOWED_PCI_VENS

    for regex, reason in BUILTIN_FORBIDDEN_PATTERNS:
        for m in regex.finditer(text):
            findings.append((location, reason, m.group(0)))

    for regex, reason in extra_patterns:
        for m in regex.finditer(text):
            findings.append((location, reason, m.group(0)))

    if check_process_language:
        for m in PROCESS_LANGUAGE_RE.finditer(text):
            findings.append((location, "Internal process-language token", m.group(0)))

    for m in SNMP_PEN_RE.finditer(text):
        if m.group(1) != "32473":
            findings.append((location, "Non-RFC-5612 SNMP Private Enterprise Number (only 32473 allowed)", m.group(0)))

    allowed_str = ", ".join(f"0x{v}" for v in sorted(allowed_vids))
    for m in USB_VID_RE.finditer(text):
        vid = m.group(1).upper()
        # 0x0000 is the USB-IF reserved/null VID (e.g. Windows PnP USB\VID_0000&PID_000x enumeration fallback),
        # matching JSON_VID_RE below which already exempts val == 0.
        if vid != "0000" and vid not in allowed_vids:
            findings.append((location, f"Disallowed USB Vendor ID (allowed: {allowed_str})", m.group(0)))

    for m in JSON_VID_RE.finditer(text):
        val = int(m.group(1))
        vid = f"{val:04X}"
        if val != 0 and vid not in allowed_vids:
            findings.append((location, f"Disallowed JSON decimal USB Vendor ID 0x{vid} (allowed: {allowed_str})", m.group(0)))

    if not skip_pci_ven:
        allowed_pci_str = ", ".join(f"0x{v}" for v in sorted(allowed_pci_vens))
        for m in PCI_VEN_RE.finditer(text):
            ven = m.group(1).upper()
            if ven not in allowed_pci_vens:
                findings.append((location, f"Disallowed PCI Vendor ID (allowed: {allowed_pci_str})", m.group(0)))

        for m in JSON_PCI_VEN_RE.finditer(text):
            hex_part, dec_part = m.group(1), m.group(2)
            if hex_part is not None:
                ven = hex_part.upper()
            else:
                ven = f"{int(dec_part):04X}"
            if ven not in allowed_pci_vens:
                findings.append((location, f"Disallowed JSON PCI Vendor ID 0x{ven} (allowed: {allowed_pci_str})", m.group(0)))

    for m in MAC_ADDR_RE.finditer(text):
        mac = m.group(1)
        if not is_allowed_mac(mac):
            findings.append((location, "Non-documentation / non-LAA MAC address OUI", mac))


def scan_digests(text: str, location: str, findings: list[tuple[str, str, str]]) -> None:
    """A digit that is lost when a digest is copied cannot be seen, and nobody can check a file with the rest."""
    for m in DIGEST_RE.finditer(text):
        if len(m.group(0)) != 64:
            findings.append((location, f"SHA-256 digest with {len(m.group(0))} digits instead of 64", m.group(0)))


def scan_working_tree(
    repo_root: str,
    findings: list[tuple[str, str, str]],
    extra_patterns: list[tuple[re.Pattern, str]],
    allowed_vids: set[str],
    check_process_language: bool,
    allowed_pci_vens: set[str] | None = None,
) -> None:
    if allowed_pci_vens is None:
        allowed_pci_vens = DEFAULT_ALLOWED_PCI_VENS
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, repo_root)
            try:
                with open(full, "rb") as f:
                    raw = f.read()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="ignore")
                if fn.endswith(".md"):
                    scan_digests(text, f"tree:{rel}", findings)
                scan_text(
                    text,
                    f"tree:{rel}",
                    findings,
                    extra_patterns,
                    allowed_vids,
                    check_process_language,
                    allowed_pci_vens=allowed_pci_vens,
                    skip_pci_ven=False,
                )
            except OSError:
                continue


def scan_git_history(
    repo_root: str,
    findings: list[tuple[str, str, str]],
    extra_patterns: list[tuple[re.Pattern, str]],
    allowed_vids: set[str],
    check_process_language: bool,
    allow_emails: set[str],
    allowed_pci_vens: set[str] | None = None,
) -> None:
    if allowed_pci_vens is None:
        allowed_pci_vens = DEFAULT_ALLOWED_PCI_VENS
    if not os.path.exists(os.path.join(repo_root, ".git")):
        return

    # 1. Scan added lines per commit and per file across every reachable commit diff
    res = subprocess.run(
        ["git", "-C", repo_root, "log", "--all", "-p", "--no-color", "--format=PL_COMMIT_SHA:%H"],
        capture_output=True, text=True, errors="ignore", check=False,
    )
    if res.returncode == 0:
        cur_sha = ""
        cur_file = ""
        buf: list[str] = []

        def _flush() -> None:
            if not buf:
                return
            exempt = (cur_sha, cur_file) in _HISTORICAL_PCI_VEN_EXEMPTIONS
            loc = f"git-history-diff:{cur_sha[:7]}:{cur_file}" if cur_sha else "git-history-diff"
            scan_text(
                "\n".join(buf),
                loc,
                findings,
                extra_patterns,
                allowed_vids,
                check_process_language,
                allowed_pci_vens=allowed_pci_vens,
                skip_pci_ven=exempt,
            )
            buf.clear()

        for line in res.stdout.splitlines():
            if line.startswith("PL_COMMIT_SHA:"):
                _flush()
                cur_sha = line[len("PL_COMMIT_SHA:"):].strip()
                cur_file = ""
            elif line.startswith("diff --git "):
                _flush()
                cur_file = ""
            elif line.startswith("+++ b/"):
                _flush()
                cur_file = line[6:].strip()
            elif line.startswith("+++ "):
                _flush()
                cur_file = ""
            elif line.startswith("+") and not line.startswith("+++"):
                buf.append(line[1:])
        _flush()

    # 2. Scan every commit message
    msg_res = subprocess.run(
        ["git", "-C", repo_root, "log", "--all", "--format=%h%x1f%B%x1e"],
        capture_output=True, text=True, errors="ignore", check=False,
    )
    if msg_res.returncode == 0:
        for entry in msg_res.stdout.split("\x1e"):
            if "\x1f" not in entry:
                continue
            sha, msg = entry.split("\x1f", 1)
            sha = sha.strip()
            scan_text(
                msg,
                f"git-commit-msg:{sha}",
                findings,
                extra_patterns,
                allowed_vids,
                check_process_language,
                allowed_pci_vens=allowed_pci_vens,
                skip_pci_ven=False,
            )

    # 3. Scan author and committer identities
    id_res = subprocess.run(
        ["git", "-C", repo_root, "log", "--all", "--format=%h|%an|%ae|%cn|%ce"],
        capture_output=True, text=True, errors="ignore", check=False,
    )
    if id_res.returncode == 0:
        for line in id_res.stdout.splitlines():
            parts = line.split("|")
            if len(parts) != 5:
                continue
            sha, an, ae, cn, ce = parts
            for role, email in (("author", ae), ("committer", ce)):
                if email.lower() in allow_emails:
                    continue
                if not NOREPLY_EMAIL_RE.match(email):
                    findings.append((f"git-identity:{sha}", f"Non-noreply {role} email address", email))
            scan_text(
                f"{an} {ae} {cn} {ce}",
                f"git-identity:{sha}",
                findings,
                extra_patterns,
                allowed_vids,
                False,
                allowed_pci_vens=allowed_pci_vens,
                skip_pci_ven=False,
            )


def run_self_test() -> int:
    allowed_vids = {"1209"}
    allowed_pci = set(DEFAULT_ALLOWED_PCI_VENS)

    # 1. Clean text passes with zero findings
    clean_findings: list[tuple[str, str, str]] = []
    clean_sample = (
        "PCI\\VEN_FFFF&DEV_FFFF\\0&00000000&0&00\n"
        "PCI\\VEN_0000&DEV_0000\n"
        "USB\\VID_1209&PID_0004\n"
    )
    scan_text(clean_sample, "self-test:clean", clean_findings, [], allowed_vids, False, allowed_pci)
    if clean_findings:
        print(f"SELF-TEST FAIL: clean text produced findings: {clean_findings}", file=sys.stderr)
        return 1

    # 2. Planted real PCI vendor IDs (constructed dynamically) must fail
    for label, sample in (
        ("pci_intel", "PCI\\V" + "EN_8086&DEV_1E31"),
        ("pci_nvidia", "PCI\\V" + "EN_10DE&DEV_0001"),
    ):
        f: list[tuple[str, str, str]] = []
        scan_text(sample, f"self-test:{label}", f, [], allowed_vids, False, allowed_pci)
        if not any("Disallowed PCI Vendor ID" in reason for _, reason, _ in f):
            print(f"SELF-TEST FAIL: {label} was not flagged: {f}", file=sys.stderr)
            return 1

    # 3. Planted JSON PCI vendor ID must fail
    f_json: list[tuple[str, str, str]] = []
    json_sample = '{"pci_ven": "' + '80' + '86"}'
    scan_text(json_sample, "self-test:json_pci", f_json, [], allowed_vids, False, allowed_pci)
    if not any("Disallowed JSON PCI Vendor ID" in reason for _, reason, _ in f_json):
        print(f"SELF-TEST FAIL: json_pci was not flagged: {f_json}", file=sys.stderr)
        return 1

    # 4. Planted disallowed USB VID must fail
    f_usb: list[tuple[str, str, str]] = []
    usb_sample = "USB\\V" + "ID_046D&PID_0001"
    scan_text(usb_sample, "self-test:usb_vid", f_usb, [], allowed_vids, False, allowed_pci)
    if not any("Disallowed USB Vendor ID" in reason for _, reason, _ in f_usb):
        print(f"SELF-TEST FAIL: usb_vid was not flagged: {f_usb}", file=sys.stderr)
        return 1

    # 5. End-to-end scan_working_tree check on clean and planted temp dirs
    with tempfile.TemporaryDirectory(prefix="pl_hygiene_selftest_") as tmpdir:
        clean_dir = os.path.join(tmpdir, "clean")
        bad_dir = os.path.join(tmpdir, "bad")
        os.makedirs(clean_dir, exist_ok=True)
        os.makedirs(bad_dir, exist_ok=True)
        with open(os.path.join(clean_dir, "ok.txt"), "w", encoding="utf-8") as fh:
            fh.write(clean_sample)
        with open(os.path.join(bad_dir, "bad.txt"), "w", encoding="utf-8") as fh:
            fh.write("PCI\\V" + "EN_8086&DEV_1E31\n")
        for folder, digits in ((clean_dir, 64), (bad_dir, 63)):
            with open(os.path.join(folder, "digest.md"), "w", encoding="utf-8") as fh:
                fh.write(f"| `a.zip` | `{'a1' * 31 + 'b2'[:digits - 62]}` |\n")

        tc_findings: list[tuple[str, str, str]] = []
        scan_working_tree(clean_dir, tc_findings, [], allowed_vids, False, allowed_pci)
        if tc_findings:
            print(f"SELF-TEST FAIL: clean temp dir produced findings: {tc_findings}", file=sys.stderr)
            return 1

        tb_findings: list[tuple[str, str, str]] = []
        scan_working_tree(bad_dir, tb_findings, [], allowed_vids, False, allowed_pci)
        if not any("Disallowed PCI Vendor ID" in reason for _, reason, _ in tb_findings):
            print(f"SELF-TEST FAIL: planted temp dir was not flagged: {tb_findings}", file=sys.stderr)
            return 1
        if not any("digest with 63 digits" in reason for _, reason, _ in tb_findings):
            print(f"SELF-TEST FAIL: a digest with 63 digits was not flagged: {tb_findings}", file=sys.stderr)
            return 1

    print("HYGIENE_SCAN_SELF_TEST_OK (clean=pass, pci_ven_planted=fail, json_pci_ven_planted=fail, usb_vid_planted=fail, tree_planted=fail, short_digest_planted=fail)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PeripheralLink Hygiene Scanner (Allowlist + Externalized Denylist)")
    parser.add_argument("paths", nargs="*", default=["."], help="Repository paths to scan")
    parser.add_argument("--no-history", action="store_true", help="Skip git history, commit-message, and identity scans")
    parser.add_argument("--denylist", action="append", default=[], help="Path to external denylist regex file (repeatable)")
    parser.add_argument("--allowed-vid", action="append", default=[], help="Allowed 4-hex USB VID (repeatable; defaults to 1209)")
    parser.add_argument("--allowed-pci-ven", action="append", default=[], help="Allowed 4-hex PCI Vendor ID (repeatable; defaults to 0000, FFFF)")
    parser.add_argument("--allow-email", action="append", default=[], help="Additional allowed author/committer email")
    parser.add_argument("--check-process-language", action="store_true", help="Also flag internal process-language tokens")
    parser.add_argument("--self-test", action="store_true", help="Run built-in planted-identifier self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    denylist_paths = list(args.denylist)
    env_denylist = os.environ.get("PL_HYGIENE_DENYLIST", "").strip()
    if env_denylist:
        denylist_paths.extend(p for p in env_denylist.split(os.pathsep) if p)

    try:
        extra_patterns = load_denylist(denylist_paths)
    except OSError as exc:
        print(f"ERROR: Could not read denylist file: {exc}", file=sys.stderr)
        return 2

    allowed_vids = {v.upper().removeprefix("0X") for v in args.allowed_vid} if args.allowed_vid else {"1209"}
    allowed_pci_vens = (
        {v.upper().removeprefix("0X") for v in args.allowed_pci_ven}
        if args.allowed_pci_ven
        else set(DEFAULT_ALLOWED_PCI_VENS)
    )
    allow_emails = {e.lower() for e in args.allow_email}

    findings: list[tuple[str, str, str]] = []
    for p in args.paths:
        abs_p = os.path.abspath(p)
        scan_working_tree(abs_p, findings, extra_patterns, allowed_vids, args.check_process_language, allowed_pci_vens)
        if not args.no_history:
            scan_git_history(abs_p, findings, extra_patterns, allowed_vids, args.check_process_language, allow_emails, allowed_pci_vens)

    if findings:
        print(f"HYGIENE SCAN FAILED: {len(findings)} finding(s):", file=sys.stderr)
        for loc, reason, hit in findings[:50]:
            print(f"  [{loc}] {reason}: {hit!r}", file=sys.stderr)
        if len(findings) > 50:
            print(f"  ... and {len(findings) - 50} more finding(s).", file=sys.stderr)
        return 1

    scope = "working tree" if args.no_history else "working tree + full git history + commit messages + identities"
    print(f"HYGIENE SCAN PASSED across {len(args.paths)} repo(s) ({scope}; {len(extra_patterns)} external denylist rule(s)).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
