#!/usr/bin/env python3
"""
PeripheralLink Identifier, Allowlist, Path, Identity & Secret Hygiene Scanner.

Scans working trees and full Git history (diffs, commit messages, and author/committer
identities) across one or more repositories:
  1. Externalized denylist patterns supplied via --denylist <path> or PL_HYGIENE_DENYLIST
     (keeps proprietary names strictly outside public repositories)
  2. Strict SNMP Private Enterprise Number allowlist (RFC 5612 PEN 32473 only)
  3. Strict USB VID allowlist (hex & JSON decimal; defaults to pid.codes 0x1209)
  4. Strict MAC OUI allowlist (RFC 9542 00:00:5E:00:53:xx, LAA unicast, zero/broadcast)
  5. Hardcoded personal user-profile paths (/Users/<user>/, C:\\Users\\<user>\\, /home/<user>/)
  6. References to non-public internal record directories
  7. Private keys, cloud tokens, and signing credentials
  8. Commit author/committer email checks (flags non-noreply personal addresses)
  9. Optional process-language check (--check-process-language)

Fails with exit code 1 on any finding.
"""
import argparse
import os
import re
import subprocess
import sys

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

SNMP_PEN_RE = re.compile(r"\b1\.3\.6\.1\.4\.1\.(\d+)\b")
USB_VID_RE = re.compile(r"\bVID[_:= ]+(?:0x)?([0-9A-Fa-f]{4})\b", re.IGNORECASE)
JSON_VID_RE = re.compile(r'"(?:usb_)?vid"\s*:\s*(\d+)\b', re.IGNORECASE)
MAC_ADDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])"
)
NOREPLY_EMAIL_RE = re.compile(
    r"^(?:(?:\d+\+)?[A-Za-z0-9._-]+@users\.noreply\.github\.com|noreply@github\.com)$",
    re.IGNORECASE,
)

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
) -> None:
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

    for m in MAC_ADDR_RE.finditer(text):
        mac = m.group(1)
        if not is_allowed_mac(mac):
            findings.append((location, "Non-documentation / non-LAA MAC address OUI", mac))


def scan_working_tree(
    repo_root: str,
    findings: list[tuple[str, str, str]],
    extra_patterns: list[tuple[re.Pattern, str]],
    allowed_vids: set[str],
    check_process_language: bool,
) -> None:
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
                scan_text(
                    raw.decode("utf-8", errors="ignore"),
                    f"tree:{rel}",
                    findings,
                    extra_patterns,
                    allowed_vids,
                    check_process_language,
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
) -> None:
    if not os.path.exists(os.path.join(repo_root, ".git")):
        return

    # 1. Scan added lines across every reachable commit diff (no file exclusions)
    res = subprocess.run(
        ["git", "-C", repo_root, "log", "--all", "-p"],
        capture_output=True, text=True, errors="ignore", check=False,
    )
    if res.returncode == 0:
        added = "\n".join(
            line[1:] for line in res.stdout.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
        scan_text(added, "git-history-diff", findings, extra_patterns, allowed_vids, check_process_language)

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
            scan_text(msg, f"git-commit-msg:{sha}", findings, extra_patterns, allowed_vids, check_process_language)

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
            scan_text(f"{an} {ae} {cn} {ce}", f"git-identity:{sha}", findings, extra_patterns, allowed_vids, False)


def main() -> int:
    parser = argparse.ArgumentParser(description="PeripheralLink Hygiene Scanner (Allowlist + Externalized Denylist)")
    parser.add_argument("paths", nargs="*", default=["."], help="Repository paths to scan")
    parser.add_argument("--no-history", action="store_true", help="Skip git history, commit-message, and identity scans")
    parser.add_argument("--denylist", action="append", default=[], help="Path to external denylist regex file (repeatable)")
    parser.add_argument("--allowed-vid", action="append", default=[], help="Allowed 4-hex USB VID (repeatable; defaults to 1209)")
    parser.add_argument("--allow-email", action="append", default=[], help="Additional allowed author/committer email")
    parser.add_argument("--check-process-language", action="store_true", help="Also flag internal process-language tokens")
    args = parser.parse_args()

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
    allow_emails = {e.lower() for e in args.allow_email}

    findings: list[tuple[str, str, str]] = []
    for p in args.paths:
        abs_p = os.path.abspath(p)
        scan_working_tree(abs_p, findings, extra_patterns, allowed_vids, args.check_process_language)
        if not args.no_history:
            scan_git_history(abs_p, findings, extra_patterns, allowed_vids, args.check_process_language, allow_emails)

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
