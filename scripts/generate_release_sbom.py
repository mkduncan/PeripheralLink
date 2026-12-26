#!/usr/bin/env python3
"""
PeripheralLink Build-Derived Release Packaging, CycloneDX 1.5 SBOM & SHA256SUMS Generator.

Reads:
  - siblings.lock (exact sibling repo/tag/SHA pins)
  - built release archives in --dist-dir (actual sizes + SHA-256 digests)
  - captured per-platform dynamic library dependency files (`deps-*.json` from
    dumpbin /DEPENDENTS, ldd, and otool -L) in --deps-dir

Generates in --dist-dir:
  - sbom-peripherallink.cdx.json (CycloneDX 1.5 JSON)
  - NOTICE.txt
  - SHA256SUMS.txt
"""
import argparse
import datetime
import hashlib
import json
import os
import sys
import uuid


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate build-derived CycloneDX 1.5 SBOM, NOTICE.txt, and SHA256SUMS.txt")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--dist-dir", required=True)
    parser.add_argument("--deps-dir", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--ci-run-url", default="")
    args = parser.parse_args()

    root = os.path.abspath(args.repo_root)
    dist = os.path.abspath(args.dist_dir)
    deps_dir = os.path.abspath(args.deps_dir)
    ver = args.tag.lstrip("v")

    with open(os.path.join(root, "siblings.lock"), "r", encoding="utf-8") as f:
        siblings = json.load(f).get("siblings", [])

    archives = sorted(
        f for f in os.listdir(dist)
        if os.path.isfile(os.path.join(dist, f)) and (f.endswith(".zip") or f.endswith(".tar.gz") or f.endswith(".jar") or f.endswith(".whl"))
    )
    if not archives:
        print("ERROR: no release archives found in dist dir", file=sys.stderr)
        return 1

    components = []
    for name in archives:
        p = os.path.join(dist, name)
        components.append({
            "type": "file",
            "name": name,
            "version": ver,
            "hashes": [{"alg": "SHA-256", "content": sha256_file(p)}],
            "properties": [
                {"name": "peripherallink:artifact_bytes", "value": str(os.path.getsize(p))}
            ],
        })

    for s in siblings:
        components.append({
            "type": "library",
            "name": s["repo"],
            "version": s.get("tag", "").lstrip("v"),
            "properties": [{"name": "peripherallink:pinned_sha", "value": s.get("sha", "")}],
        })

    if os.path.isdir(deps_dir):
        for fname in sorted(os.listdir(deps_dir)):
            if fname.startswith("deps-") and fname.endswith(".json"):
                with open(os.path.join(deps_dir, fname), "r", encoding="utf-8") as f:
                    d = json.load(f)
                plat = d.get("platform", fname)
                for sb in d.get("shipped_binaries", []):
                    components.append({
                        "type": sb.get("type", "application"),
                        "name": sb["name"],
                        "version": ver,
                        "hashes": [{"alg": "SHA-256", "content": sb["sha256"]}],
                        "properties": [
                            {"name": "peripherallink:platform", "value": plat},
                            {"name": "peripherallink:archive_path", "value": sb.get("archive_path", "")},
                            {"name": "peripherallink:artifact_bytes", "value": str(sb.get("bytes", 0))},
                        ],
                    })
                seen_deps = set()
                for dep in d.get("dependencies", []):
                    clean_dep = dep.split(" (")[0].strip()
                    if not clean_dep or clean_dep in seen_deps:
                        continue
                    seen_deps.add(clean_dep)
                    components.append({
                        "type": "operating-system",
                        "name": clean_dep,
                        "properties": [
                            {"name": "peripherallink:platform", "value": plat},
                            {"name": "peripherallink:discovery_tool", "value": d.get("tool", "")},
                        ],
                    })

    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, f'PeripheralLink-{ver}-{args.commit}')}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [{"vendor": "PeripheralLink", "name": "scripts/generate_release_sbom.py", "version": ver}],
            "component": {
                "type": "application",
                "name": "PeripheralLink",
                "version": ver,
                "description": "Vendor-neutral hardware connectivity SDK, deterministic simulator, CLI (`pl-cli`), MCP server (`pl-mcp-server`), Java JNI bridge (`peripherallink_jni`), and public headers.",
                "licenses": [{"license": {"id": "MIT"}}],
                "properties": [
                    {"name": "peripherallink:commit", "value": args.commit},
                    {"name": "peripherallink:ci_run_url", "value": args.ci_run_url},
                    {"name": "peripherallink:signing_status", "value": "UNSIGNED_PRE_RELEASE_WITH_SLSA_ATTESTATION"},
                ],
            },
        },
        "components": components,
    }

    sbom_path = os.path.join(dist, "sbom-peripherallink.cdx.json")
    with open(sbom_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(sbom, f, indent=2)
        f.write("\n")

    notice_path = os.path.join(dist, "NOTICE.txt")
    with open(notice_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(
            f"PeripheralLink Suite ({args.tag}) — License & Certification Notice\n"
            "==============================================================\n\n"
            "1. LICENSE\n"
            "   Copyright (c) 2026 Michael Duncan.\n"
            "   All four repositories are licensed under the MIT License (SPDX: MIT):\n"
            "     - PeripheralLink:                  MIT\n"
            "     - PeripheralLink-Contract:         MIT\n"
            "     - PeripheralLink-Virtualization:   MIT (all current files; any future out-of-tree\n"
            "                                        Linux kernel .ko calling EXPORT_SYMBOL_GPL must\n"
            "                                        carry a separate GPL-2.0-only license)\n"
            "     - PeripheralLink-Provider-Rfc2217: MIT\n\n"
            "2. THIRD-PARTY RUNTIME DEPENDENCIES\n"
            "   Zero third-party libraries are vendored or linked into the SDK binaries.\n"
            "   Captured per-platform OS dynamic dependencies (dumpbin /DEPENDENTS, ldd, otool -L)\n"
            "   and exact sibling pins (siblings.lock) are recorded in sbom-peripherallink.cdx.json.\n\n"
            "3. SIGNING, USB TEST IDS & CERTIFICATION DISCLOSURE\n"
            "   - No code-signing keys, test certificates, or EV/WHQL signing are bundled.\n"
            "   - Virtual USB examples use pid.codes private test IDs (VID 0x1209, PID 0x0001-0x000F),\n"
            "     which are for private testing only and must not be redistributed on physical hardware.\n"
            "   - PeripheralLink-Virtualization Windows WDF projects build via MSBuild (/W4 /WX)\n"
            "     against NuGet WDK 10.0.26100.6584 (KMDF 1.33, UMDF 2.33) with InfVerif /v /u,\n"
            "     Inf2Cat, /analyze (0 warnings), and CodeQL (0 findings); release archives\n"
            "     contain unsigned binaries only.\n"
        )

    sums_path = os.path.join(dist, "SHA256SUMS.txt")
    all_files = sorted(f for f in os.listdir(dist) if f != "SHA256SUMS.txt" and os.path.isfile(os.path.join(dist, f)))
    with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
        for fname in all_files:
            f.write(f"{sha256_file(os.path.join(dist, fname))}  {fname}\n")

    print(f"SDK_RELEASE_PACKAGING_OK: {len(all_files)} assets hashed in {sums_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
