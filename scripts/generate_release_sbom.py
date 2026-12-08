#!/usr/bin/env python3
"""
PeripheralLink Release Packaging & CycloneDX 1.5 SBOM Generator.

Generates:
  - CycloneDX 1.5 JSON SBOMs for PeripheralLink, PeripheralLink-Contract,
    PeripheralLink-Virtualization, and PeripheralLink-Provider-Rfc2217
  - SHA256SUMS.txt covering generated SBOM manifests (and optionally local build
    artifacts when --include-local-binaries is explicitly passed)
  - NOTICE.txt documenting MIT licensing and signing/certification disclosures

Safety guarantees:
  - Contains ZERO signing keys, certificates, or credentials.
  - Makes ZERO claims of WHQL, EV, or third-party certification.
  - Excludes unpublished local build/ binary hashes by default.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys
import uuid

RELEASE_VERSION = "0.1.0"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_cdx_sbom(name: str, version: str, spdx_license: str, description: str,
                  components: list, artifacts: list) -> dict:
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, f'{name}-{version}')}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [{"vendor": "PeripheralLink", "name": "generate_release_sbom.py", "version": RELEASE_VERSION}],
            "component": {
                "type": "library" if "Contract" in name or "Provider" in name else "application",
                "name": name,
                "version": version,
                "description": description,
                "licenses": [{"license": {"id": spdx_license}}],
                "properties": [
                    {"name": "peripherallink:license_status", "value": "MIT"},
                    {"name": "peripherallink:signing_status", "value": "UNSIGNED_SOURCE_RELEASE"}
                ]
            }
        },
        "components": components,
    }
    if artifacts:
        hashes = [
            {"alg": "SHA-256", "content": sha256_file(a)} for a in artifacts[:1] if os.path.isfile(a)
        ]
        if hashes:
            sbom["metadata"]["component"]["hashes"] = hashes
    return sbom


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX SBOMs, SHA256SUMS, and NOTICE.txt")
    parser.add_argument("--workspace", required=True, help="Root workspace directory containing all 4 repos")
    parser.add_argument("--out-dir", required=True, help="Output directory for release manifests")
    parser.add_argument("--version", default=RELEASE_VERSION, help=f"Release version (default: {RELEASE_VERSION})")
    parser.add_argument(
        "--include-local-binaries",
        action="store_true",
        help="Also hash local build/ binaries (omit for source-only repository commits)"
    )
    args = parser.parse_args()

    ws = os.path.abspath(args.workspace)
    out = os.path.abspath(args.out_dir)
    ver = args.version
    os.makedirs(out, exist_ok=True)

    pl_dir = os.path.join(ws, "PeripheralLink")
    ct_dir = os.path.join(ws, "PeripheralLink-Contract")
    vt_dir = os.path.join(ws, "PeripheralLink-Virtualization")
    rf_dir = os.path.join(ws, "PeripheralLink-Provider-Rfc2217")

    sboms = [
        (
            "sbom-contract.cdx.json",
            make_cdx_sbom(
                "PeripheralLink-Contract", ver, "MIT",
                "Freestanding C11 binary wire contract (PLK1) shared across user-mode SDK and virtual device driver cores (zero third-party runtime dependencies).",
                [],
                [os.path.join(ct_dir, "build", "msvc-x64", "peripherallink_contract.lib")] if args.include_local_binaries else []
            )
        ),
        (
            "sbom-peripherallink.cdx.json",
            make_cdx_sbom(
                "PeripheralLink", ver, "MIT",
                "Vendor-neutral hardware connectivity SDK, deterministic simulator, CLI, Studio viewer, Java 8+ JNI binding, and MCP virtual-lab server (pre-1.0).",
                [
                    {"type": "library", "name": "PeripheralLink-Contract", "version": ver,
                     "licenses": [{"license": {"id": "MIT"}}]},
                    {"type": "operating-system", "name": "Windows System Libraries (Win32, Winsock2, WinSpool, SetupAPI, IPHelper, GDI+; dynamic WlanAPI & CancelIoEx)", "version": "6.01-10.0"},
                    {"type": "operating-system", "name": "POSIX / Linux C Library (libc, libpthread, libdl)", "version": "glibc/musl"},
                ],
                [os.path.join(pl_dir, "build", "msvc-x64", "pl-cli.exe")] if args.include_local_binaries else []
            )
        ),
        (
            "sbom-virtualization.cdx.json",
            make_cdx_sbom(
                "PeripheralLink-Virtualization", ver, "MIT",
                "Virtual peripheral driver cores and INF manifests (Windows WDF drivers not yet WDK-buildable), Linux PTY/netns/USB/BT/Wi-Fi orchestrators, lab VM provisioning kit, and QEMU QMP orchestrator (pre-1.0).",
                [
                    {"type": "library", "name": "PeripheralLink-Contract", "version": ver,
                     "licenses": [{"license": {"id": "MIT"}}]},
                ],
                [os.path.join(vt_dir, "build", "msvc-x64", "pl_virt_cores.lib")] if args.include_local_binaries else []
            )
        ),
        (
            "sbom-provider-rfc2217.cdx.json",
            make_cdx_sbom(
                "PeripheralLink-Provider-Rfc2217", ver, "MIT",
                "Out-of-tree RFC 2217 remote serial transport provider built solely against PeripheralLink Extension ABI v1 (pre-1.0).",
                [
                    {"type": "library", "name": "PeripheralLink Extension ABI Header (pl/extension_abi.h)", "version": ver,
                     "licenses": [{"license": {"id": "MIT"}}]},
                ],
                [os.path.join(rf_dir, "build", "msvc-x64", "pl_provider_rfc2217.dll")] if args.include_local_binaries else []
            )
        ),
    ]

    checksum_targets = []
    for fname, data in sboms:
        p = os.path.join(out, fname)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        checksum_targets.append((fname, p))

    if args.include_local_binaries:
        binary_candidates = [
            ("PeripheralLink/build/msvc-x64/pl-cli.exe", os.path.join(pl_dir, "build", "msvc-x64", "pl-cli.exe")),
            ("PeripheralLink/build/msvc-x64/pl-studio.exe", os.path.join(pl_dir, "build", "msvc-x64", "pl-studio.exe")),
            ("PeripheralLink/build/msvc-x64/pl-mcp-server.exe", os.path.join(pl_dir, "build", "msvc-x64", "pl-mcp-server.exe")),
            ("PeripheralLink/build/msvc-x64/peripherallink_jni.dll", os.path.join(pl_dir, "build", "msvc-x64", "peripherallink_jni.dll")),
            ("PeripheralLink/build/msvc-x86/peripherallink_jni.dll", os.path.join(pl_dir, "build", "msvc-x86", "peripherallink_jni.dll")),
            ("PeripheralLink/build/win7-x64-legacy/pl-cli.exe", os.path.join(pl_dir, "build", "win7-x64-legacy", "pl-cli.exe")),
            ("PeripheralLink/build/win7-x64-legacy/peripherallink_jni.dll", os.path.join(pl_dir, "build", "win7-x64-legacy", "peripherallink_jni.dll")),
            ("PeripheralLink/build/win7-x86-legacy/pl-cli.exe", os.path.join(pl_dir, "build", "win7-x86-legacy", "pl-cli.exe")),
            ("PeripheralLink/build/win7-x86-legacy/peripherallink_jni.dll", os.path.join(pl_dir, "build", "win7-x86-legacy", "peripherallink_jni.dll")),
            ("PeripheralLink-Contract/build/msvc-x64/peripherallink_contract.lib", os.path.join(ct_dir, "build", "msvc-x64", "peripherallink_contract.lib")),
            ("PeripheralLink-Provider-Rfc2217/build/msvc-x64/pl_provider_rfc2217.dll", os.path.join(rf_dir, "build", "msvc-x64", "pl_provider_rfc2217.dll")),
            ("PeripheralLink-Provider-Rfc2217/build/msvc-x86/pl_provider_rfc2217.dll", os.path.join(rf_dir, "build", "msvc-x86", "pl_provider_rfc2217.dll")),
        ]
        for label, path in binary_candidates:
            if os.path.isfile(path):
                checksum_targets.append((label, path))

    notice_path = os.path.join(out, "NOTICE.txt")
    with open(notice_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(
            f"PeripheralLink Suite (v{ver}) — License & Certification Notice\n"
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
            "   Zero third-party open-source libraries are vendored or linked into the runtime\n"
            "   binaries. All repositories depend strictly on standard C11/C++23 runtimes and\n"
            "   standard OS APIs (Win32/Winsock2/WinSpool/SetupAPI/IPHelper/GDI+, dynamic WlanAPI,\n"
            "   POSIX libc/pthread/dl).\n\n"
            "3. SIGNING, USB TEST IDS & CERTIFICATION DISCLOSURE\n"
            "   - No code-signing keys, test certificates, or credentials are bundled.\n"
            "   - No WHQL, HLK, EV, USB-IF, Bluetooth SIG, or Wi-Fi Alliance certification is claimed.\n"
            "   - Virtual USB examples and test fixtures use pid.codes private test IDs\n"
            "     (VID 0x1209, PID 0x0001-0x000F), which are for private testing only, are not\n"
            "     unique, and must not be redistributed on physical hardware.\n"
            "   - Windows WDF drivers are pre-1.0 source skeletons not yet compiled under WDK;\n"
            "     building and loading them requires WDK compilation and test-signing inside an\n"
            "     isolated disposable Windows VM.\n"
        )
    checksum_targets.append(("NOTICE.txt", notice_path))

    sums_path = os.path.join(out, "SHA256SUMS.txt")
    with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
        for label, path in checksum_targets:
            f.write(f"{sha256_file(path)}  {label}\n")

    print(f"RELEASE_PACKAGING_OK: wrote {len(sboms)} CycloneDX SBOMs, SHA256SUMS.txt ({len(checksum_targets)} entries), NOTICE.txt to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
