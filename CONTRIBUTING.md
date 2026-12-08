# Contributing to PeripheralLink

Thank you for your interest in contributing to PeripheralLink (licensed under the [MIT License](LICENSE)).

## Core Architectural Invariants

1. **Zero Vendor Leakage & Hygiene:** Never introduce real peripheral manufacturer names, proprietary printer command languages, real USB VIDs (use pid.codes private test range `0x1209:0x0001`–`0x000F` only — for private testing only, not unique, never for physical hardware redistribution), real SNMP PENs (use RFC 5612 `32473` only), real IPs/MACs/domains (use RFC 5737 / RFC 2606 / RFC 9542 `00:00:5E:00:53:xx` or LAA `02:50:4C:...`), personal host paths, or secrets. Every PR must pass:
   ```bash
   python scripts/hygiene_scan.py PeripheralLink PeripheralLink-Contract PeripheralLink-Virtualization PeripheralLink-Provider-Rfc2217
   ```
2. **Zero Core Privilege:** New transport protocols/providers belong out of tree against `include/pl/extension_abi.h` (ABI v1) and must pass the Provider Conformance Kit without modifying core SDK files.
3. **Zero Third-Party Runtime Dependencies:** Core libraries and wire codecs remain self-contained C11/C++23 with strict bounded parsers.
4. **Honest Verification & Fidelity Labeling:** Distinguish strictly between `V1` (simulated), `V2` (OS loopback/IPC), `V3` (OS-visible virtual device), `V4` (hardware-controller/VM emulation), and `V5` (physical hardware). Never claim verification on hardware or platforms you did not execute.
5. **Canonical Shared Wire Contract:** Never duplicate `PLK1` wire structs or IOCTL definitions; consume `PeripheralLink-Contract` by version.

## Pull Request Checklist

- [ ] Builds cleanly with zero warnings (`/W4 /permissive-` on MSVC, `-Wall -Wextra -Wpedantic` on GCC/Clang).
- [ ] All CTest suites pass (`ctest --output-on-failure`), plus ASan+UBSan on changed code.
- [ ] New protocol/wire/parser code includes regression tests and fuzz-target coverage.
- [ ] `scripts/hygiene_scan.py` exits with code `0`.
- [ ] Documentation (`README.md`, `verification/traceability-matrix.md`, `inventory/interface-inventory.json`) updated where scope or fidelity changed.
