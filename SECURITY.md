# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Pre-1.0 preview (best-effort fixes) |

## Hardware & Host Safety Invariants

PeripheralLink is designed to avoid unsolicited host mutations when run against virtual or physical peripherals:

- **Explicit opt-in for host-affecting actions:** Default test suites, CLI discovery/simulation commands, and the MCP server (`pl-mcp-server`) restrict operations to simulated/virtual targets unless the caller explicitly enables physical writes or active probing.
- **Credential redaction:** `DiagnosticsBus::redact_sensitive()` and `TrafficRecorder` redact recognized credential fields and `Authorization:` headers before logging or export.
- **Untrusted device and wire inputs:** Wire parsers (JSON, URI envelope, HTTP chunked, SNMP BER, BLE Protobuf, TFTP, LPD, IPP, mDNS, LLDP) enforce explicit size/depth bounds and have Clang libFuzzer + ASan + UBSan fuzz harnesses under `tests/fuzz_targets/` (`PL_BUILD_FUZZ=ON`); bounded 20,000-run smoke campaigns across all 3 targets run in Linux CI (`docs/VERIFICATION.md`), while sustained multi-hour corpus campaigns remain open.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Instead:

1. Use GitHub **Private Vulnerability Reporting** (Security tab -> *Report a vulnerability*).
2. Include a minimal reproduction input (hex dump, JSON payload, URI, or command sequence), affected commit, and sanitizer or crash trace.
3. Reports are acknowledged on a best-effort basis and addressed with a regression test.
