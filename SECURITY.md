# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.4.x` | Pre-1.0 preview (best-effort fixes) |

## Hardware & Host Safety Invariants (`v0.4.0`)

PeripheralLink is designed to avoid unsolicited host mutations when run against virtual or physical peripherals:

- **Explicit opt-in for host-affecting actions:** Default test suites, CLI discovery/simulation commands, and the MCP server (`pl-mcp-server`) restrict operations to simulated/virtual targets unless explicitly enabled. Active network probing is exposed **strictly in the operator CLI** (`pl-cli discover --probe <cidr>`) with hard bounds (loopback `127.0.0.0/8`, RFC 5737 test nets, RFC 1918 private ranges; prefix `/24`–`/32`; `1..254` hosts), and is intentionally **excluded from `pl-mcp-server`** so autonomous agents cannot initiate network scans.
- **Credential redaction:** `DiagnosticsBus::redact_sensitive()` and `TrafficRecorder` redact recognized credential fields and `Authorization:` headers before logging or export.
- **Untrusted device and wire inputs:** Wire parsers (JSON, URI envelope, HTTP chunked, SNMP BER, BLE Protobuf, TFTP, LPD, IPP, mDNS, LLDP) enforce explicit size/depth bounds and have Clang 19 libFuzzer + ASan + fatal UBSan (`-fno-sanitize-recover=all`) harnesses under `tests/fuzz_targets/` (`PL_BUILD_FUZZ=ON`), run for 60 s per target on every push (`ci.yml`) and 10 min per target via the scheduled campaign workflow (`fuzz.yml`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Instead:

1. Use GitHub **Private Vulnerability Reporting** (Security tab -> *Report a vulnerability*).
2. Include a minimal reproduction input (hex dump, JSON payload, URI, or command sequence), affected commit, and sanitizer or crash trace.
3. Reports are acknowledged on a best-effort basis and addressed with a regression test.
