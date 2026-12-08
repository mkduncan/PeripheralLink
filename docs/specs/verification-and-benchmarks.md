# Verification Plan, Matrix Vocabulary & Benchmark Methodology

**Document ID:** `PL-SPEC-VERIF-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-TOOL-002`, `REQ-SIM-001..004`, `REQ-ARCH-005`, `REQ-SEC-001`

> **Execution Status Note:** This document specifies the target verification plan (including planned fuzzers, sanitizers, coverage metrics, and multi-platform matrices). For what has actually been executed and recorded — and what is configured-not-run or blocked — see [`docs/VERIFICATION.md`](../VERIFICATION.md).

---

## 1. Unified Multi-Fidelity Verification Architecture

One scenario orchestration layer (`pl-scenario-runner`) executes the **exact same scenario specification** against every compatible backend — selecting backends dynamically by declared capabilities and fidelity level:

- **V1:** In-process deterministic discrete-event simulator (`pl::sim::Engine`).
- **V2:** Out-of-process `pl-sim-daemon` over real OS loopback TCP/UDP, pipes, and local IPC.
- **V3:** OS-visible virtual devices (Linux PTYs, Linux `netns`/`veth`/TUN, Windows UMDF2 Virtual COM, NetAdapterCx NIC, OS Print Spooler RAW queue).
- **V4:** Emulated buses/controllers (Windows KMDF UdeCx, Linux `dummy_hcd`/`hci_vhci`/`mac80211_hwsim`, QEMU UART/Parallel/USB/NIC).
- **V5:** Physical hardware (when an operator attaches a physical target and explicitly opts in).

### 1.1 Per-Test Structured Evidence Record (`TestEvidenceRecordV1`)

Every automated verification run emits a machine-readable JSONL record per test case:

```json
{
  "test_id": "COMPAT-SER-002",
  "requirement_ids": ["REQ-SER-002", "REQ-POL-001"],
  "interface_family": "serial",
  "subtype": "rs232-rtscts",
  "os": "windows-10-19045",
  "arch": "x86_64",
  "backend": "v1-sim-engine",
  "fidelity": "V1",
  "determinism": "strict",
  "expected": "write times out within 250ms with ErrorCode::FlowControlBlocked",
  "observed": "returned FlowControlBlocked in 250ms virtual time (0 bytes written)",
  "result": "pass",
  "duration_ms": 1.4,
  "seed": 1337,
  "logs_ref": "artifacts/logs/COMPAT-SER-002.plrec.jsonl",
  "reproduction_cmd": "pl-cli scenario run scenarios/compat_serial.json --case cts_deadlock --seed 1337 --backend v1"
}
```

---

## 2. Independent Oracle Strategy

A simulator tested exclusively by the client written beside it proves internal agreement, **not external correctness**. Every protocol and OS-visible virtual interface MUST be verified against **independent third-party oracles**:

| Verification Target | Independent Oracle(s) | What the Oracle Proves |
|---|---|---|
| **Linux V3 Virtual Serial (PTY)** | POSIX `stty`, Python `termios`/`os.open`/`os.read`/`os.write`, independent C POSIX serial probe | Real kernel TTY visibility, framing transparency, non-blocking poll, and third-party app interoperability. |
| **Windows V3 Virtual Serial (UMDF2)** *(VM/WDK)* | Unmodified Win32 `CreateFileW`/`SetCommState`/`GetCommModemStatus` harness + PowerShell `.NET System.IO.Ports.SerialPort` | Real Windows COM port enumeration and standard Win32 serial IOCTL semantics. |
| **Windows V4 Virtual USB Printer (UdeCx)** *(VM/WDK)* | In-box Windows `usbprint.sys` class driver + Windows Print Spooler (`OpenPrinterW`/`WritePrinter` RAW) | Unmodified OS class driver binds to virtual device and delivers print jobs without custom client code. |
| **Ethernet/IP & Tier 1 Protocols (V2/V3)** | Independent Python stdlib clients (`socket`, `http.client`, `ftplib`, `urllib`), system `nc`/`curl`/SNMP tools, Linux `ip netns` + `tc netem` | Wire-level RFC conformance for Raw TCP, LPD (RFC 1179), FTP (RFC 959), TFTP (RFC 1350), Telnet (RFC 854/855), HTTP/1.1, and SNMP v1/v2c BER encoding. |
| **PCAPNG & btsnoop Captures** | Independent Python structural verifier + `tshark`/Wireshark capture parser (when available) | Standards-compliant `SHB`/`IDB`/`EPB` and `btsnoop` v1 binary headers and timestamps. |
| **Cross-OS & Cross-Backend Differential Tests** | Same scenario executed on Windows MSVC x64, Windows Clang x64, Windows MSVC x86, and Linux WSL2 GCC x64 across V1 vs V2 vs V3 | Identical protocol state transitions, error codes, and byte outputs across compilers, pointer widths, OSes, and fidelity levels. |

---

## 3. Baseline Compatibility Suite (Mapping Every Section 3 Trait)

Compatibility baseline device traits have dedicated automated test cases run against `PL-REF-LP1` with each trait toggled ON:

| Test ID | Section 3 Trait | `REQ-*` | Reference Device Toggle | Pass Assertion |
|---|---|---|---|---|
| `COMPAT-USB-001` | USB Printer Class `0x07/0x01/0x02` 64B bulk / 8B EP0 | `REQ-USB-001` | Default USB Printer | Bulk OUT/IN 63/64/65/1024 B transfers succeed byte-exact. |
| `COMPAT-USB-002` | `GET_DEVICE_ID`, `GET_PORT_STATUS`, `SOFT_RESET` STALL | `REQ-USB-002` | `usb_stall_soft_reset=true` | IEEE 1284 ID parsed, port status read, `SOFT_RESET` STALL treated as normal/non-fatal. |
| `COMPAT-USB-003` | Multi-path access (`usbprint`, `winusb`, `printqueue` RAW) | `REQ-USB-003` | `usb_multi_binding_sim=true` | All 3 paths connect cleanly without driver rebinding; `printqueue` enforces write-only sink. |
| `COMPAT-USB-004` | Multi-binding deduplication | `REQ-USB-004` | `usb_multi_binding_sim=true` | Discovery reports **1** `DeviceRecord` with 3 bindings sharing one `logical_device_id`. |
| `COMPAT-USB-005` | Post-enumeration silence | `REQ-USB-005` | `usb_post_enum_silence_ms=600` | Bounded wait-and-retry succeeds without premature failure or uninstall. |
| `COMPAT-USB-006` | CDC-ACM, HID, Vendor Bulk, Composite personalities | `REQ-USB-006` | `usb_cdc_alt_personality=true` + model library | Each class enumerates, claims interface, and transfers cleanly. |
| `COMPAT-SER-001` | RS-232 3-wire & full-wire framing / high baud | `REQ-SER-001` | Default Serial | Standard (9600–115200) and high/non-standard baud configs validated & transferred. |
| `COMPAT-SER-002` | Floating-CTS RTS/CTS deadlock | `REQ-SER-002` | `serial_floating_cts_deadlock=true` | Bounded write exits on deadline with `FlowControlBlocked`; 3-wire `none` succeeds. |
| `COMPAT-SER-003` | Unknown line settings sweep | `REQ-SER-003` | `serial_wrong_line_settings=true` | Policy sweeps profile candidates with `@ID?` and connects `Connected` (verified). |
| `COMPAT-SER-004` | Send-only / silent serial device | `REQ-SER-004` | `serial_send_only_silent=true` | Connects at caller settings as `ConnectedUnverified` (`SendOnlyNoReply`); writes reach state. |
| `COMPAT-SER-005` | Bluetooth serial COM slow open & skip sweep | `REQ-SER-005` | `serial_bt_slow_open_ms=1200` | Sweep skipped; extended open window succeeds cleanly. |
| `COMPAT-SER-006` | Non-peripheral COM port deprioritization | `REQ-SER-006` | Synthetic SOL + print-monitor ports | Tagged `deprioritized=true` and ordered after peripheral ports. |
| `COMPAT-SER-007` | Modem lines, RS-485 multidrop, framing/parity/overrun | `REQ-SER-007` | RS-485 bus + `serial.line_error` | DTR/RTS/CTS/DSR/DCD/RI/BREAK, RS-485 addressing, and line errors reported accurately. |
| `COMPAT-SER-008` | Port held by another process diagnosis | `REQ-SER-008` | `lifecycle.port_held` | Returns `PortHeldByOtherProcess` with owning process/service info. |
| `COMPAT-PAR-001` | Parallel forward write-only & stuck `BUSY` bound | `REQ-PAR-001` | `parallel_stuck_busy=true` | Typed `IWriteOnlySink`; write & flush cancel/timeout cleanly without hang. |
| `COMPAT-PAR-002` | IEEE 1284 device ID, status/control, reverse modes / OS limits | `REQ-PAR-002` | Parallel model + native client | Reverse/pin ops work where exposed; return explicit `Unsupported` where OS lacks API. |
| `COMPAT-PAR-003` | True parallel vs USB-to-parallel adapter | `REQ-PAR-003` | Discovery classifier | USB-to-parallel classified under `usb`, never raw parallel; zero raw port I/O exposed. |
| `COMPAT-NET-001` | Raw TCP 9100 & single-connection contention | `REQ-NET-001` | `tcp_single_connection_only=true` | 1st client transacts PLDL; 2nd client receives clean `DeviceBusy`/`ConnectionRefused` without disrupting 1st. |
| `COMPAT-NET-002` | Tier 1 protocols (LPD/FTP/TFTP/Telnet/HTTP/SNMP) | `REQ-NET-002` | `http_fixed_buffer_bytes=256` | LPD arbitrary queue, FTP `/` CRUD, TFTP, Telnet IAC, HTTP truncation vs chunked, SNMP `sysObjectID`/`sysDescr` all pass. |
| `COMPAT-NET-003` | IPv6 bracketed literals, DHCP/IP shift & reboot | `REQ-NET-003` | `net_dhcp_address_change=true` | `[2001:db8::10]:9100` connects; post-reboot IP change preserves logical device continuity. |
| `COMPAT-NET-004` | Passive-first & bounded opt-in active discovery + ARP/SNMP | `REQ-NET-004` | Isolated test subnet | Active scan requires opt-in, rejects out-of-cap ranges, identifies device via ARP MAC + SNMP. |
| `COMPAT-BT-001` | Classic SPP + BLE GATT attribute model (not hidden stream) | `REQ-BT-002`, `REQ-BT-003` | BT Classic + BLE GATT models | RFCOMM streams PLDL; BLE exposes `IGattAttribute` directly + opt-in `GattByteStreamAdapter`. |
| `COMPAT-BT-002` | BLE Wi-Fi Provisioning (Protobuf-over-GATT), encryption, stale bond, security warning | `REQ-BT-001`, `REQ-BT-004` | `ble_require_encryption=true`, `ble_stale_bond_fault=true` | Parses adv flags; recovers stale bond; runs scan/set/status/forget (1 protobuf/write); emits unauthenticated pairing warning; redacts PSK in logs. |
| `COMPAT-WIFI-001` | Wi-Fi scan/state read-only, explicit assoc, zero IP duplication | `REQ-WIFI-001`, `REQ-WIFI-002` | Virtual Wi-Fi + native read-only check | No host profile mutation; IP transport shared with Ethernet provider. |
| `COMPAT-SES-001` | CR/LF/CRLF framing & 8-bit binary transparency | `REQ-SES-001` | `session_line_ending=CR|LF|CRLF` | `@PUT` transfers all 256 byte values `0x00..0xFF` intact with exact CRC-32. |
| `COMPAT-SES-002` | Idle-gap & hard-cap reply framing | `REQ-SES-002` | `session_reply_delay_ms=20..300` | Multi-line reply completes cleanly on 50 ms idle gap; runaway reply stops at hard cap. |
| `COMPAT-SES-003` | Echo stripping & non-racing unsolicited monitor | `REQ-SES-003` | `session_echo_commands=true`, `session_unsolicited_events=true` | Command echo stripped exactly once; `!EVENT` lines route to monitor without corrupting `@STAT?` replies. |
| `COMPAT-SES-004` | Paced 1 KB bulk download + reboot + serial rotation | `REQ-SES-004` | `fw_reboot_new_serial=true` | `@FWBEGIN` streams 1 KB chunks without mid-stream reset; reconnects on same topology after serial rotates `PLREF-000001 -> PLREF-000002`. |
| `COMPAT-SES-005` | Periodic liveness probe & control-char injection rejection | `REQ-SES-005` | Liveness + negative injection inputs | Liveness detects dead peer; `\r\n`/`\0` in interpolated fields rejected prior to wire transmit. |
| `COMPAT-POL-001` | Non-idempotent resend prohibition | `REQ-POL-002` | `transfer.timeout` post-write | `@PRINT` after partial/full transmit returns `DeliveryIndeterminate` and NEVER auto-resends (job count stays `<= 1`). |

---

## 4. General Transport Scenarios & Extension Suite

Every transport provider (all 6 built-ins + out-of-tree `rfc2217`) MUST execute the **19 general scenarios**:
1. Discovery and identity
2. Configuration schema validation (valid & invalid)
3. Open and close (including idempotent close & double-open handling)
4. Bidirectional transfer (where supported)
5. Boundary payload sizes (`0`, `1`, `7`, `8`, `63`, `64`, `65`, `512`, `1024`, `4096`, `65536` bytes)
6. Binary integrity (`0x00..0xFF` full-alphabet round trip)
7. Partial read and partial write handling
8. Active cancellation (`std::stop_token`)
9. Strict deadline enforcement
10. Multi-threaded concurrency & communication lock serialization
11. Hot-plug arrival and surprise removal
12. Reconnection with capped backoff & jitter
13. Device/transport reset
14. Protocol & malformed-frame error handling
15. Out-of-process service crash & restart recovery
16. Clean teardown of outstanding pending requests under load
17. Resource exhaustion & bounded-queue backpressure
18. Repeated create/destroy cycle (500+ iterations under ASan for leak/handle check)
19. Rejection of unauthorized access / control characters / invalid IOCTLs

---

## 5. Fuzzing, Sanitizers & Driver Verification Targets

### 5.1 libFuzzer Targets (Clang 23 `-fsanitize=fuzzer,address,undefined`)

| Target Binary | Component Under Test | Seed Corpus & Invariant |
|---|---|---|
| `fuzz_contract_plk1` | `PeripheralLink-Contract` wire decoder/validator | Valid `PLK1` vectors + mutated lengths/CRCs/magic; zero OOB/UB/overflow. |
| `fuzz_uri_grammar` | URI parser & canonical normalizer (`spec-grammar.md`) | Built-in + extension URIs; idempotency `normalize(normalize(u)) == normalize(u)`, zero control chars accepted. |
| `fuzz_json_schema` | First-party bounded JSON parser + Draft 2020-12 validator | Valid/invalid profiles & device definitions; `max_depth=64` never overflows stack. |
| `fuzz_snmp_ber` | ASN.1 BER SNMP v1/v2c codec | MIB-II & enterprise PDUs; zero integer/length wraparound. |
| `fuzz_ble_prov_proto` | BLE Wi-Fi Provisioning bounded Protobuf codec | `Request`/`Response`/`Result` frames; bounded `<= 4096 B`. |
| `fuzz_http_protocols` | HTTP/1.1, LPD, FTP, TFTP, Telnet IAC parsers | Chunked encoding, truncated headers, `IAC` option sequences. |
| `fuzz_pldl_session` | PLDL command parser, echo stripper, unsolicited splitter | Arbitrary 8-bit binary streams mixed with CR/LF/CRLF and `!EVENT`. |
| `fuzz_usb_ieee1284` | USB descriptor chain & IEEE 1284 device ID parser | Truncated/zero-length/overlapping USB descriptors & 1284 strings. |

### 5.2 Sanitizers, Static Analysis & Driver Verification

- **User-Mode Sanitizers:**
  - Windows MSVC x64 & x86: `/fsanitize=address` (ASan) + `/analyze` static analysis.
  - Windows Clang 23 x64: `-fsanitize=address,undefined` (ASan + UBSan) + `clang-tidy`.
  - Linux GCC 15 / Clang: ASan, UBSan, and **ThreadSanitizer (`-fsanitize=thread`)** targeting lock-ordering and race invariants.
- **Soak & Stress Tests:** High-rate multi-client connect/transfer/fault/disconnect loops in virtual time (100k+ simulated events) and real-time multi-minute V2/V3 runs tracking RSS memory stability and handle counts.
- **Driver & Kernel Verification (VM-Only Prerequisites):**
  - **Windows (WDK + disposable VM):** Driver Verifier (Special Pool, Force IRQL Checking, I/O Verification, Deadlock Detection, Pending I/O), WDF Verifier (Handle Tracking, Enhanced Verifier), and Static Driver Verifier (SDV) / CodeQL Driver Rules.
  - **Linux (Linux VM with kernel headers):** KUnit unit tests, KASAN, KCSAN, and `lockdep`.
  - *Honesty rule:* On hosts without WDK / Linux kernel VMs, these cells are marked `blocked` with exact prerequisites — never falsely reported as passing.

---

## 6. Verification Matrix & Separated Coverage Definitions

### 6.1 Strict Status Vocabulary

Every cell in the machine-readable matrix (`matrix.json` / `matrix.csv`) MUST use **exclusively** one of these five statuses:

| Status | Normative Meaning |
|---|---|
| **`verified`** | Substantively implemented, built cleanly, and backed by recorded passing automated test evidence at the stated OS, arch, and fidelity level. |
| **`implemented but unverified`** | Substantively written, but not yet executed & evidenced in this environment (e.g., macOS POSIX code written on Windows host without a macOS machine). |
| **`experimental`** | Exploratory/research prototype (e.g., native Windows Bluetooth/Wi-Fi controller virtualization) with explicit documented limitations. |
| **`blocked`** | Cannot be built or executed due to an external environment constraint recorded in `blockers` (e.g., WDK absent on host, QEMU absent, no physical hardware). |
| **`deferred`** | Explicitly out of current release scope (e.g., Tier 3 protocols without a concrete device model, USB isochronous). |

### 6.2 Five Separated Coverage Metrics

Coverage figures MUST be computed directly from instrumentation and the machine-readable inventory, and **MUST NEVER be blended into one misleading percentage**:

1. **Line Coverage (`%`):** Executed source lines / coverable lines via `llvm-cov` (Clang 23 `-fprofile-instr-generate -fcoverage-mapping`) and `gcov` (GCC 15).
2. **Branch Coverage (`%`):** Executed branch edges / total branch edges via `llvm-cov --show-branches` (explicitly separate from line coverage).
3. **Requirement Coverage (`verified / total`):** Count and percentage of `REQ-*` IDs in `requirements.md` traced to at least one `verified` test evidence record (separately listing `blocked` and `unmet` requirements).
4. **Platform Coverage (`verified cells / applicable cells`):** Breakdown per `(OS, Arch)` (`windows-x64`, `windows-x86`, `linux-x64`, `macos-arm64/x64`).
5. **Fidelity Coverage (per interface family):** Highest `verified` fidelity level (`V1..V5`) vs target fidelity level per family and OS.

---

## 7. Reproducible Benchmark Methodology

### 7.1 Mandatory Benchmark Suites

| Benchmark ID | Metric Measured | Native Comparison Baseline |
|---|---|---|
| `BM-01` | Connection establishment & discovery latency | Direct Win32 `CreateFileW`/`connect()` / POSIX `open()`/`connect()` |
| `BM-02` | Request/response round-trip latency (`@STAT?` / 64 B echo) | Direct raw Winsock2 / POSIX TCP socket & PTY read/write |
| `BM-03` | Bulk streaming throughput (1 KB, 4 KB, 64 KB chunks; 16 MiB total) | Direct raw TCP socket / pipe / PTY streaming |
| `BM-04` | Virtual-device create and destroy latency (V1, V2, Linux V3 PTY) | Raw OS `openpty()` / socketpair creation |
| `BM-05` | Maximum concurrent active connections (ramp 1..256+) | Native `WSAPoll`/`poll` socket ceiling |
| `BM-06` | Discrete-event simulation throughput (`events/sec` in Virtual time) | Single-threaded heap baseline |
| `BM-07` | `PLK1` contract encode/decode + IPC / kernel-transition overhead | Raw struct copy / loopback pipe round trip |
| `BM-08` | Cancellation (`stop_token` -> return) & reconnection latency | Direct `CancelIoEx` / `eventfd` wake |
| `BM-09` | Capture/recording overhead (JSONL + PCAPNG + redaction ON vs OFF) | Unrecorded SDK transfer baseline |

### 7.2 Statistical Protocol & Mandatory Fidelity Labeling

1. **Execution Protocol:** Release optimized build (`benchmark` preset), documented hardware/OS/compiler/power-plan metadata, warmup phase (min 10% or 100 iterations discarded), measurement phase (min 1,000 samples for latency; min 10 trials for throughput), pinned deterministic seed for V1/V2 runs.
2. **Published Artifacts:** Every benchmark run publishes:
   - Exact invocation script (`benchmarks/run_benchmarks.ps1` / `.sh`)
   - Raw per-sample CSV/JSON data
   - Computed summary statistics: **`min`, `max`, `mean`, `median` (P50), `stddev`, `P95`, `P99`**.
3. **Non-Negotiable Simulated vs. Physical Labeling Rule:**
   > **Simulated throughput and latency say NOTHING about physical hardware throughput or latency.** Every benchmark table, JSON output, Studio GUI chart, and report MUST prominently display `domain: "simulated" | "os_virtual" | "physical"` and `fidelity: "V1".."V5"` alongside every figure, and MUST NEVER extrapolate V1–V4 measurements to physical USB/RS-232/RF speeds.
