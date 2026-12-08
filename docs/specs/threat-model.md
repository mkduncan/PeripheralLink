# PeripheralLink Security Threat Model & Safe-Operation Specification

**Document ID:** `PL-SPEC-SEC-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-SEC-001`, `REQ-USB-007`, `REQ-PAR-003`, `REQ-NET-004..006`, `REQ-BT-004`, `REQ-WIFI-001`, `REQ-SES-005`, `REQ-TOOL-005`

---

## 1. Security Architecture & Trust Boundaries

PeripheralLink crosses multiple distinct trust and privilege boundaries. Every boundary treats incoming data as **untrusted** until validated against strict structural, numeric, and policy bounds.

```mermaid
flowchart LR
    subgraph TB1["Untrusted Peripheral / Network / Radio"]
        Dev["Physical or Simulated Device\n(Descriptors, Replies, SNMP, HTTP, BLE)"]
        Net["Network Peers / ARP / DNS"]
    end

    subgraph TB2["Untrusted External Inputs"]
        Prof["External Device Profiles\n& Device Definitions (JSON)"]
        Scr["Device Scripts (pl-script)"]
        Plug["Out-of-Tree Provider Plugins\n(.dll / .so)"]
        Caller["CLI / API / JNI / MCP Inputs"]
    end

    subgraph TB3["User-Mode SDK (Least Privilege)"]
        Parsers["Bounded Parsers & Codecs\n(JSON, URI, BER, Protobuf, HTTP, PLDL)"]
        AuthDom["Authorization Domain Gate\n(Virtual vs Physical)"]
        Sandbox["Fuel-Capped Script VM\n(No FS / Net / Exec)"]
    end

    subgraph TB4["User / Kernel Boundary (PLK1)"]
        Wire["PLK1 Freestanding C11 Wire\n(METHOD_BUFFERED / copy_from_user)"]
    end

    subgraph TB5["Privileged Kernel / Driver Boundary (Project B)"]
        Drv["UMDF2 / KMDF UdeCx / NetAdapterCx /\nLinux Modules (ACL-Protected)"]
    end

    Dev & Net --> Parsers
    Prof --> Parsers
    Scr --> Sandbox
    Caller --> AuthDom --> Parsers
    Plug --> Parsers
    Parsers --> Wire --> Drv
```

### 1.1 Authorization Domain Separation

**Physical devices and virtual devices are strictly separate authorization domains:**
- Discovery records, CLI output, Studio GUI, and MCP tool metadata MUST tag every target with `domain: "virtual" | "physical"`.
- **MCP Virtual-Lab Server (`REQ-TOOL-005`):** Virtual targets only by default. Read-only access to physical devices requires explicit server configuration; **any write/mutating command to a physical device is denied unless explicit operator approval is supplied**.
- **Forcible Port Recovery (Section 9.7):** Completely disabled by default; requires explicit opt-in privilege flag, VM/lab guard confirmation, full audit logging, and automatic restoration of stopped services.
- **Forbidden Public API Primitives:** The public API MUST NEVER expose raw kernel memory, physical memory mapping, unrestricted x86 `IN`/`OUT` port I/O, arbitrary driver installation/rebinding, or general OS command execution.

---

## 2. STRIDE & Systems Threat Analysis

| ID | Threat Category (STRIDE) | Attack Vector / Failure Mode | Concrete Mitigations & Controls | Verification Method |
|---|---|---|---|---|
| **TH-01** | **Malformed Device Responses & Descriptors** (Tampering / DoS) | Rogue/buggy USB device sends truncated/oversized descriptors (`bLength=0`, `wTotalLength > buf`), malformed IEEE 1284 length prefix (`0xFFFF`), nested ASN.1 BER SNMP packets, corrupt Protobuf varints, or infinite unterminated replies. | Strict bounds checks on every descriptor loop (`bLength >= 2`, monotonic cursor advance); `std::span` everywhere; idle-gap + `reply_hard_cap_ms` + `max_reply_bytes` ceiling; IEEE 1284 2-byte BE length clamped to buffer; no blind struct casts. | libFuzzer targets (`fuzz_ber`, `fuzz_protobuf`, `fuzz_usb_desc`, `fuzz_ieee1284`, `fuzz_pldl`) + ASan/UBSan + fault `transfer.malformed_message`. |
| **TH-02** | **Malicious Device Profiles, Definitions & Scripts** (Elevation / Tampering / DoS) | Attacker supplies crafted JSON profile/definition with 10,000-level nesting ("billion laughs" / stack overflow), multi-gigabyte strings, regex catastrophic backtracking (ReDoS), or malicious script attempting file/network/process access or infinite loops. | First-party bounded JSON parser (`max_depth = 64`, `max_bytes = 4 MiB`, `max_nodes = 100 000`) with `std::expected` (no stack recursion bombs); target control: linear-time / non-backtracking pattern matcher for profile probe patterns and `pl::script` VM with ZERO FS/network/subprocess primitives, `max_instructions = 10 000`, `max_memory = 256 KiB` (pattern matcher and script memory-cap enforcement tracked for conformance hardening). | Local libFuzzer targets (`fuzz_json_profile`) + negative security unit tests (deep nesting, oversized inputs, script bounds). |
| **TH-03** | **Parser & Integer-Overflow Defects** (Tampering / Memory Corruption) | `uint32_t` wraparound (`header_size + payload_length` overflowing to small allocation), signed/unsigned truncation in chunk lengths, buffer over-read in HTTP `Content-Length`/chunked hex sizes, LPD/FTP/Telnet `IAC` escapes. | Checked arithmetic helpers (`pl_checked_add_u32`, `pl_checked_add_size`) in `PeripheralLink-Contract` and SDK; `payload_length <= buf_len - header_size` subtraction form; explicit `uint32_t` caps (`PL_CONTRACT_MAX_PAYLOAD = 1 MiB`); Clang UBSan (`-fsanitize=undefined,integer` checks). | Contract conformance overflow vectors (`0xFFFFFFFF`), libFuzzer + ASan + UBSan across all protocol parsers. |
| **TH-04** | **Driver Lifetime, Cancellation & Double-Completion Races** (DoS / Elevation / Kernel Bugcheck) | Concurrent `PL_OP_CANCEL`, timeout, surprise PnP removal, and normal completion race to complete the same WDF `WDFREQUEST` twice (BSOD) or use freed device context after removal. | WDF cancel-safe manual/sequential queues (`WdfRequestMarkCancelableEx` / `WdfRequestUnmarkCancelable`); atomic single-owner completion state transition (`Pending -> Completing -> Completed`); monotonic `device_generation` invalidating stale requests; Linux `kref` + `spinlock`/RCU discipline. | Contract state-machine race tests; Driver Verifier + WDF Verifier + SDV (Windows VM); KUnit + KASAN + KCSAN + lockdep (Linux VM). |
| **TH-05** | **Invalid IOCTLs, User Pointers & Shared-Memory TOCTOU** (Elevation / Memory Corruption) | Unprivileged/malicious caller passes invalid IOCTL code, misaligned/null user buffer, or mutates shared user-mode memory between validation check and kernel use (double-fetch TOCTOU). | Windows drivers use strictly `METHOD_BUFFERED` IOCTLs (I/O Manager copies buffer into non-paged kernel pool before driver touches it); Linux uses `copy_from_user()` / Generic Netlink `nlattr` copy into private kernel buffer; **ZERO user pointers or OS handles on `PLK1` wire**; strict `magic`, `version`, `header_size`, `flags`, `payload_length`, and `CRC-32` validation on copied snapshot. | Contract malformed-frame fuzzing & negative IOCTL unit/driver tests (`STATUS_INVALID_PARAMETER` / `-EINVAL`). |
| **TH-06** | **Unauthorized Driver Access** (Elevation / Info Disclosure) | Non-privileged local user opens Project B virtual controller control device to inject fake USB/HID devices (BadUSB/keystroke injection!) or hijack virtual serial/network traffic. | **Windows:** Explicit restrictive SDDL ACL on control device object (`D:P(A;;GA;;;SY)(A;;GA;;;BA)` — SYSTEM + Administrators, optionally dedicated service SID; NEVER `WD` / Everyone or authenticated users). **Linux:** Root-only (`0600`) control char device / `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` checks on Generic Netlink ops. | Automated negative test verifying standard non-admin user open returns `ACCESS_DENIED` / `EACCES`. |
| **TH-07** | **Resource Exhaustion** (DoS) | Flood of unsolicited lines, rapid connect/disconnect churn, huge pending request bursts, multi-gigabyte recordings, or unbounded virtual device creation exhausts RAM/handles/disk. | Hard compile/runtime bounds on every queue (`lifecycle-and-concurrency.md` Section 6), max concurrent connections (`256` default), max virtual devices per session (`32`), max URI length (`2048 B`), max JSON (`4 MiB`), max contract payload (`1 MiB`), bounded ring-rotated recording retention (`80 MiB` default), finite deadlines on every wait. | Resource-exhaustion stress scenario (`sys.resource_exhaustion`) under ASan checking zero leaks & graceful `QueueFull`/`NoMemory` errors. |
| **TH-08** | **Credential Exposure Over Weak BLE Pairing & Logs** (Info Disclosure) | BLE Wi-Fi provisioning over unauthenticated JustWorks (`Level2`) exposes Wi-Fi PSKs to an active MITM; FTP passwords, HTTP auth headers, or Wi-Fi PSKs leak into diagnostic logs, crash reports, or PCAPNG/JSONL captures. | Surface `BluetoothSecurityLevel` on every BLE session; emit mandatory `Warn` diagnostic + CLI/GUI security warning on unauthenticated pairing; payload logging **OFF by default**; automatic redaction of Wi-Fi PSKs, FTP `PASS`, HTTP `Authorization`/`Cookie`, and sensitive fields before writing logs or captures; never store real credentials in repo/artifacts. | Unit tests verifying `[REDACTED]` output in JSONL/PCAPNG/diagnostics and warning emission on `Level2` provisioning. |
| **TH-09** | **Command & Protocol Header Injection** (Tampering / Elevation) | Caller-supplied variable, filename, print queue, or URI contains embedded `\r\n`, `\0`, or control characters to smuggle extra PLDL commands (`@SET ...`), LPD control lines, FTP commands, or HTTP headers (CRLF injection). | `pl::validate_no_control_chars()` rejects `0x00..0x1F`, `0x7F`, `U+0080..U+009F`, and bidi overrides across URI parser (pre- AND post-percent-decoding), `DeviceSession` interpolated command builders, LPD queue/job headers, FTP paths, and HTTP headers. | Unit & fuzz tests injecting `%0D%0A`, `\r\n@RESET`, `\0`, and Unicode C1 controls across every protocol module. |
| **TH-10** | **Network Spoofing, Rogue Responders & MCP Prompt Injection** (Spoofing / Tampering) | Attacker on LAN answers active probes or spoofs SNMP/HTTP/TLS services; malicious peripheral returns prompt-injection text inside `@ID?` or HTTP response consumed by an AI client over MCP. | Passive discovery first; active scanning strictly opt-in, subnet-confined, and host-capped; TLS uses OS Schannel / OpenSSL with strict certificate chain + hostname validation (no default insecure skip); MCP server tags all device responses as untrusted data blobs (never executed as instructions), enforces rate/quota limits and audit logging. | Discovery subnet-cap unit tests; TLS bad-cert rejection tests; MCP schema & untrusted-payload isolation tests. |
| **TH-11** | **Supply-Chain Compromise & Proprietary Data Leakage** (Tampering / Legal Risk) | Compromised third-party dependency, GPL/permissive license mismatch in kernel code, or accidental leakage of real vendor names, USB VIDs, enterprise numbers, URLs, or secrets into repos or git history. | Minimal, zero-third-party-runtime dependency footprint; exact version + SHA-256 pinning for any external component; clear license separation (`MIT` user-mode SDK and shared contract, `GPL-2.0-only` for any future isolated Linux `.ko`); CycloneDX/SPDX SBOM; automated identifier/vendor/secret scanner across working tree AND full `git log`. | License check, dependency hash verification, and full-history identifier/secret gate (blocks release on any hit). |

---

## 3. Safe-Operation Rules During Development & Testing

The following host-safety constraints are **mandatory operational invariants** for all engineers, scripts, and autonomous agents working on PeripheralLink:

1. **Driver & Kernel Isolation:** Install custom drivers, run kernel fuzzers, trigger Driver Verifier/KASAN bugchecks, and execute kernel resource-exhaustion tests **ONLY inside disposable or snapshot-capable virtual machines** — NEVER on the development host.
2. **Host Integrity:** NEVER disable Driver Signature Enforcement (DSE), Secure Boot, Kernel Patch Protection, firewall rules, or endpoint security software on the host. Test-signing (`bcdedit /set testsigning on`) is permitted ONLY inside isolated disposable VMs.
3. **Zero Disruptive Host Actions:** NEVER stop host services (including Windows Print Spooler), forcibly close handles held by host processes, or disable/re-enable/cycle host PnP devices.
4. **Network Confinement:** NEVER run active network discovery scans or fuzz traffic against any network other than an isolated loopback or private virtual test network (`127.0.0.1`, `192.0.2.0/24` inside an isolated Linux network namespace, or VM host-only subnet) created specifically for testing.
5. **Physical Hardware Consent:** NEVER open for write, configure, flash, or transmit traffic to any physical peripheral attached to the host without explicit owner approval.
6. **Irreversible Action Gate:** Stop and obtain explicit owner approval before any action on the host that modifies kernel state, drivers, system services, security settings, network routes/bridges, or saved Wi-Fi profiles, or before publishing/pushing either repository.
