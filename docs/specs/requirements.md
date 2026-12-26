# PeripheralLink — Master Normative Requirements (`REQ-*`)

Every normative requirement has a stable identifier traced from specification -> implementation -> tests -> verification matrix -> platform & fidelity level. Requirements that cannot be satisfied on the current host remain intact and are marked **blocked** or **unmet** in the traceability matrix—never reworded.

---

## 1. Compatibility Baseline Requirements

### 1.1 USB Traits (`REQ-USB-*`)
- `REQ-USB-001`: Support USB Printer Class (`0x07`/`0x01`/`0x02`) bidirectional bulk OUT/IN (64-byte full-speed bulk packets, 8-byte EP0 control).
- `REQ-USB-002`: Execute USB Printer Class control requests `GET_DEVICE_ID` (`0xA1`/`0x00`), `GET_PORT_STATUS` (`0xA1`/`0x01`), and `SOFT_RESET` (`0x21`/`0x02`); treat endpoint STALL on `SOFT_RESET` as normal (non-fatal).
- `REQ-USB-003`: Reach USB printers across all three Windows driver bindings without rebinding: (a) OS class driver (`GUID_DEVINTERFACE_USBPRINT`), (b) generic bulk driver (WinUSB / libusb), (c) OS print queue RAW job (typed write-only sink).
- `REQ-USB-004`: Deduplicate one physical/logical USB unit exposed under multiple bindings into a single device identity with multiple access paths.
- `REQ-USB-005`: Handle post-enumeration silence by bounded wait-and-retry without failing prematurely or modifying driver state.
- `REQ-USB-006`: Support CDC-ACM serial personality, HID, vendor-defined profile-described bulk devices, and composite devices (core); USBTMC and hubs (extended).
- `REQ-USB-007`: Never detach drivers from real hardware or install replacement drivers without explicit owner approval.

### 1.2 Serial Traits (`REQ-SER-*`)
- `REQ-SER-001`: Support RS-232 3-wire and full-wire configurations (5–8 data bits, parity N/E/O/M/S, 1/1.5/2 stop bits, standard 9600–115200 and arbitrary high/non-standard baud rates).
- `REQ-SER-002`: Support flow control None, RTS/CTS, DTR/DSR, XON/XOFF; bound all writes/drains and diagnose floating/unasserted CTS deadlock cleanly without hanging.
- `REQ-SER-003`: Support configurable baud/framing/flow-control candidate sweep verified via read-only probe from the device profile.
- `REQ-SER-004`: Connect cleanly to send-only / write-only devices when no probe reply arrives, marking the connection `unverified`.
- `REQ-SER-005`: Recognize Bluetooth serial COM ports; skip line-settings sweeps and allow extended link-setup open timeouts.
- `REQ-SER-006`: Recognize and deprioritize non-peripheral COM ports (out-of-band Serial-over-LAN management ports, print-monitor virtual ports).
- `REQ-SER-007`: Support modem control/status lines (DTR, RTS, CTS, DSR, DCD, RI, BREAK), RS-422, RS-485 direction control & addressed multidrop, and report framing/parity/overrun errors.
- `REQ-SER-008`: Diagnose port-held-by-another-process errors with owning process/service metadata where OS permits.

### 1.3 Parallel Traits (`REQ-PAR-*`)
- `REQ-PAR-001`: Support forward-channel writes on native LPT ports with strict deadlines and cancellable writes/flushes that never block indefinitely when `BUSY` stays asserted.
- `REQ-PAR-002`: Support IEEE 1284 device ID retrieval, status/control lines, and reverse-channel modes (nibble, byte, ECP, EPP) where OS exposes them; report unavailability transparently where OS does not.
- `REQ-PAR-003`: Distinguish native parallel ports from USB-to-parallel adapters (which enumerate as USB printer class) and never expose unrestricted raw port I/O to applications.

### 1.4 Network Traits (`REQ-NET-*`)
- `REQ-NET-001`: Raw bidirectional TCP channel (default port 9100, configurable) carrying data and commands, gracefully handling single-connection devices (`BUSY` / refused / closed peer).
- `REQ-NET-002`: Implement Tier 1 clients and reference-device simulated servers for Raw TCP, LPD/LPR (RFC 1179, port 515, arbitrary queue names), FTP (RFC 959, `/` separator, credentials), TFTP (RFC 1350), Telnet (RFC 854/855 option negotiation), HTTP/1.1 (including fixed-buffer truncation & chunked response mode), and SNMP v1/v2c (GET/GETNEXT/SET with fuzzed BER codec, `sysObjectID` primary identity, `sysDescr` fallback).
- `REQ-NET-003`: Support IPv4 and IPv6 (including bracketed literal addresses), TCP client/server, UDP unicast/broadcast/multicast, local interface binding, keepalive, deadlines, reconnection across DHCP/static IP changes and post-config reboots.
- `REQ-NET-004`: Support passive/standards-based discovery first; make active subnet probing explicit, opt-in, host-count capped, and subnet-confined; support ARP/neighbor-cache MAC-prefix lookup and SNMP identification.
- `REQ-NET-005`: Support TLS via established OS/system library (Schannel on Windows, OpenSSL on Linux) with strict certificate verification.
- `REQ-NET-006`: Never modify host routing tables or bridge virtual networks onto physical networks without owner approval.

### 1.5 Bluetooth & Wi-Fi Traits (`REQ-BT-*`, `REQ-WIFI-*`)
- `REQ-BT-001`: Enumerate adapters, discover devices, manage pairing/bonding including stale-bond replacement, surface pairing security level (unauthenticated/JustWorks vs authenticated/MITM + encryption), and report RSSI/disconnects.
- `REQ-BT-002`: Classic RFCOMM / SPP (native socket and OS COM port), L2CAP, and SDP.
- `REQ-BT-003`: Low Energy scanning, advertisement flag parsing (`provisioned`, `wifi_connected`), and GATT attribute transport (`IGattAttribute`: discovery, read, write, notify, indicate, MTU) without hiding GATT behind a forced byte stream.
- `REQ-BT-004`: Support the project-defined synthetic Protobuf-over-GATT BLE Wi-Fi Provisioning Service (`7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3`, random RFC 4122 v4 UUIDs) with bounded Protobuf codec, one message per GATT write/notify, encryption-triggered pairing, stale-bond recovery, scan/set-config/get-status/forget-config, and explicit security-level warning on unauthenticated links.
- `REQ-WIFI-001`: Adapter discovery, scan results, connection state, security type, RSSI, interface change events via OS APIs; association/disassociation ONLY on explicit caller request; never alter host saved Wi-Fi profiles autonomously.
- `REQ-WIFI-002`: Reuse Ethernet/IP transports directly over wireless interfaces with zero transport duplication.

### 1.6 Device-Session & Connection-Policy Traits (`REQ-SES-*`, `REQ-POL-*`)
- `REQ-SES-001`: Line-oriented ASCII command framing (configurable CR, LF, CRLF) that remains 8-bit byte-transparent for binary payloads.
- `REQ-SES-002`: Idle-gap reply collection (e.g. 50 ms idle gap) with configurable hard cap for unterminated replies.
- `REQ-SES-003`: Configurable command echo stripping and unsolicited status-line monitor delivery without racing active queries (serialized communication lock).
- `REQ-SES-004`: Paced chunked bulk binary download (~1 KB configurable chunks, optional inter-chunk delay, no mid-stream flush/reset) with post-download reboot & serial-number-change continuity recovery.
- `REQ-SES-005`: Periodic read-only liveness probe and strict rejection of CR/LF/NUL/control characters in interpolated command/protocol header fields.
- `REQ-POL-001`: Pure, OS-free connection policy: caller settings first -> capped backoff retries -> serial candidate sweep via profile probe -> send-only clean-open fallback (`unverified`) -> write-only immediate connect -> complete structured attempt summary on failure.
- `REQ-POL-002`: Never auto-resend non-idempotent commands whose delivery state is unknown.

---

## 2. Architecture, Extension, Simulation & Tooling Requirements

- `REQ-ARCH-001`: Orthogonal capability interfaces (`IDevice`, `IStream`, `IDatagram`, `IMessage`, `IWriteOnlySink`, `IUsbEndpoint`, `IGattAttribute`, `IRawFrame`, `IManagement`); explicit named adapters only.
- `REQ-ARCH-002`: Open string-identified transport kinds, schemes, and capabilities; zero closed transport enums in core.
- `REQ-ARCH-003`: Versioned C plugin ABI (`pl_provider_v1_init`) for static and dynamic providers; all 6 core families built exclusively on the public provider API.
- `REQ-ARCH-004`: Schema-driven CLI, Studio GUI, device definitions, and language bindings automatically exposing any provider's options.
- `REQ-ARCH-005`: Out-of-tree RFC 2217 remote serial provider passing the full provider conformance kit with zero core edits.
- `REQ-ARCH-006`: Versioned URI connection spec grammar (`serial:`, `tcp:`, `usb:`, `parallel:`, `lpd:`, `printqueue:`, `bt:`, `ble:`, plus extensible provider schemes).
- `REQ-ARCH-007`: Device profiles as versioned JSON Schema-validated external data files; ship only generic profiles and reference-device profile; first-class external profile loading.
- `REQ-ARCH-008`: Structured event bus with correlation IDs, OS error codes, callback sinks, bounded ring buffer, and payload logging off by default.
- `REQ-SIM-001`: First-party deterministic discrete-event simulation core (virtual, real, accelerated time; stable tie-breaking; seeded PRNG; snapshots & deterministic replay).
- `REQ-SIM-002`: Multi-interface Reference Label Printer (**PLDL**) sharing one internal state across USB, serial, parallel, raw TCP, LPD, FTP, SNMP, HTTP, BT serial, and BLE provisioning, with every Section 3 trait toggleable.
- `REQ-SIM-003`: Transport-faithful fault injection covering lifecycle, transfer, serial/parallel, network, Bluetooth/Wi-Fi, and system faults with full activation logs.
- `REQ-SIM-004`: Recording and replay with correlation IDs, redaction, bounded retention, PCAPNG export (network & USB), and btsnoop export (Bluetooth HCI).
- `REQ-TOOL-001`: Full non-interactive CLI with JSON output, structured errors, documented exit codes (`list`, `discover`, `inspect`, `connect`, `send`, `receive`, `monitor`, `download`, `provision`, `simulate`, `virtual`, `fault`, `scenario`, `record`, `replay`, `serve`, `benchmark`, `verify`, `doctor`).
- `REQ-TOOL-002`: Multi-interface scenario runner executing one scenario across every interface and reporting pass/fail/skipped per interface with fidelity level.
- `REQ-TOOL-003`: PeripheralLink Studio GUI separating physical vs virtual devices, schema-driven transport config, traffic console, virtual lab, verification/performance dashboards, with screenshots captured from the live app.
- `REQ-TOOL-004`: Stable C ABI + Java 8+ JNI binding (x64 & x86 builds, typed calls, streams, enumeration, provisioning, diagnostics polling).
- `REQ-TOOL-005`: Optional MCP server with schema-validated tools, virtual-only default, explicit operator approval gate for physical writes, quotas, cancellation, audit logs, and untrusted-response isolation.
- `REQ-VIRT-001`: Canonical freestanding C11 shared contract package consumed by version in both repos with zero duplication.
- `REQ-VIRT-002`: Windows drivers (UMDF2 Serial, KMDF UdeCx USB Printer/CDC/HID/Vendor/Composite, VHF HID, NetAdapterCx NIC) + Linux adapters/modules (PTY, netns/veth/TUN/tc netem, dummy_hcd/ConfigFS/FunctionFS/USB-IP, hci_vhci, mac80211_hwsim, parport/ppdev) + QEMU QMP orchestration, each honestly labelled with achieved fidelity level (V1–V4) and blockers.
- `REQ-SEC-001`: Strict input validation, checked arithmetic, bounded allocations/depths, sandboxed device scripting (no FS/net/exec), ACLs on driver interfaces, zero real vendor names/IDs/secrets anywhere in content or git history.
