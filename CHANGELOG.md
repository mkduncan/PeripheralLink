# Changelog

All notable changes to `PeripheralLink` are documented in this file.

## [0.1.0] - 2026-12-07

Initial pre-1.0 engineering preview (MIT License, copyright Michael Duncan).

### Added
- **Core C++23 SDK & Capability Model:** `IDevice`, `IStream`, `IDatagram`, `IMessage`, `IWriteOnlySink`, `IUsbEndpoint`, `IGattAttribute`, `IRawFrame`, `IManagement`, OS-free `ConnectionPolicy`, `DeviceSession` (8-bit binary write transparency, idle-gap collector, non-idempotent delivery-indeterminate guard, callback-assisted reboot serial-rotation simulation), bounded RFC 8259 JSON parser and Draft 2020-12 schema validator, structured `DiagnosticsBus` with secret redaction, and `TrafficRecorder` (JSONL, PCAPNG, btsnoop).
- **Open Extension ABI v1 (`pl/extension_abi.h`):** Dynamic provider registration (`pl_provider_v1_init`) demonstrated out of tree by `PeripheralLink-Provider-Rfc2217`.
- **Six Built-In Transport Providers (Simulated V1/V2 + Partial Native OS Paths):** Serial (`serial:`, `sim-serial:`), Ethernet/IP (`tcp:`, `udp:`, `sim-tcp:`, `sim-udp:`), USB (`usb:`, `printqueue:`, `sim-usb:`), Parallel IEEE 1284 (`parallel:`, `sim-parallel:`), Bluetooth Classic/LE (`bt:`, `ble:`), and Wi-Fi (`wifi:` with dynamic `wlanapi.dll` loading and explicit-only association guard). See `README.md`, `inventory/interface-inventory.csv`, and `docs/VERIFICATION.md` for exact implemented vs. simulated vs. blocked coverage.
- **Protocols & Codecs:** Raw TCP, LPD (RFC 1179), FTP (RFC 959), TFTP (RFC 1350), Telnet (RFC 854/855), HTTP/1.1 chunked framing, SNMP v1/v2c BER, bounded opt-in discovery, custom binary framing toolkit, BLE Wi-Fi Provisioning Service Protobuf-over-GATT codec (`14387800-130c-49e7-b877-2881c89cb258`), plus Tier 2 protocol codecs (SNMPv3, mDNS, IPP, SSDP, LLDP, TLS policy descriptor).
- **Hardware-Free Simulation Lab:** Seeded discrete-event simulator, transport fault injection, Reference Label Printer (`PL-REF-LP1`, invented PLDL language), Provider Conformance Kit, and multi-interface scenario runner.
- **Tools & Java Binding:** `pl-cli` (`--json`), Win32+GDI+ `pl-studio` diagnostic viewer, Java 8+ JNI binding (`io.github.mkduncan.peripherallink`), and policy-gated `pl-mcp-server`.
- **Compatibility Build Presets:** Dynamic Win32 fallbacks (`wlanapi.dll`, `CancelIoEx`, `GetIpNetTable2`, Winsock `select()`) and CMake presets covering modern and legacy OS/architecture targets.
- **Release Manifests:** CycloneDX 1.5 SBOMs, `NOTICE.txt`, and `docs/VERIFICATION.md` recording every local test run on a clean committed tree.
