# Changelog

All notable changes to `PeripheralLink` are documented in this file.

## [Unreleased]

### Added
- **Native Linux Bluetooth RFCOMM/L2CAP Provider (`V4`):** Implemented direct kernel `AF_BLUETOOTH` (`BTPROTO_RFCOMM` and `BTPROTO_L2CAP`) sockets in `src/providers/bluetooth/bluetooth_provider.cpp` (zero external dependencies) with `HCIGETDEVINFO` adapter discovery over `/sys/class/bluetooth/hci[0-9]+`, query-parameter URI parsing (`mode`, `channel`, `psm`, `local`, `backend=native`), non-blocking connect/read timeouts, and `std::stop_token` cancellation.
- **Native Linux `nl80211` Wi-Fi Provider (`V4`):** Implemented direct `AF_NETLINK` Generic Netlink (`nl80211`) adapter discovery, interface status, and scan in `src/providers/wifi/wifi_provider.cpp` (zero external dependencies); association remains explicitly denied/unimplemented.
- **Linux Serial Modem-Line & Break Management (`IManagement`):** Added `get_modem_lines`, `set_modem_lines`, and `send_break` management queries in `src/providers/serial/serial_provider.cpp` backed by `TIOCMGET`/`TIOCMSET`/`TIOCSBRK`/`TIOCCBRK` on Linux (and simulated support on `sim-serial:`), preparing for `pl_vtty` guest verification.
- **Linux `V4` BT & Wi-Fi KVM Verification (`ci.yml` `linux-v4-usbfs-kvm`):** Added `tests/test_linux_bt_wifi_v4.cpp` and extended `scripts/run_linux_usbfs_kvm.sh` to verify RFCOMM/L2CAP byte-for-byte + timeout/cancellation over two `hci_vhci` + `btvirt` controllers and `nl80211` discovery/status/scan/association-denial against `mac80211_hwsim` + `hostapd` (`docs/evidence/bt-wifi-v4-kvm-summary.json`).
- **Native Linux `usbfs` USB Provider (`V4`):** Implemented direct-`ioctl` Linux USB support over `/dev/bus/usb` (`src/providers/usb/usb_provider.cpp`, zero new dependencies) with `/sys/bus/usb/devices` enumeration, binary USB descriptor parsing, configuration selection, explicit opt-in kernel-driver detach (`?detach=1`; preserves `REQ-USB-007` default `Busy` when an OS driver is bound), interface claim/release with alternate settings, EP0 control, bulk, and interrupt URB submission/reaping with timeouts and `std::stop_token` cancellation (extending `PlUsbEndpointVTableV1` in `include/pl/extension_abi.h` and `src/core/registry.cpp` with `PlCancelCheckFn`), and clear-halt / printer `SOFT_RESET` STALL handling.
- **Linux `V4` USB KVM Verification (`ci.yml` `linux-v4-usbfs-kvm`):** Added `tests/test_linux_usbfs_gadget_v4.cpp`, `scripts/run_linux_usbfs_kvm.sh`, and the `linux-v4-usbfs-kvm` CI job booting a PGP-verified Linux `6.12` LTS kernel (`KASAN`+`UBSAN`+`lockdep`) under KVM to test the SDK byte-for-byte against ConfigFS `sslb` (`0x1209:0x0006`), `printer` (`0x1209:0x0001`, including `pl-cli --json send`), and `acm` (`0x1209:0x0002`) gadgets (`docs/evidence/usbfs-v4-kvm-summary.json`).

### Changed
- Aligned `README.md`, `docs/VERIFICATION.md`, `verification/internal-review.md`, `verification/traceability-matrix.md`, `docs/guides/testing-and-troubleshooting.md`, `docs/portfolio/case-study.md`, `docs/specs/{build-and-release,transport-semantics}.md`, `SECURITY.md`, `.github/workflows/fuzz.yml`, and `inventory/interface-inventory.{csv,json}` with current recorded CI runs: added SDK `main` (`4b9f002`) CI row `49051971087`, replaced `weekly` fuzz wording with `scheduled` (`workflow_dispatch`) until a `schedule` event fires, updated `PeripheralLink-Virtualization` status to `main` (`9a0575e`) runs `49080355806` & `49080355894` plus PR #12 head `2a60fc7` KVM run `49073090586` (confirming all 4 Windows drivers load hosted, 3 KMDF load under KVM Driver Verifier, and no payload/class data has crossed any Windows driver yet, while Linux KVM `printer`/`acm`/`hid` ConfigFS & `mac80211_hwsim` run at V4 and `/dev/uhid` & `hci_vhci` run at V3 using system tools).
- Updated SDK documentation and interface inventory (`README.md`, `docs/VERIFICATION.md`, `verification/internal-review.md`, `verification/traceability-matrix.md`, `docs/guides/testing-and-troubleshooting.md`, `docs/portfolio/case-study.md`, `docs/specs/transport-semantics.md`, `inventory/interface-inventory.{csv,json}`) to reflect `PeripheralLink-Virtualization` hosted `pl_vhid` load (`48899355819`: handshake + 1 input report, Driver Verifier post-load zero counters), Server 2025 Eval KVM guest `pl_vhid` load under Persistent Driver Verifier (`49046030416`: `0x001209bb`, `7/7/7` Special Pool, 0 bugchecks; HID client round-trip open), `pl_vserial` `hello_err=4294967291`, and `linux-guest-rig.yml` (`48899355759`), while `pl_vnet.sys` and `pl_vusb.sys` remain never loaded.
- Aligned `README.md`, `docs/VERIFICATION.md`, `verification/internal-review.md`, `verification/traceability-matrix.md`, `inventory/interface-inventory.{csv,json}`, `release/NOTICE.txt`, `scripts/generate_release_sbom.py`, and architecture/case-study docs with the merged `PeripheralLink-Virtualization` Linux KVM guest rig (`48764095068`) and Windows packaging/analysis/UMDF startup rig (`48764095785`, NuGet WDK `10.0.26100.6584`, `KMDF 1.33`, `UMDF 2.33`).

## [0.1.2] - 2026-12-10

Patch release fixing installed-package consumption of `PeripheralLink-Contract` so `.github/workflows/release.yml` packages cleanly on `windows-x64`, `linux-x64`, and `macos-arm64`.

### Fixed
- Resolved installed CMake target `PeripheralLink::peripherallink_contract` exported by `find_package(PeripheralLinkContract 0.1 CONFIG)` alongside the in-tree fallback alias `PeripheralLink::Contract` in `CMakeLists.txt` (`release.yml` on tag `v0.1.1`, run `48502078497`, failed prior to this fix because installed `Contract` omits the in-tree alias; `v0.1.1` remains an immutable historical tag with no GitHub Release).
- Bumped SDK, CLI, MCP server, Studio GUI, built-in provider, template, and metadata version strings to `0.1.2` while keeping `siblings.lock` pinned to the released `v0.1.1` sibling tags.

## [0.1.1] - 2026-12-10

Pre-1.0 hardening, CLI-only bounded active probe, CI Studio capture, Linux `llvm-cov` reporting, fatal UBSan, sustained fuzzing, and automated workflow-built binary releases.

### Changed
- Bumped project, C ABI (`pl_sdk_version()`), CLI, MCP server, Studio GUI, and built-in provider version metadata to `0.1.1`.
- Enabled fatal UndefinedBehaviorSanitizer (`-fno-sanitize-recover=all` and `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`) across CMake sanitizer/fuzz targets and CI.
- Exposed bounded IPv4 active TCP probing strictly in `pl-cli` (`pl-cli discover --probe <cidr> [--probe-port <p>] [--probe-max-hosts <n>] [--probe-timeout <ms>]`) with new CTest `cli_active_probe` (`9/9` total CTest suites); kept active probing absent from `pl-mcp-server` (guarded in `scripts/test_mcp_server.py`).
- Updated `pl-studio` screenshot capture (`save_window_png`) to use a 32-bit `CreateDIBSection` and added automated `windows-2025` CI screenshot execution + 14-day artifact upload.
- Added report-only `linux-clang-coverage` (`llvm-cov-19`) CI job, extended push fuzzing to 60 seconds per target across all 3 libFuzzer targets, and added weekly 3x10m `.github/workflows/fuzz.yml`.
- Committed `siblings.lock` pinning all three sibling repositories to their `v0.1.1` releases, replaced stale `0.1.0` snapshots with build-derived CycloneDX 1.5 SBOM generation (`scripts/generate_release_sbom.py`), and updated `.github/workflows/release.yml` to build and publish `windows-x64`, `linux-x64`, and `macos-arm64` archives (`pl-cli`, SDK & Contract libs, public headers, profiles/schemas), `SHA256SUMS.txt`, `NOTICE.txt`, and SLSA build-provenance attestations.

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
