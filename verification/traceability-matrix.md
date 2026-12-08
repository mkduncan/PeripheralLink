# PeripheralLink — Verification Traceability Matrix (`REQ-*`, Pre-1.0 `v0.1.0`)

Every normative requirement tracked from [`docs/specs/requirements.md`](../docs/specs/requirements.md) (**57 requirement rows** below) is traced to its implementing source files, actual automated tests, highest achieved fidelity level (`V1`–`V5`), and honest status/blockers.

**Verification Policy:** Only runs recorded on clean, committed trees in [`docs/VERIFICATION.md`](../docs/VERIFICATION.md) establish verification status. Simulated (`V1`) checks never establish native OS (`V3`/`V4`) or physical hardware (`V5`) compliance.

---

## 1. Compatibility Baseline & Transport Requirements

| Requirement | Implementation Files | Actual Automated Tests | Highest Achieved Fidelity | Honest Status / Blockers |
|---|---|---|---|---|
| `REQ-USB-001` | `src/providers/usb/usb_provider.cpp`, `src/sim/reference_printer.cpp` | `test_usb` (simulated) | **V1 (simulated)** | **Simulated-only (V1)**; native USB & V4 UdeCx/`dummy_hcd` **blocked** |
| `REQ-USB-002` | `src/providers/usb/usb_provider.cpp` | `test_usb` (simulated `GET_DEVICE_ID`, `GET_PORT_STATUS`, `SOFT_RESET` STALL) | **V1 (simulated)** | **Simulated-only (V1)**; native control transfers incomplete; V4/V5 **blocked** |
| `REQ-USB-003` | `src/providers/usb/usb_provider.cpp` (`usbprint`, `winusb`, `printqueue`) | `test_usb` (simulated labels & write-only sink check) | **V1 (simulated)** | **Partial / Simulated-only** — native WinUSB/USBPRINT discovery not yet implemented; WinSpool unexercised on host printers |
| `REQ-USB-004` | `src/providers/usb/usb_provider.cpp`, `src/core/registry.cpp` | `test_usb` (simulated multi-binding topology dedup) | **V1 (simulated)** | **Simulated-only (V1)**; V4/V5 **blocked** |
| `REQ-USB-005` | `src/providers/usb/usb_provider.cpp` | `test_usb` (simulated silence delay; no automatic retry loop yet) | **V1 (simulated)** | **Partial** — post-enum silence simulated, retry policy incomplete |
| `REQ-USB-006` | `src/providers/usb/usb_provider.cpp` | `test_usb` (simulated CDC, HID, Vendor, Composite, MSC; USBTMC untested) | **V1 (simulated)** | **Partial** — USBTMC untested; native descriptors incomplete; Isochronous `deferred`; V4/V5 **blocked** |
| `REQ-USB-007` | `src/providers/usb/usb_provider.cpp` (no driver detach/rebind code) | Code inspection | **Policy** | **Implemented** (no host driver rebind code present) |
| `REQ-SER-001` | `src/providers/serial/serial_provider.cpp` | `test_core_serial_tcp` (V1), `verify_linux_v3.sh` (Linux PTY V3) | **V3 (Linux PTY)** / **V1 (Win)** | **Verified (Linux V3 PTY, V1 sim)**; POSIX setting errors & Win UMDF V3 **blocked/partial** |
| `REQ-SER-002` | `src/providers/serial/serial_provider.cpp` | `test_core_serial_tcp` (simulated floating-CTS timeout) | **V1 (simulated)** | **Partial / Simulated-only** — native serial drain uses unbounded OS flush |
| `REQ-SER-003` | `src/core/connection_policy.cpp`, `src/providers/serial/serial_provider.cpp` | `test_core_serial_tcp` (simulated wrong-baud sweep) | **V1 (simulated)** | **Verified (V1 simulated)**; native hardware V5 **blocked** |
| `REQ-SER-004` | `src/core/connection_policy.cpp` | `test_core_serial_tcp` (send-only `unverified` outcome) | **V1 (simulated)** | **Verified (V1 simulated)** |
| `REQ-SER-005` | `src/providers/serial/serial_provider.cpp`, `src/core/connection_policy.cpp` | `test_core_serial_tcp` (policy sweep-skip flag) | **V1 (simulated)** | **Partial / Simulated-only**; BT-COM slow-open untested natively |
| `REQ-SER-006` | `src/providers/serial/serial_provider.cpp`, `src/core/capabilities.cpp` | `test_core_serial_tcp` (sort ordering only) | **V1 (unit)** | **Implemented but unverified natively** |
| `REQ-SER-007` | `src/providers/serial/serial_provider.cpp` | `test_core_serial_tcp` (V1 options), `verify_linux_v3.sh` (Linux PTY) | **V1 / V3 (Linux PTY)** | **Partial** — modem-line/BREAK management API incomplete; hardware RS-485 V5 **blocked** |
| `REQ-SER-008` | `src/providers/serial/serial_provider.cpp` | `test_core_serial_tcp` (generic busy code) | **V1** | **Partial** — live OS PID/service holder lookup not yet wired |
| `REQ-PAR-001` | `src/providers/parallel/parallel_provider.cpp` | `test_parallel_scenarios` (`IWriteOnlySink` + simulated stuck-BUSY) | **V1 (simulated)** | **Verified (V1 simulated)**; OS LPT/ppdev V4/V5 **blocked** |
| `REQ-PAR-002` | `src/providers/parallel/parallel_provider.cpp` | `test_parallel_scenarios` (simulated status strings only) | **V1 (simulated)** | **Partial / Stub** — IEEE 1284 reverse modes (Nibble/Byte/ECP/EPP) exist as strings only and are untested; native status lines not read from OS |
| `REQ-PAR-003` | `src/providers/parallel/parallel_provider.cpp` | Code inspection (zero raw port I/O) | **Policy** | **Partial** — no raw port I/O; USB-to-parallel parent detection unimplemented |
| `REQ-NET-001` | `src/providers/ethernet/ethernet_provider.cpp`, `src/sim/tcp_server.cpp` | `test_core_serial_tcp` (V1/loopback), `test_tcp_oracle.py` (V2), `verify_linux_v3.sh` (Linux V3 veth) | **V3 (Linux veth)** / **V2 (Win loopback)** | **Verified (V2/V3 TCP)** — POSIX `SIGPIPE` hardening & full TCP server/UDP multicast tracked in conformance work |
| `REQ-NET-002` | `src/protocols/protocols.cpp`, `include/pl/protocols.hpp` | `test_protocols` (in-process protocol unit tests) | **V1 (unit)** | **Partial** — LPD/FTP/TFTP/Telnet/HTTP/SNMP codecs unit-tested in-process; SNMP write-community enforcement tracked for hardening |
| `REQ-NET-003` | `src/providers/ethernet/ethernet_provider.cpp` | `test_core_serial_tcp` (IPv4 loopback) | **V2 (IPv4 loopback)** | **Partial** — IPv6 zone IDs & UDP multicast/broadcast incomplete |
| `REQ-NET-004` | `src/protocols/protocols.cpp` | `test_protocols` (bounded opt-in probe unit test) | **V1 (unit)** | **Partial** — provider discovery is simulator-only; native ARP path unverified |
| `REQ-NET-005` | `src/protocols/protocols_tier2.cpp` | `test_tier2_extensions` (policy-only guard check) | **V1 (policy stub)** | **Stub / Partial** — TLS policy descriptor only; live Schannel/OpenSSL handshake not yet implemented |
| `REQ-NET-006` | `PeripheralLink-Virtualization/linux/network/pl_net_virt.sh`, `scripts/verify_linux_v3.sh`, `qemu/pl_qemu_orchestrator.cpp` | `verify_linux_v3.sh` (Linux V3), `test_virt_serial_net` (unit), `test_virt_qemu_qmp` (mock QMP) | **V3 (Linux netns)** | **Partial** — Linux `netns`/`veth` verified; Windows NetAdapterCx not yet WDK-buildable (`blocked`) |
| `REQ-BT-001` | `src/providers/bluetooth/bluetooth_provider.cpp` | `test_bluetooth_wifi` (simulated) | **V1 (simulated)** | **Simulated-only** — native OS Bluetooth open returns `NOT_FOUND`; Linux `hci_vhci` V4 **blocked** |
| `REQ-BT-002` | `src/providers/bluetooth/bluetooth_provider.cpp` | `test_bluetooth_wifi` (simulated SPP only; L2CAP/SDP untested) | **V1 (simulated)** | **Partial / Simulated-only** — native BT unimplemented; L2CAP & SDP untested |
| `REQ-BT-003` | `src/providers/bluetooth/bluetooth_provider.cpp`, `include/pl/capabilities.hpp` | `test_bluetooth_wifi` (simulated `IGattAttribute`, no fake stream) | **V1 (simulated)** | **Partial / Simulated-only** — native WinRT/BlueZ GATT unimplemented |
| `REQ-BT-004` | `src/protocols/ble_wifi_provisioning.cpp`, `include/pl/ble_provisioning.hpp` | `test_bluetooth_wifi`, `PeripheralLinkJavaTest` | **V1 (simulated)** | **Verified (V1 simulated codec & flow)**; V4/V5 **blocked** |
| `REQ-WIFI-001` | `src/providers/wifi/wifi_provider.cpp` | `test_bluetooth_wifi` (simulated) | **V1 (simulated)** | **Partial / Simulated-only** — native `wlanapi` enumerates adapters only; native scan/connect tracked for conformance fix; Linux `hwsim` V4 **blocked** |
| `REQ-WIFI-002` | `src/providers/wifi/wifi_provider.cpp`, `src/providers/ethernet/ethernet_provider.cpp` | `test_bluetooth_wifi` | **V1 (simulated)** | **Verified (V1 simulated)** |
| `REQ-SES-001` | `src/core/session.cpp` | `test_core_serial_tcp` (256-byte write transparency tested; inbound line-ending normalization open) | **V1 / V2** | **Partial** — write path 8-bit transparent; inbound raw preservation tracked in conformance work |
| `REQ-SES-002` | `src/core/session.cpp` | `test_core_serial_tcp` (idle-gap collection; `first_byte_timeout_ms` / `NoReply` open) | **V1** | **Partial** — hard-cap & silent-peer `NoReply` tracked in conformance work |
| `REQ-SES-003` | `src/core/session.cpp` | `test_core_serial_tcp` (echo stripping, unsolicited callback outside lock) | **V1** | **Verified (V1 simulated)** |
| `REQ-SES-004` | `src/core/session.cpp`, `src/sim/reference_printer.cpp` | `test_core_serial_tcp` (paced 1 KB chunk download; reboot reconnect supplied by test callback) | **V1** | **Partial** — internal topology-based `continuity_history` not yet implemented |
| `REQ-SES-005` | `src/core/session.cpp` | `test_core_serial_tcp` (control-char rejection; liveness on silent device open) | **V1** | **Deviates (open critical defect)** — liveness probe returns OK on silent device (tracked in Phase 4) |
| `REQ-POL-001` | `src/core/connection_policy.cpp` | `test_core_serial_tcp` (caller-first, sweep, send-only unverified) | **V1** | **Partial** — jitter & permanent-error classification tracked in conformance work |
| `REQ-POL-002` | `src/core/connection_policy.cpp`, `src/core/session.cpp` | `test_core_serial_tcp` (delivery-indeterminate flag on post-transmit failure) | **V1** | **Verified (V1 simulated)** |

---

## 2. Architecture, Extension, Simulation, Tooling & Security Requirements

| Requirement | Implementation Files | Actual Automated Tests | Highest Achieved Fidelity | Honest Status / Blockers |
|---|---|---|---|---|
| `REQ-ARCH-001` | `include/pl/capabilities.hpp`, `src/core/capabilities.cpp`, `src/core/registry.cpp` | `test_usb`, `test_bluetooth_wifi` | **V1** | **Partial** — empty `instance_caps_` default-allow leak on Ethernet tracked for fix |
| `REQ-ARCH-002` | `include/pl/extension_abi.h`, `src/core/registry.cpp` | `test_core_serial_tcp`, `test_tier2_extensions` | **V1** | **Verified (V1)** |
| `REQ-ARCH-003` | `include/pl/extension_abi.h`, `src/core/registry.cpp`, `src/providers/*` | All CTest suites, Linux `dlopen`, Windows `LoadLibrary` | **V1 / V2** | **Verified (V1/V2)** |
| `REQ-ARCH-004` | `src/cli/main.cpp`, `src/studio/main.cpp`, `bindings/java/*` | `pl-cli --plugin`, `PeripheralLinkJavaTest` | **V1 / V2** | **Partial** — `pl-cli` & Java JNI verified dynamically; Studio renders startup schema view |
| `REQ-ARCH-005` | `PeripheralLink-Provider-Rfc2217/src/rfc2217_provider.cpp` | Standalone loopback CTest + SDK Conformance Kit (0 core edits) | **V1 / V2 (self-tested)** | **Implemented (self-verified only)** — third-party RFC 2217 server interop untested; POSIX SIGPIPE & Telnet negotiation fixes tracked |
| `REQ-ARCH-006` | `src/core/registry.cpp`, all providers | `test_core_serial_tcp` (envelope validation) | **V1** | **Partial** — `normalize()` / `lpd:` / `usb:` grammar alignment tracked |
| `REQ-ARCH-007` | `schemas/*.schema.json`, `profiles/*.json`, `models/*.json`, `src/core/profile.cpp` | `test_core_serial_tcp` (in-memory profile load) | **V1** | **Deviates (open critical defect)** — shipped JSON profiles/model currently fail Draft 2020-12 schema check (tracked for Phase 4 fix & CTest gate) |
| `REQ-ARCH-008` | `src/core/diagnostics.cpp`, `include/pl/diagnostics.hpp` | `test_core_serial_tcp`, `PeripheralLinkJavaTest` | **V1** | **Verified (V1)** |
| `REQ-SIM-001` | `src/sim/simulator.cpp` | `test_core_serial_tcp` (seeded determinism) | **V1** | **Partial** — basic seeded engine works; script memory cap & full snapshot structure tracked |
| `REQ-SIM-002` | `src/sim/reference_printer.cpp` | `test_core_serial_tcp..test_parallel_scenarios` | **V1** | **Verified (V1 simulated)** |
| `REQ-SIM-003` | `src/sim/simulator.cpp`, `src/providers/*` | `test_core_serial_tcp`, `test_usb`, `test_bluetooth_wifi`, `test_parallel_scenarios` | **V1** | **Partial** — subset of declared fault rules wired |
| `REQ-SIM-004` | `src/core/recorder.cpp` | `test_core_serial_tcp` (JSONL/PCAPNG/btsnoop export unit test) | **V1** | **Partial** — rotation & Wireshark/tshark validation pending |
| `REQ-TOOL-001` | `src/cli/main.cpp` | `pl-cli --json verify/list/discover/send/simulate`, `test_tcp_oracle.py`, `verify_linux_v3.sh` | **V1–V3** | **Partial** — core commands work; `virtual`/`fault`/`record`/`replay` are pre-1.0 stubs returning `not_implemented` |
| `REQ-TOOL-002` | `src/testing/scenario_runner.cpp` | `test_parallel_scenarios` (10 simulated interfaces) | **V1 (simulated)** | **Partial (V1 simulated only)** |
| `REQ-TOOL-003` | `src/studio/main.cpp` | Built on Win x64; read-oriented Win32+GDI+ viewer | **V1 (Windows viewer)** | **Stub / Partial** — Windows-only static/startup viewer; interactive form editing & live console pending |
| `REQ-TOOL-004` | `src/core/c_api.cpp`, `bindings/java/native/pl_jni.c`, `bindings/java/src/io/github/mkduncan/peripherallink/*.java` | `javac --release 8` + `PeripheralLinkJavaTest` on JDK 21 x64 | **V1 / V2** | **Partial** — static `peripherallink` lib only (no standalone shared C ABI DLL yet); device-before-session lifetime guard tracked in Phase 4; 32-bit JVM absent |
| `REQ-TOOL-005` | `src/mcp/main.cpp` | `scripts/test_mcp_server.py` | **V1** | **Partial** — MAC-prefix virtual heuristic, unbounded line read, default-off audit log, and `pl_inject_fault` validation tracked for Phase 4 fix |
| `REQ-VIRT-001` | `PeripheralLink-Contract/` (`v0.1.0`, freestanding C11) | `test_contract` (MSVC x64/x86, Clang ASan+UBSan, Linux GCC freestanding) | **User-mode C11 Verified** | **Partial** — IOCTL `#ifdef CTL_CODE` guard & missing payload codecs tracked in Phase 4; WDK/Kbuild **blocked** |
| `REQ-VIRT-002` | `PeripheralLink-Virtualization/` (`windows/*`, `linux/*`, `qemu/*`) | `test_virt_serial_net`, `test_virt_usb_hid`, `test_virt_qemu_qmp`, `verify_linux_v3.sh`, `pl_*_virt.sh preflight` | **V3 (Linux PTY/veth)** / **Unit (Win cores & mock QMP)** | **Partial / Blocked** — Linux V3 works; Windows WDF drivers **not yet WDK-buildable**, Linux V4 kernel modules & live QEMU **blocked** |
| `REQ-SEC-001` | All 4 repos + `scripts/hygiene_scan.py` | `hygiene_scan.py` (with external `--denylist` and `--check-process-language`), local sanitizer builds | **Recorded in `docs/VERIFICATION.md`** | **Partial / Ongoing** — publication hygiene passes; coverage-guided fuzzing (`-fsanitize=fuzzer-no-link`) and security defects tracked in Phase 4 |
