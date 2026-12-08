# PeripheralLink (`v0.1.0`)

**Pre-1.0 vendor-neutral C++23 hardware connectivity SDK, deterministic multi-interface simulator, CLI, Studio viewer, Java 8+ JNI binding, and policy-gated MCP virtual-lab server** spanning Serial, Ethernet/IP, USB, Parallel (IEEE 1284), Bluetooth (Classic & LE GATT), and Wi-Fi — with **zero vendor-specific knowledge** and **zero third-party runtime dependencies**.

> **Status:** Pre-1.0 engineering preview (`v0.1.0`). **License:** [MIT License](LICENSE) (`SPDX: MIT`, Copyright (c) 2026 Michael Duncan).
> **USB Test Identifiers:** Virtual USB profiles and models use [pid.codes](https://pid.codes/1209/0001/) private test IDs (`VID 0x1209`, `PID 0x0001`–`0x000F`). These are **for private testing only, are not unique, and must not be redistributed on physical hardware**.

---

## What Problem This Solves

Device connectivity stacks often hardcode vendor IDs, force incompatible buses (write-only print queues, BLE GATT attributes, USB control endpoints) behind leaky byte streams, and require physical hardware on every desk just to exercise protocol parsers or fault handling. PeripheralLink separates those concerns with:

- **Orthogonal Capability Interfaces** (`IDevice`, `IStream`, `IDatagram`, `IMessage`, `IWriteOnlySink`, `IUsbEndpoint`, `IGattAttribute`, `IRawFrame`, `IManagement`) queried dynamically by string identifier.
- **Open Extension ABI (`pl/extension_abi.h`, ABI v1)** — built-in families and external plugins (demonstrated out of tree by [`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217)) register via `pl_provider_v1_init` with Draft 2020-12 configuration schemas.
- **Canonical Freestanding C11 Wire Contract** — consumes [`PeripheralLink-Contract`](https://github.com/mkduncan/PeripheralLink-Contract) (`v0.1.0`, `PLK1` wire major `1`) alongside [`PeripheralLink-Virtualization`](https://github.com/mkduncan/PeripheralLink-Virtualization).
- **Hardware-Free Simulation Lab** — seeded discrete-event simulator, fault injection, synthetic Reference Label Printer (`PL-REF-LP1`, invented **PLDL** command language), and multi-interface scenario runner.

---

## Implemented Scope, Platforms & Achieved Fidelity

> **Honest Native vs. Simulated Distinction:** Results strictly distinguish in-process simulation (**V1**), out-of-process OS loopback transports (**V2**), OS-visible virtual devices (**V3**), hardware-controller / VM emulation (**V4**), and physical hardware (**V5**). Every verified claim below is backed by a recorded local run on a clean committed tree in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

| Interface Family / Surface | Implemented Scope | Platforms Built & Tested | Highest Verified Fidelity | Honest Native vs. Simulated Status |
|---|---|---|---|---|
| **Serial** (`serial:`, `sim-serial:`) | RS-232/422/485 options, baud sweep, flow control, floating-CTS simulation, BT-COM sweep-skip | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2) | **V3 (Linux PTY)** / **V1 (Win)** | Live Linux `/dev/pts/*` V3 tested (`stty` + Python `termios` + `pl-cli`); Windows native COM I/O unverified on hardware (`V5` blocked); Win UMDF V3 **blocked** (WDK not built) |
| **Ethernet / IP** (`tcp:`, `udp:`, `sim-tcp:`, `sim-udp:`) | Raw TCP 9100, LPD, FTP, TFTP, Telnet, HTTP/1.1 chunked, SNMP v1/v2c BER, bounded opt-in discovery, Tier 2 codecs (SNMPv3, mDNS, IPP, SSDP, LLDP, TLS policy-only) | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2) | **V3 (Linux netns/veth)** / **V2 (Win loopback TCP)** | Out-of-process Python V2 TCP oracle + Linux two-namespace `veth` V3; TLS is policy-only (no live TLS socket handshake yet) |
| **USB** (`usb:`, `printqueue:`, `sim-usb:`) | Simulated Printer Class `0x07/0x01/0x02`, `printqueue` write-only sink, multi-binding dedup, `GET_DEVICE_ID`/`GET_PORT_STATUS`/`SOFT_RESET` STALL handling, CDC/HID/Vendor/Composite/MSC | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2) | **V1 (simulated)** | Native WinUSB/USBPRINT discovery and control transfers are incomplete/unverified; USBTMC has no automated test; V4 UdeCx/`dummy_hcd` **blocked** |
| **Parallel** (`parallel:`, `sim-parallel:`) | Forward `IWriteOnlySink` & stuck-BUSY simulation; IEEE 1284 reverse modes declared as strings only | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2) | **V1 (simulated)** | Never uses raw port I/O; IEEE 1284 reverse modes unverified; OS LPT/`ppdev` V4/V5 **blocked** |
| **Bluetooth** (`bt:`, `ble:`) | Simulated Classic RFCOMM/SPP and BLE `IGattAttribute` + BLE Wi-Fi Provisioning Service (`14387800-130c-49e7-b877-2881c89cb258`) Protobuf-over-GATT codec, stale-bond check, JustWorks warning | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2) | **V1 (simulated)** | **Simulated only:** native OS Bluetooth open is not implemented (`NOT_FOUND`); L2CAP/SDP untested; Linux `hci_vhci` V4 **blocked** |
| **Wi-Fi** (`wifi:`) | Simulated read-only adapter/scan/explicit-association model; native Windows `wlanapi.dll` dynamic adapter enumeration only | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2) | **V1 (simulated)** | Native Windows `wlanapi` lists adapters only (native scan/connect unimplemented); Linux `mac80211_hwsim` V4 **blocked** |
| **Out-of-Tree RFC 2217** (`rfc2217:`, `sim-rfc2217:`) | Sibling DLL/SO ([`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217)) loaded via `pl_provider_v1_init` | Win (MSVC x64, Clang ASan+UBSan), Linux (GCC 15.2 `.so`), JDK 21 x64 | **V2 (self-tested loopback TCP)** | Zero core SDK edits; **self-tested only** (not yet tested against third-party RFC 2217 servers such as `ser2net`) |
| **Tools & Java Binding** | `pl-cli` (`--json`), Win32+GDI+ `pl-studio` viewer, Java 8+ JNI (`io.github.mkduncan.peripherallink`), `pl-mcp-server` | Win x64 (CLI/Studio/MCP/JNI), Linux x86_64 GCC (CLI/SDK) | **V1 / V2** | See honest tool limitations below (CLI stub subcommands, Studio read-only viewer) |

See [`inventory/interface-inventory.csv`](inventory/interface-inventory.csv), [`inventory/interface-inventory.json`](inventory/interface-inventory.json), [`verification/traceability-matrix.md`](verification/traceability-matrix.md), and [`docs/VERIFICATION.md`](docs/VERIFICATION.md) for the complete item-by-item breakdown.

---

## Quickstart: Build & Hardware-Free Demo (Zero Drivers, Standard User)

### Windows (MSVC x64 + Ninja + CMake 3.24+)
```powershell
cmake -S . -B build/msvc-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DPL_BUILD_GUI=ON -DPL_BUILD_MCP=ON -DPL_BUILD_JAVA=ON
cmake --build build/msvc-x64 -j 4
ctest --test-dir build/msvc-x64 --output-on-failure

# Hardware-free simulated CLI demo
.\build\msvc-x64\pl-cli.exe --json verify
.\build\msvc-x64\pl-cli.exe --json send sim-tcp:192.0.2.10:9100 "@ID?"

# Dynamically load out-of-tree RFC 2217 provider (requires sibling repo built)
.\build\msvc-x64\pl-cli.exe --plugin ..\PeripheralLink-Provider-Rfc2217\build\msvc-x64\pl_provider_rfc2217.dll --json send "sim-rfc2217:192.0.2.10:2217@115200,8N1,none" "@ID?"
```

### Linux (GCC 15+ / Clang, Standard User)
```bash
# Build and run Contract + RFC 2217 .so + SDK tests + Virtualization driver-core/mock-QMP tests
sh scripts/verify_linux_full.sh

# Live Linux V3 PTY (/dev/pts/*) + two-namespace veth verification (in sibling repo)
sh ../PeripheralLink-Virtualization/scripts/verify_linux_v3.sh
```

---

## Verification & Reproduction

All executed local test suites, sanitizer runs, Java JNI tests, MCP security E2E tests, Python V2 TCP oracle runs, Linux V3 runs, and full-history hygiene scans are recorded on clean committed trees in **[`docs/VERIFICATION.md`](docs/VERIFICATION.md)** with exact commands, commit SHAs, toolchains, machine specs, dates, durations, pass/fail counts, and achieved fidelity.

---

## Unsupported, Pre-1.0 Limitations & Blocked Items

- **Physical Hardware (`V5`):** Not tested; host peripherals are never written to without explicit opt-in.
- **Native OS Transports:** Automated verification currently exercises simulated (`V1`), loopback TCP (`V2`), and Linux PTY/veth (`V3`) paths. Native Windows WinUSB/USBPRINT discovery & control transfers, native Bluetooth (Winsock RFCOMM / WinRT GATT / BlueZ), native Wi-Fi scan/connect, physical parallel port I/O, and live TLS sockets are incomplete or unverified.
- **Windows WDF Drivers (`PeripheralLink-Virtualization`):** Not yet buildable under WDK; WDK compilation, `InfVerif`, test-signing, and Driver Verifier remain **blocked** pending a disposable Windows WDK VM.
- **Linux V4 Kernel Modules & Live QEMU (`PeripheralLink-Virtualization`):** `dummy_hcd`, `hci_vhci`, `mac80211_hwsim`, and live QEMU guest execution remain **blocked** pending a dedicated Linux/QEMU VM.
- **CLI & Studio Pre-1.0 Scope:** `pl-cli` subcommands `virtual`, `fault`, `record`, and `replay` currently return `not_implemented` (stubs); `pl-studio.exe` is a Windows-only read-oriented visual viewer over startup SDK queries rather than a full interactive form editor.
- **macOS:** Untested / **blocked** (no macOS host available).
- **32-Bit Windows (`x86`), Legacy OS Presets, ARM64, Coverage/Fuzz Campaigns & Cloud CI:** Additional CMake presets (`x86`, Windows 7/Vista/XP legacy, Linux static/cross, `libFuzzer`, `llvm-cov`) and `.github/workflows/` files exist in the repository, but **GitHub Actions CI has never run**; those configurations have not been executed or recorded in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).
- **Tier 3 Extended Protocols (Modbus, MQTT, CoAP, WebSockets, Generic Receipt/POS Command Language, SCPI, Lab DHCP) & USB Isochronous / BT HOGP:** Explicitly `deferred`.

---

## Documentation & Authorship

- **Verification Ledger:** [`docs/VERIFICATION.md`](docs/VERIFICATION.md) and [`verification/internal-review.md`](verification/internal-review.md)
- **Normative Specifications:** [`docs/specs/`](docs/specs/)
- **Guides:** [`writing-device-profile.md`](docs/guides/writing-device-profile.md), [`adding-transport-provider.md`](docs/guides/adding-transport-provider.md), [`testing-and-troubleshooting.md`](docs/guides/testing-and-troubleshooting.md), [`compatibility-and-legacy-builds.md`](docs/guides/compatibility-and-legacy-builds.md)
- **Engineering Case Study:** [`docs/portfolio/case-study.md`](docs/portfolio/case-study.md)
- **Authorship Disclosure:** Designed and directed by Michael Duncan (`mkduncan`) with substantial AI engineering assistance for specification drafting, C/C++/Java/Python implementation, internal code review, and local test tooling. All verification results are restricted strictly to reproducible local runs recorded in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).
