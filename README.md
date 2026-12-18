# PeripheralLink (`v0.2.0`)

**Pre-1.0 vendor-neutral C++23 hardware connectivity SDK, deterministic multi-interface simulator, CLI, Studio viewer, Java 8 bytecode JNI binding, and policy-gated MCP virtual-lab server** spanning Serial, Ethernet/IP, USB, Parallel (IEEE 1284), Bluetooth (Classic & LE GATT), and Wi-Fi — with **zero vendor-specific knowledge** and **zero third-party runtime dependencies**.

> **Status:** Pre-1.0 engineering preview (`v0.2.0`). **License:** [MIT License](LICENSE) (`SPDX: MIT`, Copyright (c) 2026 Michael Duncan).
> **USB Test Identifiers:** Virtual USB profiles and models use [pid.codes](https://pid.codes/1209/0001/) private test IDs (`VID 0x1209`, `PID 0x0001`–`0x000F`). These are **for private testing only, are not unique, and must not be redistributed on physical hardware**.

---

## What Problem This Solves

Device connectivity stacks often hardcode vendor IDs, force incompatible buses (write-only print queues, BLE GATT attributes, USB control endpoints) behind leaky byte streams, and require physical hardware on every desk just to exercise protocol parsers or fault handling. PeripheralLink separates those concerns with:

- **Orthogonal Capability Interfaces** (`IDevice`, `IStream`, `IDatagram`, `IMessage`, `IWriteOnlySink`, `IUsbEndpoint`, `IGattAttribute`, `IRawFrame`, `IManagement`) queried dynamically by string identifier.
- **Open Extension ABI (`pl/extension_abi.h`, ABI v2; v1 backwards-compatible)** — built-in families and external plugins (demonstrated out of tree by [`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217)) register via `pl_provider_v1_init` with Draft 2020-12 configuration schemas. `PlUsbEndpointVTableV1` is unchanged from `v0.1.2`; cancel-aware USB signatures live in the new `PlUsbEndpointVTableV2` table negotiated via `PL_EXTENSION_ABI_VERSION`.
- **Canonical Freestanding C11 Wire Contract** — consumes [`PeripheralLink-Contract`](https://github.com/mkduncan/PeripheralLink-Contract) (`v0.1.1`, `PLK1` wire major `1`, pinned in `siblings.lock` for release builds) alongside [`PeripheralLink-Virtualization`](https://github.com/mkduncan/PeripheralLink-Virtualization).
- **Hardware-Free Simulation Lab** — seeded discrete-event simulator, fault injection, synthetic Reference Label Printer (`PL-REF-LP1`, invented **PLDL** command language), and multi-interface scenario runner.

---

## Implemented Scope, Platforms & Achieved Fidelity

> **Honest Native vs. Simulated Distinction:** Results strictly distinguish in-process simulation (**V1**), out-of-process OS loopback transports (**V2**), OS-visible virtual devices (**V3**), hardware-controller / VM emulation (**V4**), and physical hardware (**V5**). Every verified claim below is backed by a recorded local or GitHub Actions CI run on a clean committed tree in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

| Interface Family / Surface | Implemented Scope | Platforms Built & Tested | Highest Verified Fidelity | Honest Native vs. Simulated Status |
|---|---|---|---|---|
| **Serial** (`serial:`, `sim-serial:`) | RS-232/422/485 options, baud sweep, flow control, floating-CTS simulation, BT-COM sweep-skip, Linux modem-line control (`get_modem_lines`/`set_modem_lines`/`send_break` via `TIOCMGET`/`TIOCMSET`/`TIOCSBRK`/`TIOCCBRK`) | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` on `windows-2025` CI, Clang ASan+UBSan local), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan & `llvm-cov`), macOS 15 (`arm64` `13.3+` & `x86_64` `11.0+` headless CI) | **V3 (Linux PTY & `pl_vtty`, Windows `pl_vserial` in CI)** / **V1 (macOS)** | Live Linux `/dev/pts/*` V3 with `pl-cli` verified in CI (`main` `50328192311`); Linux `pl_vtty` modem-line/break V3 (`DTR/DSR/DCD`, `RTS/CTS`, `TTY_BREAK` pass on `pl_vtty`, fail on PTY) verified in `PeripheralLink-Virtualization` `v0.2.0` (`50311844882`); Windows `pl_vserial` UMDF `COM3` V3 with `pl-cli.exe` verified on hosted `windows-2025` (`50311844823`) and KVM (`50311844841`); physical hardware (`V5`) unverified |
| **Ethernet / IP** (`tcp:`, `udp:`, `sim-tcp:`, `sim-udp:`) | Raw TCP 9100, LPD, FTP, TFTP, Telnet, HTTP/1.1 chunked, SNMP v1/v2c BER, CLI-only bounded active IPv4 TCP probe (`pl-cli discover --probe <cidr>`), Tier 2 codecs (SNMPv3, mDNS, IPP, SSDP, LLDP, TLS policy-only) | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan, 60s push & 10m scheduled `libFuzzer`, `llvm-cov`), macOS 15 (`arm64` & `x86_64` CI) | **V3 (Linux netns/veth in CI)** / **V2 (Win/Linux/macOS loopback TCP)** | Out-of-process Python V2 TCP oracle + `cli_active_probe` loopback test on Windows/Linux/macOS + Linux two-namespace `veth` with `pl-cli` verified in CI (`docs/VERIFICATION.md`, `main` run `50328192311`); active probing excluded from `pl-mcp-server` so agents cannot scan networks; TLS is policy-only |
| **USB** (`usb:`, `printqueue:`, `sim-usb:`) | Native Linux `usbfs` (`/dev/bus/usb` via direct `ioctl`s, zero new dependencies: sysfs enumeration, descriptor parsing, configuration, opt-in kernel-driver detach, interface claim/release, EP0 control, bulk & interrupt transfers with timeouts and `std::stop_token` cancellation, clear-halt, printer `SOFT_RESET` STALL handling); simulated Printer Class `0x07/0x01/0x02`, `printqueue` write-only sink, multi-binding dedup, CDC/HID/Vendor/Composite/MSC | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan & `llvm-cov`, **Linux `6.12.122` KVM KASAN+UBSAN+lockdep guest**), macOS 15 (`arm64` & `x86_64` CI) | **V4 (Linux `usbfs` & Windows WinUSB on `pl_vusb` in CI)** / **V1 (macOS simulated)** | On Linux, `usb:` / `usb:usbfs:/dev/bus/usb/...` runs natively over `usbfs` and is verified byte-for-byte in `main` CI run `50328192311` (`4646cd1`, kernel `6.12.122` KASAN+UBSAN+lockdep KVM guest, `docs/evidence/usbfs-v4-kvm-summary.json`, `0` failures) against ConfigFS `sslb` (`0x1209:0x0006`: `pattern=0`, `pattern=1` 4096 B IN/OUT, loopback 1..4096 B + ZLP, timeout, `std::stop_token` URB cancellation), `printer` (`0x1209:0x0001`: `REQ-USB-007` busy without `?detach=1`, `GET_DEVICE_ID`, `GET_PORT_STATUS`, bulk OUT/IN vs `/dev/g_printer0`, `pl-cli --json send`), and `acm` (`0x1209:0x0002`: CDC line coding/control line state + bulk OUT/IN vs `/dev/ttyGS0`). Native Linux devices report `V4` only when backed by `dummy_hcd`, and `unverified` otherwise. On Windows, dynamic `winusb.dll` (`usb:winusb:1209:0004?guid=...`, SetupAPI enumeration, EP0 control, overlapped bulk read/write with timeouts and `WinUsb_AbortPipe` cancellation) is verified byte-for-byte (`1..4096` B + ZLP, timeout, cancel) against `pl_vusb` in `PeripheralLink-Virtualization` `v0.2.0` (`0389b87`) on hosted `windows-2025` (`50311844823`) and Server 2025 Eval KVM (`50311844841`); Windows devices report `V4` strictly for `pl_vusb` (`0x1209:0x0004` under `ROOT\PERIPHERALLINK_VUSBCONTROLLER\`), and `unverified` otherwise. macOS IOKit is unimplemented and USBTMC has no automated test. |
| **Parallel** (`parallel:`, `sim-parallel:`) | Forward `IWriteOnlySink` & stuck-BUSY simulation; IEEE 1284 reverse modes declared as strings only | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan & `llvm-cov`), macOS 15 (`arm64` & `x86_64` CI) | **V1 (simulated)** | Never uses raw port I/O; IEEE 1284 reverse modes unverified; OS LPT/`ppdev` V4/V5 **blocked** |
| **Bluetooth** (`bt:`, `ble:`) | Native Linux Classic RFCOMM (`BTPROTO_RFCOMM`) and L2CAP (`BTPROTO_L2CAP`) sockets over `AF_BLUETOOTH` with `HCIGETDEVINFO` adapter discovery, non-blocking connect/read timeouts, and `std::stop_token` cancellation (zero external dependencies); simulated Classic RFCOMM/SPP and BLE `IGattAttribute` + BLE Wi-Fi Provisioning Service (`14387800-130c-49e7-b877-2881c89cb258`) Protobuf-over-GATT codec, stale-bond check, JustWorks warning | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan, `libFuzzer`, `llvm-cov`, **Linux `6.12.122` KVM KASAN+UBSAN+lockdep guest**), macOS 15 (`arm64` & `x86_64` CI) | **V4 (Linux RFCOMM/L2CAP in KVM CI)** / **V1 (Win/macOS & BLE simulated)** | On Linux, native Classic RFCOMM and L2CAP sockets over `AF_BLUETOOTH` pass byte-for-byte in `main` CI run `50328192311` (`4646cd1`, kernel `6.12.122` KASAN+UBSAN+lockdep KVM guest, `docs/evidence/bt-wifi-v4-kvm-summary.json`, `0` failures) against two `hci_vhci` + `btvirt` controllers (3 cycles: `discover=1`, `rfcomm=1`, `timeout_cancel=1`, `l2cap=1`, `0` dmesg warnings). Controllers report `V4` only for `hci_vhci`, and `unverified` otherwise. Native BLE GATT, SDP, and Windows/macOS Bluetooth remain simulated (**V1**); native open returns `NOT_FOUND` on Windows/macOS |
| **Wi-Fi** (`wifi:`) | Native Linux `nl80211` over `AF_NETLINK` Generic Netlink (zero external dependencies: adapter discovery, interface status, active/cached scan; association refused by design); native Windows `wlanapi.dll` dynamic adapter enumeration only; simulated read-only adapter/scan/explicit-association model | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan & `llvm-cov`, **Linux `6.12.122` KVM KASAN+UBSAN+lockdep guest**), macOS 15 (`arm64` & `x86_64` CI) | **V4 (Linux `nl80211` read-only discovery/status/scan in KVM CI)** / **V1 (Win/macOS simulated)** | On Linux, native `nl80211` adapter discovery, status, live scan (receiving `PL-Hwsim-TestNet` from `hostapd` over `mac80211_hwsim`), and explicit-association refusal pass in `main` CI run `50328192311` (`4646cd1`, kernel `6.12.122` KASAN+UBSAN+lockdep KVM guest, `docs/evidence/bt-wifi-v4-kvm-summary.json`, `0` failures, `0` dmesg warnings); **native Wi-Fi association is refused by design and no data passes**. Interfaces report `V4` only for `mac80211_hwsim`, and `unverified` otherwise. Native Windows `wlanapi` lists adapters only (`unverified`); macOS CoreWLAN remains unimplemented |
| **Out-of-Tree RFC 2217** (`rfc2217:`, `sim-rfc2217:`) | Sibling DLL/SO/DYLIB ([`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217)) loaded via `pl_provider_v1_init` | Win (`windows-2025` MSVC x64/x86 Modern & Win7-targeted `6.01` CI, local Clang ASan+UBSan), Linux (GCC `.so` + Clang 19 ASan+fatal UBSan & `libFuzzer`), macOS 15 (`.dylib` CI), OpenJDK 21 x64 | **V3 (Linux `ser2net 4.6.0` PTY interop in CI)** / **V2 (loopback TCP)** | Zero core SDK edits; verified against upstream third-party `ser2net 4.6.0` over a Linux kernel PTY in CI (`PeripheralLink-Provider-Rfc2217/docs/VERIFICATION.md`) |
| **Tools & Java Binding** | `pl-cli` (`--json`, incl. bounded `discover --probe <cidr>`), Win32+GDI+ `pl-studio` (screenshot-captured on `windows-2025` CI), Java 8 bytecode JNI (`--release 8`, run on OpenJDK 17 & 21 x64 only), `pl-mcp-server` (no active scan tool) | Win `x64`/`x86` (CLI/Studio/MCP; 64-bit OpenJDK 17 CI & OpenJDK 21 local JNI), Linux `x86_64` (`ci.yml` + `fuzz.yml` + `llvm-cov-19` report) & macOS 15 `arm64`/`x86_64` (CLI/SDK headless) | **V1 / V2** | CLI `discover --probe` is operator-only (not exposed in `pl-mcp-server`); `virtual`/`fault`/`record`/`replay` remain stubs; Studio is a read-only startup viewer |

See [`inventory/interface-inventory.csv`](inventory/interface-inventory.csv), [`inventory/interface-inventory.json`](inventory/interface-inventory.json), [`verification/traceability-matrix.md`](verification/traceability-matrix.md), and [`docs/VERIFICATION.md`](docs/VERIFICATION.md) for the complete item-by-item breakdown.

---

## Quickstart: Build & Hardware-Free Demo (Zero Drivers, Standard User)

### Windows (MSVC x64 + Ninja + CMake 3.24+)
```powershell
cmake -S . -B build/msvc-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DPL_BUILD_GUI=ON -DPL_BUILD_MCP=ON -DPL_BUILD_JAVA=ON
cmake --build build/msvc-x64 -j 4
ctest --test-dir build/msvc-x64 --output-on-failure

# Hardware-free simulated CLI demo & bounded active probe
.\build\msvc-x64\pl-cli.exe --json verify
.\build\msvc-x64\pl-cli.exe --json send sim-tcp:192.0.2.10:9100 "@ID?"
.\build\msvc-x64\pl-cli.exe --json discover --probe 127.0.0.1/32 --probe-port 9100 --probe-max-hosts 1 --probe-timeout 200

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

All executed local and GitHub Actions CI test suites, fatal-UBSan runs, 60 s push / 10 m scheduled libFuzzer campaigns, Linux Clang `llvm-cov` coverage reports, `pl-studio` capture runs, Java JNI tests, MCP security E2E tests, Python V2 TCP oracle runs, Linux V3 runs, and full-history hygiene scans are recorded on clean committed trees in **[`docs/VERIFICATION.md`](docs/VERIFICATION.md)**.

---

## Unsupported, Pre-1.0 Limitations & Blocked Items

- **Physical Hardware (`V5`):** Not tested; host peripherals are never written to without explicit opt-in.
- **CLI-Only Active Probing:** `pl-cli discover --probe <cidr>` is restricted to loopback (`127.0.0.0/8`), RFC 5737 test ranges, and RFC 1918 private subnets (`/24`–`/32`, `<= 254` hosts), and is intentionally **not exposed** in `pl-mcp-server` so autonomous agents cannot scan networks.
- **Native OS Transports:** Automated CI verifies simulated (`V1`), loopback TCP (`V2`), Linux PTY/two-namespace `veth` (`V3`), and in `main` run `50328192311` (`4646cd1`, KVM `6.12.122` KASAN+UBSAN+lockdep): **native Linux `usbfs` USB (`V4`)**, **native Linux `AF_BLUETOOTH` RFCOMM/L2CAP (`V4`)**, and **native Linux `nl80211` Wi-Fi read-only discovery/status/scan (`V4`; association refused by design)**, plus in `PeripheralLink-Virtualization` `v0.2.0` (`0389b87`): **native Windows WinUSB on `pl_vusb` (`V4`, `50311844823` / `50311844841`)**, **Windows `pl_vserial` (`V3`)**, and **Linux `pl_vtty` modem-line/break (`V3`, `50311844882`)**. Native Windows USBPRINT, native macOS IOKit USB, native BLE GATT/SDP and Windows/macOS Bluetooth, native Wi-Fi association (and Windows/macOS Wi-Fi scan/connect), physical parallel port I/O, and live TLS sockets remain incomplete or unverified.
- **Windows WDF Drivers (`PeripheralLink-Virtualization`):** All 4 MSBuild `.vcxproj` driver projects (`pl_vhid.sys`, `pl_vnet.sys`, `pl_vusb.sys` KMDF `1.33`; `pl_vserial.dll` UMDF `2.33`) build (`/W4 /WX`, NuGet WDK `10.0.26100.6584`) with `0` `/analyze` warnings, `InfVerif /v /u` + `Inf2Cat` + throwaway-certificate verification, and `0` CodeQL (`mustfix`/`recommended`) findings in `windows-driver-rig.yml` (`50311844823` on `v0.2.0` `0389b87`). In `windows-guest-rig.yml` (`50311844841` on `v0.2.0` `0389b87`, Server 2025 Eval KVM), `pl_vhid.sys` (**V3**), `pl_vnet.sys` (**V3**), and `pl_vusb.sys` (**V4**) were test-signed with a throwaway certificate and loaded in a disposable VM under Driver Verifier (`0x001209bb`, `0` bugchecks), and `pl_vserial.dll` (**V3**, UMDF user-mode `COM3` + pinned-SDK `pl-cli.exe` parity) was test-signed with a throwaway certificate and loaded in a disposable VM with the framework verifier enabled on both `50311844823` and `50311844841`. Release archives ship **unsigned** binaries only.
- **Linux Guest KVM Subsystems & Live QEMU (`PeripheralLink-Virtualization`):** `linux-guest-rig.yml` (`50311844882` on `v0.2.0` `0389b87`) boots KVM guests exercising mainline subsystems (`dummy_hcd` ConfigFS `printer`/`acm`/`hid` V4, `/dev/uhid` V3, `mac80211_hwsim` WPA2 + UDP V4, `hci_vhci` V3). In `PeripheralLink` `ci.yml` (`linux-v4-usbfs-kvm`, `main` `50328192311`), the SDK's own Linux `usbfs` USB, `AF_BLUETOOTH` RFCOMM/L2CAP, and `nl80211` Wi-Fi read-only backends are verified at **V4**; `pl_vtty` and live QEMU orchestrator runs are tracked in `PeripheralLink-Virtualization`.
- **CLI & Studio Pre-1.0 Scope:** `pl-cli` subcommands `virtual`, `fault`, `record`, and `replay` currently return `not_implemented` (stubs); `pl-studio.exe` is a Windows-only read-only startup viewer (screenshots captured live in `windows-2025` CI as a 14-day artifact).
- **Windows 7 Target Builds:** `win7-x64-legacy` and `win7-x86-legacy` are built targeting Windows 7 (PE subsystem `6.01`, static `/MT`, `_WIN32_WINNT=0x0601`) and have **never run on Windows 7**.
- **macOS Hardware Bindings & macOS 10.15:** Headless SDK/CLI (`9/9` CTest + Python V2 TCP oracle) is verified in CI on `macos-15` (`arm64`, `13.3+`) and `macos-15-intel` (`x86_64`, `11.0+`). macOS CoreBluetooth/IOKit/CoreWLAN hardware bindings remain **blocked**, and macOS `10.15` Catalina is unsupported under Xcode 16.4 SDK (`std::stop_token` requires macOS `11.0+`).
- **Remaining Unrun / Blocked Presets & Checks:** Windows `ARM64` (not configured in presets or CI), Linux `i686`/`armhf`/`aarch64` cross-presets, Windows Vista/XP legacy toolchains (`v141_xp`/MinGW-w64), live Windows 7 execution, 32-bit `x86` JVM & Java 8 JRE runtime execution (JNI compiled with `javac --release 8` and run on OpenJDK 17 CI & OpenJDK 21 local x64 only), and TSan have not been executed or remain blocked.
- **Tier 3 Extended Protocols (Modbus, MQTT, CoAP, WebSockets, Generic Receipt/POS Command Language, SCPI, Lab DHCP) & USB Isochronous / BT HOGP:** Explicitly `deferred`.

---

## Documentation & Authorship

- **Verification Ledger:** [`docs/VERIFICATION.md`](docs/VERIFICATION.md) and [`verification/internal-review.md`](verification/internal-review.md)
- **Normative Specifications:** [`docs/specs/`](docs/specs/)
- **Guides:** [`writing-device-profile.md`](docs/guides/writing-device-profile.md), [`adding-transport-provider.md`](docs/guides/adding-transport-provider.md), [`testing-and-troubleshooting.md`](docs/guides/testing-and-troubleshooting.md), [`compatibility-and-legacy-builds.md`](docs/guides/compatibility-and-legacy-builds.md)
- **Engineering Case Study:** [`docs/portfolio/case-study.md`](docs/portfolio/case-study.md)
- **Authorship Disclosure:** Designed and directed by Michael Duncan (`mkduncan`) with substantial AI engineering assistance for specification drafting, C/C++/Java/Python implementation, internal code review, and test tooling. All verification results are restricted strictly to reproducible local and GitHub Actions CI runs recorded in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).
