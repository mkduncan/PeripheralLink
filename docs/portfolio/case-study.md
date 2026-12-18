# PeripheralLink — Engineering Case Study & Architecture Overview (`v0.2.0`)

## 1. Repository Overview (4-Repository Architecture)

1. **[`PeripheralLink`](https://github.com/mkduncan/PeripheralLink) (Connectivity SDK, Simulator & Tools — pre-1.0 `v0.2.0`):**
   Vendor-neutral C++23 hardware connectivity SDK spanning Serial, Ethernet/IP, USB, Parallel (IEEE 1284), Bluetooth (Classic & LE GATT), and Wi-Fi with zero third-party runtime dependencies, an open C Extension ABI (`v2`, backwards-compatible with `v1`), a deterministic discrete-event simulator, `pl-cli` (including CLI-only bounded `--probe <cidr>`), a Win32+GDI+ diagnostic viewer (`pl-studio`), Java 8 bytecode JNI bindings (`--release 8`, verified on OpenJDK 17/21 x64), and a policy-gated MCP virtual-lab server (`pl-mcp-server`).
2. **[`PeripheralLink-Contract`](https://github.com/mkduncan/PeripheralLink-Contract) (Canonical Shared Wire Contract — `v0.1.1`, wire major `1`):**
   Freestanding C11 (`<stdint.h>`, `<stddef.h>`, `<stdbool.h>` only) binary wire contract (`PLK1`) with explicit little-endian codecs, IEEE 802.3 header CRC-32, checked overflow arithmetic, decode-then-encode round-trip fuzzing, and capability negotiation shared across user-mode code and virtual device driver cores.
3. **[`PeripheralLink-Virtualization`](https://github.com/mkduncan/PeripheralLink-Virtualization) (Virtual Devices & Emulation):**
   Linux V3 virtual serial PTY bridges and isolated `netns`/`veth` scripts, pre-1.0 Windows WDF driver state-machine cores and INF manifests (MSBuild `.vcxproj` `/W4 /WX`, `/analyze`, `InfVerif /v /u`, `Inf2Cat`, and CodeQL under NuGet WDK `10.0.26100.6584`, `KMDF 1.33` / `UMDF 2.33` / `UdeCx 1.1` / `NetAdapterCx 2.5`; all 4 drivers test-signed with a throwaway certificate and loaded on hosted `windows-2025` with the framework verifier enabled in `50235594695` / `50260015035`, with `pl_vhid.sys` HID reports across 3 personalities and `pl_vnet.sys` bidirectional UDP payloads proved in a Server 2025 Eval KVM guest under Driver Verifier in `50235594550`, all four drivers (`pl_vhid.sys` V3, `pl_vnet.sys` V3, `pl_vserial.dll` V3 UMDF, `pl_vusb.sys` V4) complete and proved on hosted `windows-2025` (`50311844823`) and Server 2025 Eval KVM (`50311844841`) in `v0.2.0` (`0389b87`)), Linux KVM guest rig (`50235594615`) exercising `dummy_hcd` ConfigFS (`printer`/`acm`/`hid` **V4**), `/dev/uhid` (**V3**), `mac80211_hwsim` (**V4** WPA2+UDP), and `hci_vhci` (**V3**), and a zero-dependency C++23 QEMU QMP/QGA orchestrator.
4. **[`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217) (Out-of-Tree Extension Proof — pre-1.0 `v0.1.1`):**
   Independent RFC 2217 (Telnet Com Port Control Option `0x2C`) remote serial transport provider built solely against `pl/extension_abi.h` (exporting strictly `pl_provider_v1_init`) that loads dynamically into `pl-cli`, Studio, and Java 8 bytecode JNI with zero core SDK edits, verified in CI against both its in-process simulated server and upstream third-party `ser2net 4.6.0` over a Linux kernel PTY (`V3`).

---

## 2. Architecture & Design Decisions

### 2.1 Orthogonal Capability Model
Peripheral buses differ in semantics: a Windows print queue RAW sink cannot read responses, a parallel LPT port stalls on `BUSY` lines, USB printer interfaces require control-pipe `GET_DEVICE_ID`/`SOFT_RESET` transfers alongside bulk I/O, and BLE GATT is attribute-oriented rather than stream-oriented. PeripheralLink separates `IDevice` lifecycle from orthogonal capabilities (`IStream`, `IDatagram`, `IMessage`, `IWriteOnlySink`, `IUsbEndpoint`, `IGattAttribute`, `IRawFrame`, `IManagement`) queried dynamically by string identifier.

### 2.2 Open Extension ABI (`pl_provider_v1_init`)
All 6 built-in transport families compile against the same public C ABI (`include/pl/extension_abi.h`) exposed to third-party plugins. Each provider exports a Draft 2020-12 JSON Schema describing its configuration parameters. Loading `pl_provider_rfc2217.dll` (Windows) or `libpl_provider_rfc2217.so` (Linux) via `ProviderRegistry::load_plugin(...)` exposes `rfc2217:` / `sim-rfc2217:` URIs to `pl-cli`, Studio, Java JNI, and the Provider Conformance Kit without modifying core `PeripheralLink` source files.

### 2.3 Canonical Freestanding C11 Boundary (`PeripheralLink-Contract`)
`PeripheralLink-Contract` isolates the wire boundary into a standalone versioned CMake package compiled cleanly as freestanding C11 (zero heap allocation, zero pointers/handles on wire, explicit little-endian serialization, IEEE CRC-32 header checksum, checked arithmetic). Its MIT license allows shared inclusion across MIT user-mode SDK code, MIT Windows WDF driver sources, and any future `GPL-2.0-only` Linux kernel modules.

### 2.4 Deterministic Simulation & Multi-Interface Reference Device (`PL-REF-LP1`)
PeripheralLink includes a seeded discrete-event simulation engine driving a synthetic Reference Label Printer (**PLDL** invented command language, using pid.codes private test USB IDs `0x1209:0x0001`–`0x000F`, RFC 5612 PEN `32473`, RFC 5737/3849 documentation IP ranges, and RFC 9542/LAA MACs) whose shared state is exposed across simulated Serial, TCP, USB Printer Class, Parallel, LPD, FTP, HTTP/1.1, SNMP v1/v2c, Bluetooth SPP, and BLE Wi-Fi Provisioning (`14387800-130c-49e7-b877-2881c89cb258`).

---

## 3. Application Views (`pl-studio`)

The captures below show the Win32 + GDI+ `pl-studio.exe` diagnostic viewer (currently a pre-1.0 read-oriented visual shell over live SDK queries and schema rendering; host physical identifiers were excluded):

| Device Explorer | Schema-Driven Config (Out-of-Tree RFC 2217) |
|---|---|
| ![Device Explorer](../screenshots/studio-01-device-explorer.png) | ![Schema-Driven Config](../screenshots/studio-02-schema-config.png) |
| **Traffic Console & Virtual Lab** | **Verification Dashboard** |
| ![Traffic Console](../screenshots/studio-03-traffic-console-lab.png) | ![Verification Dashboard](../screenshots/studio-04-verification-dashboard.png) |

---

## 4. Verification Evidence & Honest Status

Every verification run cited for this project is recorded on a clean, committed tree in each repository's **`docs/VERIFICATION.md`** with exact commit SHA, command, toolchain, machine, date, duration, counts, and established fidelity level:

- [`PeripheralLink/docs/VERIFICATION.md`](../../docs/VERIFICATION.md)
- [`PeripheralLink-Contract/docs/VERIFICATION.md`](https://github.com/mkduncan/PeripheralLink-Contract/blob/main/docs/VERIFICATION.md)
- [`PeripheralLink-Provider-Rfc2217/docs/VERIFICATION.md`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217/blob/main/docs/VERIFICATION.md)
- [`PeripheralLink-Virtualization/docs/VERIFICATION.md`](https://github.com/mkduncan/PeripheralLink-Virtualization/blob/main/docs/VERIFICATION.md)

See [`verification/internal-review.md`](../../verification/internal-review.md) for a summary of pre-release internal hardening and open conformance work.

---

## 5. Honest Trade-Offs, Limitations & Authorship Disclosure

- **Zero External Runtime Dependencies Trade-Off:** Writing first-party bounded JSON, JSON Schema, ASN.1 BER, BLE Protobuf, and Win32+GDI+ Studio code avoided external package-manager fragility while keeping parser bounds directly inspectable — at the cost of Studio currently targeting Windows only and requiring ongoing conformance hardening across protocols and native OS transports.
- **Explicit Pre-1.0 Limitations & Blocked Environments:**
  - **Windows WDF drivers (`PeripheralLink-Virtualization`):** All 4 MSBuild `.vcxproj` projects build (`/W4 /WX`, NuGet WDK `10.0.26100.6584`, `KMDF 1.33`, `UMDF 2.33`, `UdeCx 1.1`, `NetAdapterCx 2.5`) with `0` `/analyze` warnings, `InfVerif /v /u` + `Inf2Cat`, and `0` CodeQL (`mustfix`/`recommended`) findings. Hosted `windows-2025` (`50235594695` / `50260015035`) loads all 4 drivers test-signed with a throwaway certificate with the framework verifier enabled (Driver Verifier does not run there). In the Server 2025 Eval KVM guest (`50235594550` on `main` `e8f3d85`), `pl_vhid.sys` (HID reports) and `pl_vnet.sys` (bidirectional UDP) were test-signed with a throwaway certificate and loaded in a disposable VM under Driver Verifier (`0x001209bb`, `0` bugchecks); `pl_vserial.dll` COM port is hosted-only pending KVM; `pl_vusb.sys` WinUSB bulk passed hosted (`50260015035`) with its KVM run tracked in the lab ledger.
  - **Native OS transport paths (`PeripheralLink`):** Automated tests exercise simulated (`V1`), loopback (`V2`), Linux PTY/`veth` (`V3`), and in `main` `50245989443` (`23949a3`, KVM `6.12.122`): **native Linux `usbfs` USB (`V4`)**, **native Linux `AF_BLUETOOTH` RFCOMM/L2CAP (`V4`)**, and **native Linux `nl80211` Wi-Fi read-only discovery/status/scan (`V4`; association refused by design)**; native Windows/macOS USB (WinUSB/USBPRINT, IOKit), native BLE GATT/SDP and Windows/macOS Bluetooth, native Wi-Fi association (and Windows/macOS scan/connect), and physical parallel remain incomplete or unverified on physical hardware (`V5` blocked).
  - **Linux KVM device scripts & live QEMU guests:** `linux-guest-rig.yml` (`50235594615` on `main` `e8f3d85`) boots KVM guests that run `dummy_hcd` ConfigFS (`printer`/`acm`/`hid` V4), `/dev/uhid` (V3), `mac80211_hwsim` (V4 WPA2+UDP), and `hci_vhci` (V3); the SDK's own Linux `usbfs`, `AF_BLUETOOTH` RFCOMM/L2CAP, and `nl80211` (read-only) backends are verified at V4 in `PeripheralLink` CI (`50245989443`); `pl_vtty` and live QEMU orchestrator runs are tracked in `PeripheralLink-Virtualization`.
  - **macOS:** Headless SDK/CLI (`9/9` CTest + V2 TCP oracle) verified in CI on `macos-15` (`arm64`) and `macos-15-intel` (`x86_64`); macOS CoreBluetooth/IOKit/CoreWLAN hardware bindings remain blocked.
- **Authorship & AI-Assistance Disclosure:** This project was designed and built by Michael Duncan (`mkduncan`) with substantial AI engineering assistance for specification drafting, C/C++/Java/Python/shell implementation, internal code review, and local/CI verification tooling. All verified metrics are restricted strictly to reproducible runs recorded in `docs/VERIFICATION.md`, with zero fabricated users, certifications, or proprietary vendor data.
