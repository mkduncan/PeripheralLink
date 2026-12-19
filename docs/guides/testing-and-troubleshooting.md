# Hardware-Free Testing, Driver Prerequisites & Troubleshooting Guide

## 1. Fidelity Levels Explained (V1 – V5)

PeripheralLink labels every verification result with an explicit fidelity level so software simulation is never confused with OS kernel drivers or physical hardware:

| Level | Meaning | Verified on Current Host? |
|---|---|---|
| **V1** | In-process deterministic discrete-event simulation (`SimulationEngine`, `ReferenceLabelPrinter`) | **Yes** — Windows x64 & Linux x86_64 (WSL2) |
| **V2** | Out-of-process OS transport loopbacks (real Winsock2/POSIX TCP sockets, Mock QMP TCP server, independent Python socket oracle) | **Yes** — Windows x64 & Linux x86_64 (WSL2) |
| **V3** | OS-visible virtual devices via real OS kernel subsystems (Linux `/dev/pts/*` PTY, Linux `netns`/`veth` isolated virtual NICs; Windows UMDF2/NetAdapterCx/VHF drivers) | **Linux: Yes (WSL2 & CI live verified)**; **Windows drivers (`PeripheralLink-Virtualization` `v0.2.0` `0389b87`): `pl_vhid.sys` and `pl_vnet.sys` were test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier (`0x001209bb`), in CI run `50311844841`; `pl_vserial.dll` (UMDF 2.33) was test-signed with a throwaway certificate and loaded in a disposable virtual machine, in CI run `50311844841` (framework verifier read back before test; SDK `3485783` `pl-cli.exe`)** |
| **V4** | Hardware-controller / kernel-stack emulation (Linux `dummy_hcd`/ConfigFS, `mac80211_hwsim`, Windows UdeCx, QEMU full-system VM) | **Blocked on local host** (no WDK/QEMU locally; WSL2 lacks `dummy_hcd`/`hci_vhci`/`mac80211_hwsim`); **CI verified: SDK native Linux `usbfs` (control/bulk/interrupt/alt-setting/mid-transfer unplug, **V4**) & `nl80211` Wi-Fi (discovery/status/scan, default refusal, opt-in `allow_explicit_associate`, **V4**; UDP in `v0.3.x` sent by `python3` in test script) and `AF_BLUETOOTH` RFCOMM/L2CAP over `hci_vhci` (**V3**, unified in `v0.3.1`) (`v0.3.0` `4a43596` `50453409685`, KVM `6.12.122`), plus KVM Linux & Windows guest rigs in `PeripheralLink-Virtualization` `v0.3.1` (`2133765`)** |
| **V5** | Physical hardware devices | **Not tested** (no physical hardware connected; Section 2.4 strictly forbids touching host peripherals) |

## 2. Running the Hardware-Free Verification Lab

### Windows (x64, Standard User — Zero Drivers Needed)
```powershell
# Configure & build MSVC x64 (SDK, CLI, Studio GUI, MCP Server, Java JNI, Tests, Benchmarks)
cmake -S . -B build/msvc-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DPL_BUILD_GUI=ON -DPL_BUILD_MCP=ON -DPL_BUILD_JAVA=ON
cmake --build build/msvc-x64
ctest --test-dir build/msvc-x64 --output-on-failure

# Independent Python TCP oracle against live V2 ReferenceTcpServer
python scripts/test_tcp_oracle.py build/msvc-x64/pl-cli.exe

# MCP server policy, untrusted-data boundary, quota & audit-log verification
python scripts/test_mcp_server.py build/msvc-x64/pl-mcp-server.exe

# Bounded active IPv4 TCP probing (strictly CLI-only; excluded from pl-mcp-server so agents cannot scan networks)
build/msvc-x64/pl-cli.exe --json discover --probe 127.0.0.1/32 --probe-port 9100 --probe-max-hosts 1 --probe-timeout 500

# Run reproducible benchmark suite (writes JSON with min/max/mean/median/stddev/P95/P99)
build/msvc-x64/pl_benchmark.exe verification/benchmark-results.json
```

### Linux V3 (WSL2 Ubuntu / Native Linux)
```bash
# Runs real OS-visible Linux V3 PTY (/dev/pts/*) + unprivileged netns/veth (198.51.100.1 <-> 198.51.100.2)
sh ../PeripheralLink-Virtualization/scripts/verify_linux_v3.sh
```

## 3. Windows & Linux Driver Installation, Removal & Signing Prerequisites (Project B)

> **CRITICAL SAFETY RULE:** NEVER install unsigned/test-signed kernel or user-mode drivers, enable `bcdedit /set testsigning on`, disable Secure Boot, or modify host network/Wi-Fi profiles on a daily-driver workstation. Always execute driver installation and Driver Verifier exclusively inside a **disposable, snapshot-capable VM**.

### Windows WDF Drivers (`PeripheralLink-Virtualization/windows/`)
- **Build Prerequisites:** Visual Studio 2022/2026 + matching **Windows Driver Kit (WDK)** + Windows SDK (currently absent on this build host).
- **Driver Packages Included:**
  - `windows/serial_umdf/` — UMDF2 Virtual Serial (`pl_vserial.inf`, `PL_VSERIAL`)
  - `windows/net_netadaptercx/` — NetAdapterCx Virtual NIC (`pl_vnet.inf`, `PL_VNET`, LAA MAC only, never bridged)
  - `windows/usb_udecx/` — KMDF UdeCx Virtual USB Controller (`pl_vusb.inf`, `VID_1209&PID_0001..000F`, pid.codes private test IDs only)
  - `windows/hid_vhf/` — KMDF VHF Virtual HID (`pl_vhid.inf`)
- **Signing Requirements:**
  - *Disposable Test VM only:* Self-signed test certificate added to the VM's Trusted Root + Trusted Publishers stores, with test-signing enabled inside the VM only.
  - *Production Windows 10/11:* Requires an EV code-signing certificate and Microsoft Hardware Dev Center attestation / WHQL HLK submission. PeripheralLink ships **zero signing keys** and makes **zero claim of WHQL/EV certification**.
- **Clean Install / Uninstall (inside disposable VM):**
  ```cmd
  pnputil /add-driver pl_vserial.inf /install
  pnputil /delete-driver oemXX.inf /uninstall /force
  ```

### Linux Virtualization Helpers (`PeripheralLink-Virtualization/linux/`)
- **Serial PTY (`linux/serial/pl_pty_bridge.cpp`):** Standard user, zero kernel modules, works in WSL2 and containers.
- **Isolated Network (`linux/network/pl_net_virt.sh`):** Uses `unshare -Urn` (unprivileged user+net namespace) or root `ip netns`; strictly confines traffic to RFC 5737 `198.51.100.0/24` and cleans up namespaces on `teardown`.
- **USB (`linux/usb/pl_usb_virt.sh`), Bluetooth (`linux/bluetooth/pl_bt_virt.sh`), Wi-Fi (`linux/wifi/pl_wifi_virt.sh`):** Require a mainline Linux kernel (or QEMU Linux guest) with `dummy_hcd`/`usbip-vhci`, `hci_vhci`, and `mac80211_hwsim` modules plus `CAP_SYS_ADMIN`/`CAP_NET_ADMIN`. Every script supports a read-only `preflight` mode that exits `3` with exact missing prerequisites instead of failing mid-mutation.

## 4. Preparing for Physical Hardware Testing (V5)

When an owner chooses to test against physical hardware later:
1. Confirm the target device is explicitly owned and safe to query; verify `pl-cli --json discover` lists the expected binding.
2. Start with **read-only** queries (`@ID?`, `GET_DEVICE_ID`, SNMP GET, passive discovery) before sending any state-changing commands.
3. For `pl-mcp-server`, physical device writes are **denied by default** (`DENIED_PHYSICAL_POLICY`); unlocking requires explicit `--allow-physical-writes` and an audit log path.
4. Enable recording (`--record`) with default redaction on to capture JSONL/PCAPNG/btsnoop diagnostics without storing credentials.

## 5. Troubleshooting & Known Limitations

- **Clang ASan exit code `-1073741511` (`0xC0000139`) on Windows:** MSVC's `vcvars64.bat` places an older `clang_rt.asan_dynamic-x86_64.dll` earlier in `PATH` than LLVM 23. Prepend `C:\Program Files\LLVM\bin;C:\Program Files\LLVM\lib\clang\23\lib\windows` to `PATH` *after* calling `vcvars64.bat`.
- **Clang C++23 OOM under parallel Ninja jobs:** On 16 GiB RAM Windows hosts, avoid running multiple simultaneous Ninja builds; pass `-j 3` to `cmake --build`.
- **macOS Hardware Bindings:** Headless SDK/CLI (`9/9` CTest + Python V2 TCP oracle) is verified in CI on `macos-15` (`arm64`, `13.3+`) and `macos-15-intel` (`x86_64`, `11.0+`), while macOS CoreBluetooth/IOKit/CoreWLAN hardware bindings remain unverified (`blocked`).
- **Windows Native BT/Wi-Fi Controller Virtualization:** Scoped as `experimental` (no in-box Windows virtual HCI or 802.11 PHY). Use V2 user-mode simulation on Windows or V4 Linux/QEMU guests (`PeripheralLink-Virtualization/windows/bt_wifi_experimental/README.md`).
