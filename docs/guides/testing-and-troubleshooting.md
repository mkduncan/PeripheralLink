# Hardware-Free Testing, Driver Prerequisites & Troubleshooting Guide

## 1. Fidelity Levels Explained (V1 – V5)

PeripheralLink labels every verification result with an explicit fidelity level so software simulation is never confused with OS kernel drivers or physical hardware:

| Level | Meaning | Verified on Current Host? |
|---|---|---|
| **V1** | In-process deterministic discrete-event simulation (`SimulationEngine`, `ReferenceLabelPrinter`) | **Yes** — Windows x64 & Linux x86_64 (WSL2) |
| **V2** | Out-of-process OS transport loopbacks (real Winsock2/POSIX TCP sockets, Mock QMP TCP server, independent Python socket oracle) | **Yes** — Windows x64 & Linux x86_64 (WSL2) |
| **V3** | OS-visible virtual devices via real OS kernel subsystems (Linux `/dev/pts/*` PTY, Linux `netns`/`veth` isolated virtual NICs; Windows UMDF2/NetAdapterCx/VHF drivers) | **Linux: Yes (WSL2 & CI live verified)**; **Windows drivers (`PeripheralLink-Virtualization` `v0.2.0` `0389b87`): `pl_vhid.sys` and `pl_vnet.sys` were test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier (`0x001209bb`), in CI run `50311844841`; `pl_vserial.dll` (UMDF 2.33) was test-signed with a throwaway certificate and loaded in a disposable virtual machine, in CI run `50311844841` (framework verifier read back before test; SDK `3485783` `pl-cli.exe`)** |
| **V4** | Hardware-controller / kernel-stack emulation (Linux `dummy_hcd`/ConfigFS, `mac80211_hwsim`, Windows UdeCx, QEMU full-system VM) | **Blocked on local host** (no WDK/QEMU locally; WSL2 lacks `dummy_hcd`/`hci_vhci`/`mac80211_hwsim`); **CI verified: SDK native Linux `usbfs` (control/bulk/interrupt/alt-setting/mid-transfer unplug, **V4**) & `nl80211` Wi-Fi + SDK UDP over `wlan1` (`SO_BINDTODEVICE`, `bad_iface_rejected=1`, **V4**) and `AF_BLUETOOTH` RFCOMM/L2CAP over `hci_vhci` (**V3**) (`93551c9` `50611000952`, KVM `6.12.123`), plus KVM & TCG Linux and hosted/KVM Windows guest rigs in `PeripheralLink-Virtualization` `v0.4.1` (`78af612`)** |
| **V5** | Physical hardware devices | **Not tested** (no physical hardware connected; Section 2.4 strictly forbids touching host peripherals) |

## 2. Running the Hardware-Free Verification Lab

### With an Unpacked SDK

Nothing has to be built, no driver installed, and no right beyond that of an ordinary user is needed. `pl-cli` is expected on the `PATH`.

The simulated label printer answers, and every registered transport passes the conformance checks:

<!-- pl-guide:shell expect="PL-REF-LP1 FW=1.0.0" -->
```bash
pl-cli send sim-tcp:192.0.2.10:9100 "@ID?"
```

<!-- pl-guide:shell -->
```bash
pl-cli --json verify
```

Look for a device that listens on a TCP port. Only `pl-cli` can do this: `pl-mcp-server` has no such tool, so an agent cannot scan a network with it.

<!-- pl-guide:shell expect="probed_count" -->
```bash
pl-cli --json discover --probe 127.0.0.1/32 --probe-port 9100 --probe-max-hosts 1 --probe-timeout 500
```

### From a Checkout on Windows

<!-- pl-not-run: builds the whole project from a checkout with Visual Studio; the Windows jobs of ci.yml run the same steps -->
```powershell
# From an "x64 Native Tools" prompt: SDK, CLI, Studio, MCP server, JNI library, tests and benchmarks
cmake -S . -B build/msvc-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DPL_BUILD_GUI=ON -DPL_BUILD_MCP=ON -DPL_BUILD_JAVA=ON
cmake --build build/msvc-x64
ctest --test-dir build/msvc-x64 --output-on-failure

# A TCP client of its own, written in Python, against the simulated printer behind a real socket
python scripts/test_tcp_oracle.py build/msvc-x64/pl-cli.exe

# The MCP server: policy, quotas, audit log, and data from a device kept apart from instructions
python scripts/test_mcp_server.py build/msvc-x64/pl-mcp-server.exe

# Benchmarks, written as JSON with min/max/mean/median/stddev/P95/P99
build/msvc-x64/pl_benchmark.exe verification/benchmark-results.json
```

### Linux V3 (WSL2 Ubuntu / Native Linux)

<!-- pl-not-run: needs a checkout of PeripheralLink-Virtualization and network namespaces; the job linux-v3-pty-netns of ci.yml makes the same checks -->
```bash
# A real pseudo-terminal (/dev/pts/*) and a pair of virtual network adapters (198.51.100.1 <-> 198.51.100.2)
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

  <!-- pl-not-run: installs a driver, which belongs in a disposable virtual machine and never on a machine in use -->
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
4. Record the session with `pl-cli record <file> <address>`. Credentials are redacted, unless you give `--keep-credentials`. With the simulated printer in place of a device:

   <!-- pl-guide:shell expect="Recorded 6" -->
   ```bash
   pl-cli record session.jsonl sim-tcp:192.0.2.10:9100
   ```

   `--commands <file>` sends the lines of a file of yours, and `--proxy` records another program's traffic with the device (see "A Recorded Device in Place of the Real One" in the README).

## 5. Troubleshooting & Known Limitations

- **Clang ASan exit code `-1073741511` (`0xC0000139`) on Windows:** MSVC's `vcvars64.bat` places an older `clang_rt.asan_dynamic-x86_64.dll` earlier in `PATH` than LLVM 23. Prepend `C:\Program Files\LLVM\bin;C:\Program Files\LLVM\lib\clang\23\lib\windows` to `PATH` *after* calling `vcvars64.bat`.
- **Clang C++23 OOM under parallel Ninja jobs:** On 16 GiB RAM Windows hosts, avoid running multiple simultaneous Ninja builds; pass `-j 3` to `cmake --build`.
- **macOS Hardware Bindings:** Headless SDK/CLI (`9/9` CTest + Python V2 TCP oracle) is verified in CI on `macos-15` (`arm64`, `13.3+`) and `macos-15-intel` (`x86_64`, `11.0+`), while macOS CoreBluetooth/IOKit/CoreWLAN hardware bindings remain unverified (`blocked`).
- **Windows Native BT/Wi-Fi Controller Virtualization:** Scoped as `experimental` (no in-box Windows virtual HCI or 802.11 PHY). Use V2 user-mode simulation on Windows or V4 Linux/QEMU guests (`PeripheralLink-Virtualization/windows/bt_wifi_experimental/README.md`).
