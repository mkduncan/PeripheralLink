# Verification Ledger — `PeripheralLink` (`v0.1.0`)

Every test, build, sanitizer, oracle, and hygiene run cited for `PeripheralLink` is recorded below from clean, committed trees. Local runs replace cloud CI workflows.

**Host Machine:** Windows 10 Pro x64 (`Intel Core i5-1135G7`, 4C/8T) + WSL2 Ubuntu 26.04 LTS (`Linux 6.18.58.1-microsoft-standard-WSL2 x86_64`). All timings are host-specific and provisional.

---

## 1. Recorded Clean-Tree Verification Runs (`2026-12-07`)

| Run | Tree State | Command | Toolchain & Version | Machine / Env | Date | Duration | Counts (Pass / Fail / Skip) | Fidelity Established | Log Path (local, gitignored) |
|---|---|---|---|---|---|---|---|---|---|
| **MSVC x64 Release Build + CTest** | Clean committed tree (`prepare-publication` pre-rebuild) | `cmake -S . -B build/msvc-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DPL_BUILD_GUI=ON -DPL_BUILD_MCP=ON -DPL_BUILD_JAVA=ON && cmake --build build/msvc-x64 -j 4 && ctest --test-dir build/msvc-x64 --output-on-failure -j 2` | MSVC `19.51.36263` x64, CMake `4.4.4`, Ninja `1.13.2` | Windows 10 Pro x64 (`i5-1135G7`) | 2026-12-07 | 112.4 s (4-repo batch; CTest `1.29 s`) | **7 / 0 / 0** (`core_serial_tcp`, `usb_provider`, `network_protocols`, `bluetooth_wifi`, `parallel_scenarios`, `tier2_extensions`, `soak_stress`) | **V1** (simulated / unit) | `build/verify-msvc-x64.log` |
| **Hardware-Free CLI & Dynamic Plugin Demo** | Same clean tree | `pl-cli.exe --json verify`; `pl-cli.exe --json send sim-tcp:192.0.2.10:9100 "@ID?"`; `pl-cli.exe --plugin ..\PeripheralLink-Provider-Rfc2217\build\msvc-x64\pl_provider_rfc2217.dll --json send "sim-rfc2217:192.0.2.10:2217@115200,8N1,none" "@ID?"`; `pl-cli.exe --json virtual` (exit `3` `not_implemented`) | MSVC `19.51.36263` x64 | Windows 10 Pro x64 (`i5-1135G7`) | 2026-12-07 | 4.9 s (tools batch) | **4 / 0 / 0** (including stub `virtual` exit `3`) | **V1** (simulated) | `build/verify-tools-x64.log` |
| **Independent Python V2 TCP Oracle** | Same clean tree | `python scripts/test_tcp_oracle.py build/msvc-x64/pl-cli.exe` | Python 3 + Winsock2 loopback (`127.0.0.1`) | Windows 10 Pro x64 (`i5-1135G7`) | 2026-12-07 | < 1 s (in tools batch) | **1 / 0 / 0** (`INDEPENDENT PYTHON ORACLE V2 TCP PASSED`) | **V2** (out-of-process OS loopback TCP) | `build/verify-tools-x64.log` |
| **MCP Server Security E2E** | Same clean tree | `python scripts/test_mcp_server.py build/msvc-x64/pl-mcp-server.exe` | MSVC `19.51.36263` x64 + Python 3 | Windows 10 Pro x64 (`i5-1135G7`) | 2026-12-07 | < 1 s (in tools batch) | **1 / 0 / 0** (`MCP_SERVER_VERIFICATION_PASSED`) | **V1** (virtual-only policy, untrusted fence, schema check, quota, audit log) | `build/verify-tools-x64.log` |
| **Java 8+ JNI Binding (`io.github.mkduncan.peripherallink`)** | Same clean tree | `javac --release 8 -d build/java-classes bindings/java/src/io/github/mkduncan/peripherallink/*.java && java -cp build/java-classes io.github.mkduncan.peripherallink.PeripheralLinkJavaTest build/msvc-x64/peripherallink_jni.dll ../PeripheralLink-Provider-Rfc2217/build/msvc-x64/pl_provider_rfc2217.dll` | OpenJDK `21.0.13.1` x64 (`--release 8`) + MSVC `19.51.36263` x64 | Windows 10 Pro x64 (`i5-1135G7`) | 2026-12-07 | ~1 s (in tools batch) | **1 / 0 / 0** (`JAVA_JNI_8PLUS_TEST_PASSED`, SDK=`0.1.0`, ABI=`v1`) | **V1 / V2** (JNI C ABI + dynamic RFC 2217 plugin) | `build/verify-tools-x64.log` |
| **Clang 23 ASan + UBSan** | Same clean tree | `cmake -S . -B build/clang-asan-ubsan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DPL_ENABLE_ASAN=ON -DPL_ENABLE_UBSAN=ON && cmake --build build/clang-asan-ubsan -j 4 && ctest --test-dir build/clang-asan-ubsan --output-on-failure -j 2` | Clang `23.1.6` x64 (ASan + UBSan; **note:** LSan is unavailable on Windows Clang — zero-leak claim is NOT made) | Windows 10 Pro x64 (`i5-1135G7`) | 2026-12-07 | 94.3 s (CTest `2.19 s`) | **7 / 0 / 0** (0 ASan/UBSan errors) | **V1** (sanitizer-instrumented unit/sim) | `build/verify-clang-asan.log` |
| **Linux GCC 15.2 Full 4-Repo Suite** | Same clean tree | `sh scripts/verify_linux_full.sh` | GCC `15.2.0` (`Ubuntu 15.2.0-16ubuntu1`) | WSL2 Ubuntu 26.04 (`Linux 6.18.58.1-microsoft-standard-WSL2 x86_64`) | 2026-12-07 | ~220 s (in WSL batch) | **7 / 0 / 0** SDK suites + dynamic `libpl_provider_rfc2217.so` (`14/14` conformance) + `pl-cli` | **V1 / V2** (Linux GCC + `dlopen`) | `build/verify-wsl-linux.log` |
| **Linux V3 PTY Serial & Two-Namespace `veth`** | Same clean tree | `sh ../PeripheralLink-Virtualization/scripts/verify_linux_v3.sh` | GCC `15.2.0`, `stty`, Python 3 `termios`/`socket`, `iproute2` | WSL2 Ubuntu 26.04 (`Linux 6.18.58.1-microsoft-standard-WSL2 x86_64`) | 2026-12-07 | 257.9 s | **PASS** (`/dev/pts/2` PTY + two-namespace `veth` `198.51.100.1 <-> 198.51.100.2`, `pl-veth1` netlink `rx_packets=10 tx_packets=14`) | **V3** (OS-visible Linux PTY & cross-namespace `veth`) | `../PeripheralLink-Virtualization/build/verify-wsl-v3.log` |
| **Hygiene & Process-Language Scan** | Same clean tree | `python scripts/hygiene_scan.py --no-history --check-process-language --denylist <external-denylist> --allowed-vid 1209 . ../PeripheralLink-Contract ../PeripheralLink-Provider-Rfc2217 ../PeripheralLink-Virtualization` | Python 3 | Windows 10 Pro x64 | 2026-12-07 | < 2 s | **PASS (0 findings)** across all 4 repos | **Publication hygiene** (working trees) | Console verified |

---

## 2. Blocked & Unverified Runs (Explicit)

| Target / Run | Status | Reason Blocked / Missing Prerequisite |
|---|---|---|
| **Physical Peripheral Hardware (`V5`)** | **Blocked** | No physical target peripherals approved/attached; host devices are never written to without explicit opt-in. |
| **Windows WDK Driver Compilation, `InfVerif`, Test-Signing & Driver Verifier (`V3`/`V4` Windows)** | **Blocked** | Windows Driver Kit (WDK) and a disposable snapshot-capable Windows test-signing VM are not provisioned on this host. |
| **Linux V4 Kernel Modules (`dummy_hcd`, `hci_vhci`, `mac80211_hwsim`, `parport`/`ppdev`)** | **Blocked** | Required kernel modules/daemons are absent in the default WSL2 kernel; requires a dedicated Linux 6.x VM. |
| **Live QEMU Full-System Emulation (`V4`)** | **Blocked** | QEMU binaries and guest images are not installed on host/WSL2. |
| **macOS Host Builds & CoreBluetooth/IOKit/CoreWLAN Verification** | **Blocked** | No macOS host available. |
| **32-Bit JVM Runtime JNI Execution** | **Blocked** | No 32-bit x86 JVM installed on host (only 64-bit OpenJDK 21 is present). |
| **Windows 7 Legacy Runtime Execution** | **Blocked** | No Windows 7 SP1 VM provisioned to test runtime loading of legacy binaries. |
| **LeakSanitizer (LSan) & Coverage-Guided LibFuzzer Campaign** | **Open / Pending** | Windows Clang does not support LSan; library `-fsanitize=fuzzer-no-link` instrumentation and Linux LSan/fuzz runs are scheduled for conformance follow-up. |
