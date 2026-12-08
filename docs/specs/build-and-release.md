# Build System, Compiler Matrix, CI Gates & Release Specification

**Document ID:** `PL-SPEC-BUILD-001`  
**Version:** `1.0.0`  
**Status:** Normative  
**Traces To:** `REQ-VIRT-001`, `REQ-SEC-001`, `REQ-TOOL-004`

---

## 1. Repository & Package Dependency Graph

Three independently versioned repositories consume one canonical freestanding contract without duplication (`REQ-VIRT-001`):

1. **`PeripheralLink-Contract`** (`v1.0.0`, CMake package `PeripheralLinkContract`): freestanding C11 (`<stdint.h>`, `<stddef.h>`, `<stdbool.h>` only), zero dependencies.
2. **`PeripheralLink`** (`v1.0.0`, Project A): C++23 user-mode SDK, C ABI, providers, protocols, session, simulator, fault injection, recorder, CLI, Studio GUI, Java JNI binding, optional MCP server. Consumes `PeripheralLinkContract` via `find_package(PeripheralLinkContract 1.0 CONFIG REQUIRED)` (with optional `PL_CONTRACT_DIR` sibling override for unified workspace builds — never copied).
3. **`PeripheralLink-Virtualization`** (`v1.0.0`, Project B): Windows drivers (WDK), Linux adapters/modules (Kbuild + CMake user-mode), QEMU QMP orchestration. Consumes the exact same `PeripheralLinkContract` package.
4. **`PeripheralLink-Provider-Rfc2217`** (`v1.0.0`, Out-of-Tree Extension Proof): Compiles exclusively against installed/exported `PeripheralLink` public headers (`pl/extension_abi.h`, `pl/c_api.h`).

---

## 2. CMake Presets & Modular Build Toggles

Requires **CMake >= 3.28** (host verified: `4.4.4`) and **Ninja** (host verified: `1.13.2`). All standard configurations are defined in `CMakePresets.json`:

| Preset Name | Compiler / Generator | Purpose & Key Flags |
|---|---|---|
| **`debug`** | MSVC x64 / GCC x64 (Ninja) | Unoptimized debug symbols, lock-order debug assertions, `/W4 /WX` or `-Wall -Wextra -Wpedantic -Werror`. |
| **`release`** | MSVC x64 / GCC x64 (Ninja) | Optimized (`/O2` / `-O3`), debug info retained for crash symbolization, LTO optional. |
| **`asan`** | MSVC x64 (`cl`) & Clang 23 (`clang-cl`/`clang++`) / GCC | AddressSanitizer (`/fsanitize=address` or `-fsanitize=address -fno-omit-frame-pointer`), leak detection on Linux. |
| **`ubsan`** | Clang 23 / GCC | UndefinedBehaviorSanitizer (`-fsanitize=undefined,address -fno-sanitize-recover=all`). |
| **`tsan`** | Linux GCC 15 / Clang | ThreadSanitizer (`-fsanitize=thread`) for concurrency & lock-ordering tests. |
| **`fuzz`** | Clang 23 (Windows & Linux) | libFuzzer + ASan + UBSan (`-fsanitize=fuzzer,address,undefined`), builds all 8 fuzz targets (`PL_BUILD_FUZZERS=ON`). |
| **`coverage`** | Clang 23 (`llvm-cov`) / GCC (`gcov`) | Source-based line & branch coverage (`-fprofile-instr-generate -fcoverage-mapping`), generates `llvm-cov` JSON + HTML summaries. |
| **`benchmark`** | MSVC x64 / Clang 23 / GCC 15 | Optimized Release (`-O3` / `/O2`), assertions off, `PL_BUILD_BENCHMARKS=ON`, deterministic harness. |
| **`win32-x86`** | MSVC 32-bit `x86` | 32-bit Windows client SDK, stable C ABI DLL, and 32-bit Java JNI DLL (`peripherallink_jni.dll`, Section 9.9 & 10.6). |
| **`core-only`** | Any compiler | Minimal core SDK build proving clean modularity: GUI, JNI, MCP, QEMU, and Project B client disabled. |

### 2.1 Modular CMake Options

Every non-core subsystem and every transport provider is independently toggleable:

| CMake Option | Default (`standard`) | Default (`core-only`) | Controls |
|---|---:|---:|---|
| `PL_BUILD_CLI` | `ON` | `ON` | `pl-cli` executable |
| `PL_BUILD_GUI` | `ON` (Windows) | `OFF` | PeripheralLink Studio native Win32/GDI+ GUI |
| `PL_BUILD_JAVA_BINDING` | `ON` (if JDK found) | `OFF` | `peripherallink_jni` + `--release 8` JAR |
| `PL_BUILD_MCP_SERVER` | `ON` | `OFF` | Optional MCP virtual-lab stdio server |
| `PL_BUILD_QEMU_BACKEND` | `ON` | `OFF` | QEMU QMP orchestration adapter |
| `PL_BUILD_VIRT_CLIENT` | `ON` | `OFF` | Project B management client |
| `PL_BUILD_TESTS` | `ON` | `ON` | Unit, compatibility, differential & conformance suites |
| `PL_BUILD_FUZZERS` | `OFF` (`ON` in `fuzz`) | `OFF` | libFuzzer binaries |
| `PL_BUILD_BENCHMARKS` | `OFF` (`ON` in `benchmark`) | `OFF` | Benchmark binaries |
| `PL_ENABLE_PROVIDER_SERIAL` | `ON` | `ON` | Built-in Serial provider |
| `PL_ENABLE_PROVIDER_USB` | `ON` | `OFF` | Built-in USB provider |
| `PL_ENABLE_PROVIDER_PARALLEL` | `ON` | `OFF` | Built-in Parallel provider |
| `PL_ENABLE_PROVIDER_BLUETOOTH` | `ON` | `OFF` | Built-in Bluetooth Classic & LE provider |
| `PL_ENABLE_PROVIDER_ETHERNET` | `ON` | `ON` | Built-in Ethernet/IP provider |
| `PL_ENABLE_PROVIDER_WIFI` | `ON` | `OFF` | Built-in Wi-Fi management provider |
| `PL_WIN7_COMPAT` | `OFF` | `OFF` | Extended target: `_WIN32_WINNT=0x0601`, delay-loads Win8+/Win10+ BLE/WinRT APIs and reports `ErrorCode::Unsupported` cleanly while preserving Serial, USBPRINT, WinUSB, Spooler, Parallel, TCP/UDP, and Classic BT. |

---

## 3. Supported Compiler & Platform Matrix

Aligned with the recorded host toolchain matrix (`docs/VERIFICATION.md`):

| Platform | Architecture | Compilers & Versions | Recorded Verification (`docs/VERIFICATION.md`) | Configured (Not Run) / Blocked Scope |
|---|---|---|---|---|
| **Windows 10 / 11** | `x86_64` | MSVC `19.51.36263` (local) / `19.52.37029` (CI), Clang `23.1.6` (local), Windows SDK `10.0.26100.0`, OpenJDK `17` (CI) / `21` (local) (`--release 8`) | MSVC x64 Release (local + CI: `8/8` CTest, CLI, Studio build & screenshot capture, MCP E2E, Python V2 TCP oracle, 64-bit JNI, `-DPL_ENABLE_WIFI=OFF`); MSVC x64 Win7 Legacy (`6.01` subsystem, CI `8/8` + MCP + V2 TCP); Clang `23.1.6` x64 ASan+UBSan local (`8/8` CTest; LSan unavailable on Windows Clang) | **Configured but not run:** `llvm-cov` (`PL_ENABLE_COVERAGE=ON`), MSVC `/fsanitize=address`, MSVC `/analyze`, `clang-tidy`. **Blocked:** Win7 bare-OS VM runtime; LSan on Windows Clang. |
| **Windows 10 / 11** | `x86` (32-bit) | MSVC `19.52.37029` (`x86` toolset, CI) | MSVC x86 Modern & Win7 Legacy (`6.01` subsystem, `/MT`, `/arch:SSE2`) in CI (`8/8` CTest, MCP E2E, Python V2 TCP oracle) | **Configured but not run:** `x86` ASan, `winvista-x86-legacy`, `winxp-x86-legacy` (`v141_xp`/MinGW-w64). **Blocked:** 32-bit JVM runtime JNI execution; Win7/XP bare-OS VM runtime. |
| **Linux (Ubuntu 24.04 CI / 26.04 WSL2)** | `x86_64` | GCC `15.2.0` (local WSL2), GCC `13.3.0` (CI), Clang `19.1.1` (CI) | Local WSL2 GCC `15.2.0` full 4-repo suite + live V3 PTY & two-namespace `veth`; CI GCC `13.3.0` (`linux-x64-modern` & `linux-x64-legacy` static, `8/8` CTest + V2 TCP oracle); CI Clang `19.1.1` ASan+UBSan (`8/8` + V2 TCP oracle) & 3-target libFuzzer smoke (`20,000` runs each, `0` crashes) | **Configured but not run:** TSan, `gcov`/`llvm-cov`, sustained multi-hour libFuzzer corpus. **Blocked:** Linux V4 kernel modules & live QEMU. |
| **macOS 15** | `arm64` / `x86_64` | AppleClang `17.0.0` (CI `macos-15` & `macos-15-intel`) | CI `macos-arm64-modern` (`arm64`, `13.3+`) and `macos-x86_64-legacy` (`x86_64`, `11.0+`): `8/8` CTest + Python V2 TCP oracle headless | **Configured but not run:** `macos-universal` fat binary. **Blocked / Unsupported:** macOS CoreBluetooth/IOKit/CoreWLAN hardware bindings; macOS `10.15` Catalina (`std::stop_token` requires `11.0+` under Xcode 16.4 SDK). |
| **Windows / Linux** | `arm64` | Linux `aarch64` GCC cross-preset only (not run); Windows ARM64 not in presets or CI | **None recorded** | **Configured but not run:** `linux-aarch64` cross-preset. **Not configured / Blocked:** Windows ARM64 (no preset, no CI job, no ARM64 host). |

---

## 4. WDK & Kbuild Integration Boundaries (Project B)

Kernel build systems are intentionally decoupled from the user-mode CMake graph so user-mode builds succeed cleanly without kernel toolchains installed:

### 4.1 Windows Drivers (`PeripheralLink-Virtualization/windows/`)
- **Toolchain:** Microsoft WDK `10.0.26100` + MSBuild (`.vcxproj` / `.sln` + `.inx`/`.inf` + `stampinf` + `inf2cat` + WPP/ETW manifest compilation).
- **Drivers:**
  - `pl_vserial_umdf` — UMDF 2 virtual paired COM driver (`SerCx2` / VirtualSerial2 model).
  - `pl_vusb_udecx` — KMDF + UdeCx virtual USB host controller & virtual Printer/CDC/HID/Vendor/Composite devices.
  - `pl_vhid_vhf` — KMDF + VHF virtual HID test fixture.
  - `pl_vnet_netadaptercx` — KMDF + NetAdapterCx virtual network adapter with impairment hooks.
- **Contract Inclusion:** Consumes `PeripheralLink-Contract/include/` headers strictly in freestanding C11 mode (`/TC` or C11 kernel subset) — zero C++ runtime, zero hosted headers.
- **Host Status:** WDK is absent on the current host; MSBuild driver compilation, test-signing, and Driver Verifier execution are explicitly marked **`blocked (WDK & disposable test-signing VM required)`** and documented with complete VM build scripts.

### 4.2 Linux Virtualization & Kernel Modules (`PeripheralLink-Virtualization/linux/`)
- **User-Mode Orchestration (MIT License):** CMake C++23/C11 adapters driving built-in kernel subsystems first (`PTY`, `netns`/`veth`/`TUN`/`tc netem`, `dummy_hcd` + Gadget ConfigFS + FunctionFS + USB/IP, `hci_vhci`, `mac80211_hwsim` + `hostapd`/`wpa_supplicant`, `parport`/`ppdev`).
- **Optional Out-of-Tree Kernel Modules (`GPL-2.0-only`):** Built solely via standard Linux **Kbuild** (`make -C /lib/modules/$(uname -r)/build M=$(pwd) modules`), declaring `MODULE_LICENSE("GPL")`, target kernel series `6.x` (no assumed in-kernel ABI stability), and strictly isolated from MIT user-mode targets so no GPL-only kernel symbol license violation can occur.

---

## 5. Build & Verification Gates

> **Status Note:** This section defines the target CI gate policy. Standard free GitHub-hosted CI runs covering the Windows (`x64`/`x86`, Modern & Win7 `6.01`), Linux (GCC Modern/Static, Clang 19 ASan+UBSan & 3-target libFuzzer smoke), and macOS 15 (`arm64` `13.3+` & `x86_64` `11.0+`) matrix plus full-history hygiene are recorded in `docs/VERIFICATION.md`; static analysis (`clang-tidy`, `/analyze`), TSan, `llvm-cov`, SBOM/release packaging, and privileged VM/WDK/KVM gates remain unrun/blocked.

Target CI pipelines define the following pass/fail gates:

1. **Multi-OS & Compiler Matrix Gate:** Build + CTest across Windows (MSVC x64, MSVC x86, Clang x64), Linux (GCC 15 x64, Clang x64), and macOS (client/sim only), including both full and `core-only` presets.
2. **Warnings-as-Errors & Static Analysis Gate:** Zero warnings (`/W4 /WX`, `-Wall -Wextra -Wpedantic -Werror`), `clang-tidy` (bugprone, cert, concurrency, modernize checks), and MSVC `/analyze`.
3. **Sanitizer Gate:** Full test suite passing cleanly under ASan (Windows + Linux), UBSan (Clang + Linux), and TSan (Linux).
4. **Fuzzing Smoke Gate:** Every libFuzzer target executes its regression corpus plus a bounded mutation budget (e.g., 30 seconds / 50,000 runs per target) with zero crashes, leaks, or UB.
5. **Contract Compatibility Gate:** `PeripheralLink-Contract` byte-for-byte conformance vectors and negative overflow/malformed-header suite MUST pass across both C11 and C++23 consumers.
6. **Out-of-Tree Extension Gate:** Builds `PeripheralLink-Provider-Rfc2217` strictly against the installed `PeripheralLink` CMake package and runs `pl_provider_conformance` dynamically.
7. **Automated Vendor-Name, Real-Identifier & Secret Scan Gate (Working Tree + Full Git History):**
   - Runs `scripts/hygiene_scan.py` (with an external private `--denylist <path>` or `PL_HYGIENE_DENYLIST` file kept outside the public repository) over **every tracked file, every commit diff in `git log --all -p`, commit messages, and author/committer identities**.
   - **Fails immediately** on:
     - Any USB VID matching `0x[0-9A-Fa-f]{4}` outside the configured allowlist (`--allowed-vid`).
     - Any SNMP OID under `1.3.6.1.4.1.<N>` where `<N> != 32473` (RFC 5612 documentation enterprise number).
     - Any non-RFC-5737 / non-loopback / non-link-local / non-multicast public IPv4 literal or non-RFC-3849 public IPv6 literal.
     - Any MAC OUI outside `00:00:5E:00:53:xx` (RFC 9542 docs) and locally administered `02:50:4C:xx:xx:xx`.
     - Any real hardware vendor/product name matched by the externalized `--denylist` file (excluding standard OS/IETF/IEEE/USB-IF/toolchain identifiers and the public Protobuf-over-GATT BLE Wi-Fi Provisioning Service UUID `14387800-130c-49e7-b877-2881c89cb258`).
     - Any private keys (`-----BEGIN ... PRIVATE KEY-----`), API tokens, signing certificates (`.pfx`/`.p12`), or hardcoded real credentials.
8. **License & Dependency Pinning Gate:** Verifies every dependency against the vetted manifest and verifies `GPL-2.0-only` code stays strictly isolated inside Linux kernel module directories.
9. **SBOM & Packaging Gate:** Generates CycloneDX 1.5 JSON SBOM and verifies reproducible package install/uninstall smoke test.
10. **Hosted-CI Honesty Rule:** Privileged virtualization, WDK kernel driver loading, Driver Verifier, KASAN/lockdep, and QEMU V4 suites execute ONLY on isolated self-hosted VM runners (`self-hosted-vm-win-wdk`, `self-hosted-vm-linux-kvm`). Standard hosted CI workflows MUST NEVER claim to have executed kernel/driver tests they skipped.

---

## 6. Release Packaging, SBOM, Checksums & Honest Signing Disclaimers

### 6.1 Versioning & Artifact Layout

- Each repository uses independent Semantic Versioning (`MAJOR.MINOR.PATCH`).
- Release archives contain:
  - Compiled shared/static libraries, public C++23 & C11 headers, exported `PeripheralLinkConfig.cmake` & `PeripheralLinkContractConfig.cmake`
  - `pl-cli`, `pl-sim-daemon`, `PeripheralLinkStudio` (Windows), `peripherallink_jni` (x64 & x86) + `peripherallink-java.jar`
  - Built-in device schemas, generic profiles, reference-device (`PL-REF-LP1`) profile & scenarios
  - Driver source/INF packages (Project B) + QEMU guest build/fetch scripts (never redistributing proprietary or third-party OS images)
  - Documented `install` and `uninstall` procedures
  - **`sbom.cdx.json`** (CycloneDX 1.5 JSON SBOM listing exact versions, licenses, and hashes)
  - **`SHA256SUMS.txt`** covering every artifact in the release
  - **`LICENSE` / `release/NOTICE.txt`** (MIT License across all four repositories; any future out-of-tree Linux `.ko` calling `EXPORT_SYMBOL_GPL` must be separately licensed `GPL-2.0-only`).
- **Zero Secrets Invariant:** No signing keys, passwords, certificates, or non-public internal records may ever enter any archive, repository commit, or log.

### 6.2 Honest Signing & Certification Disclaimers

PeripheralLink and PeripheralLink-Virtualization explicitly disclose:
1. **No Driver Signing Obtained:** Windows drivers in `PeripheralLink-Virtualization` are **unsigned source/test artifacts**. Neither EV Authenticode code signing, Microsoft Attestation Signing, nor WHQL/HLK certification has been obtained. Installing Windows drivers requires a **disposable test VM with test-signing enabled** using locally generated ephemeral test certificates, or future owner-obtained production signing prior to any non-VM deployment.
2. **No Hardware/Standards Certification Claimed:** No USB-IF compliance certification, Bluetooth SIG qualification, Wi-Fi Alliance certification, or regulatory RF approval is claimed.
3. **No Publication Without Owner Approval:** All commits and release packages remain strictly local until reviewed and published by the repository owner (Section 2.3 & 18.3).
