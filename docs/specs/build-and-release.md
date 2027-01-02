# Build System, Compiler Matrix, CI Gates & Release Specification

**Document ID:** `PL-SPEC-BUILD-001`  
**Version:** `0.16.0`  
**Status:** Normative (aligned to pre-1.0 CI & release workflows)  
**Traces To:** `REQ-VIRT-001`, `REQ-SEC-001`, `REQ-TOOL-004`

---

## 1. Repository & Package Dependency Graph

Four repositories consume one canonical freestanding contract and Extension ABI without duplication (`REQ-VIRT-001`):

1. **`PeripheralLink-Contract`** (`v0.1.1`, CMake package `PeripheralLinkContract`): freestanding C11 (`<stdint.h>`, `<stddef.h>`, `<stdbool.h>` only), zero dependencies.
2. **`PeripheralLink`** (`v0.16.0`, Project A): C++23 user-mode SDK, C ABI, providers, protocols, session, simulator, fault injection, recorder, CLI (`pl-cli`, including `serve`), plugin author's kit (`scripts/new_provider.py`), Studio GUI (`pl-studio`), Java 8 bytecode JNI binding (`peripherallink_jni`), and optional MCP server (`pl-mcp-server`). Consumes `PeripheralLinkContract` via `find_package(PeripheralLinkContract 0.1 CONFIG REQUIRED)` (with `PL_CONTRACT_DIR` fallback for unified workspace builds -- never copied), and ships `PeripheralLinkConfig.cmake` with Windows Release `/MD` and `/MT` plus Debug `/MDd` and `/MTd` static libraries, plus a small Windows tools-only archive (`peripherallink-<tag>-windows-x64-tools.zip`), a Linux ARM64 archive (`peripherallink-<tag>-linux-arm64.tar.gz`), `vcpkg` overlay ports (`peripherallink-<tag>-vcpkg-ports.tar.gz`), and a standalone multi-platform Java JAR (`peripherallink-<tag>.jar`).
3. **`PeripheralLink-Virtualization`** (`v0.6.1`, Project B): Windows drivers (MSBuild `/W4 /WX`, `/analyze`, `InfVerif /v /u`, `Inf2Cat`, CodeQL, hosted `windows-2025` & Server 2025 Eval KVM rig loads; unsigned release archives), Linux adapters (`PTY`/`veth`/`netem` + `pl_vtty` + KVM guest scripts), QEMU QMP orchestration. Consumes the same `PeripheralLinkContract` package.
4. **`PeripheralLink-Provider-Rfc2217`** (`v0.2.5`, Out-of-Tree Extension Proof): Compiles exclusively against public header `pl/extension_abi.h` (Extension ABI v1/v2; `PlUsbEndpointVTableV1` unchanged from `v0.1.2`).

Release builds pin sibling checkouts via committed `siblings.lock` files (`repo`, `tag`, `sha`); push/PR CI on `main` tests against `main`.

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

Aligned with the recorded host and GitHub Actions toolchain matrix (`docs/VERIFICATION.md`):

| Platform | Architecture | Compilers & Versions | Recorded Verification (`docs/VERIFICATION.md`) | Configured (Not Run) / Blocked Scope |
|---|---|---|---|---|
| **Windows 10 / 11 / Server 2025** | `x86_64` | MSVC `19.52.37029` (`windows-2025` CI & local), Clang `23.1.6` (local), OpenJDK `17` (CI) / `21` (local) (`--release 8` bytecode) | MSVC x64 Release (`9/9` CTest incl. `cli_active_probe`, CLI, `pl-studio --capture-screenshots` on `windows-2025`, MCP E2E, Python V2 TCP oracle, 64-bit JNI); MSVC x64 PE `6.01` Win7-targeted build (never run on Win7); Clang `23.1.6` x64 ASan+UBSan local (`8/8` `v0.1.0`) | **Configured but not run:** MSVC `/fsanitize=address`, MSVC `/analyze`, `clang-tidy`. **Blocked:** Bare Windows 7 VM runtime execution; LSan on Windows Clang. |
| **Windows 10 / 11 / Server 2025** | `x86` (32-bit) | MSVC `19.52.37029` (`x86` toolset, `windows-2025` CI) | MSVC x86 Modern & Win7-targeted PE `6.01` (`/MT`, `/arch:SSE2`; never run on Win7) in CI (`9/9` CTest, MCP E2E, Python V2 TCP oracle) | **Configured but not run:** `x86` ASan, `winvista-x86-legacy`, `winxp-x86-legacy` (`v141_xp`/MinGW-w64). **Blocked:** 32-bit JVM runtime JNI execution; Win7/XP bare-OS VM runtime. |
| **Linux (Ubuntu 24.04 CI / 26.04 WSL2)** | `x86_64` | GCC `13.3.0` (CI) / `15.2.0` (WSL2), Clang `19.1.1` (CI) | GCC `linux-x64-modern` & `linux-x64-legacy` static (`9/9` CTest + V2 TCP oracle); Clang 19 ASan + fatal UBSan (`9/9` + V2 TCP oracle), 3x60s push fuzz + 3x10m scheduled `fuzz.yml` (`49156620038`), and report-only `llvm-cov-19`; CI live V3 PTY & two-namespace `veth` (`49089519845`); **CI live V4 native Linux `usbfs` over KVM `6.12.122` KASAN+UBSAN+lockdep (`50207577452`, ConfigFS `sslb`/`printer`/`acm`)** | **Configured but not run:** TSan, `gcov`. **Open:** SDK Linux BT/Wi-Fi backends, `pl_vtty`, live QEMU. |
| **macOS 15** | `arm64` / `x86_64` | AppleClang `17.0.0` (CI `macos-15` & `macos-15-intel`) | CI `macos-arm64-modern` (`arm64`, `13.3+`) and `macos-x86_64-legacy` (`x86_64`, `11.0+`): `9/9` CTest + Python V2 TCP oracle headless | **Configured but not run:** `macos-universal` fat binary. **Blocked / Unsupported:** macOS CoreBluetooth/IOKit/CoreWLAN hardware bindings; macOS `10.15` Catalina (`std::stop_token` requires `11.0+` under Xcode 16.4 SDK). |
| **Windows / Linux** | `arm64` | Linux `aarch64` GCC cross-preset only (not run); Windows ARM64 not in presets or CI | **None recorded** | **Configured but not run:** `linux-aarch64` cross-preset. **Not configured / Blocked:** Windows ARM64 (no preset, no CI job, no ARM64 host). |

---

## 4. WDK & Kbuild Integration Boundaries (Project B)

Kernel build systems are intentionally decoupled from the user-mode CMake graph so user-mode builds succeed cleanly without kernel toolchains installed:

### 4.1 Windows Drivers (`PeripheralLink-Virtualization/windows/`)
- **CI Toolchain:** Microsoft NuGet WDK `10.0.26100.6584` (`KMDF 1.33`, `UMDF 2.33`, `UdeCx 1.1`, `NetAdapterCx 2.5`), MSBuild `.vcxproj` `/W4 /WX`, MSVC `/analyze`, `InfVerif /v /u`, `Inf2Cat`, CodeQL (`mustfix.qls`, `recommended.qls`), unsigned release binaries.
- **Drivers:**
  - `pl_vserial_umdf` — UMDF `2.33` virtual paired COM driver (`pl_vserial.dll` built `/W4 /WX`, `InfVerif /v /u`, `Inf2Cat`, `0` `/analyze`/CodeQL findings; loaded on hosted `windows-2025` with the framework verifier enabled `49080355806`, passing `HELLO` + `PING`; no COM port yet).
  - `pl_vusb_udecx` — KMDF `1.33` + UdeCx `1.1` virtual USB host controller (`pl_vusb.sys`, built/analyzed/packaged; loaded hosted `49080355806` & KVM `49073090586` under Driver Verifier; controller only, no child device yet).
  - `pl_vhid_vhf` — KMDF `1.33` + VHF virtual HID fixture (`pl_vhid.sys`, built/analyzed/packaged; loaded hosted `49080355806` & KVM `49073090586` under Driver Verifier; `SUBMIT_INPUT` only, no readback yet).
  - `pl_vnet_netadaptercx` — KMDF `1.33` + NetAdapterCx `2.5` virtual network adapter (`pl_vnet.sys`, built/analyzed/packaged; loaded hosted `49080355806` & KVM `49073090586` under Driver Verifier; completes TX packets without forwarding yet).
- **Contract Inclusion:** Consumes `PeripheralLink-Contract/include/` headers strictly in freestanding C11 mode (`/TC`) — zero C++ runtime, zero hosted headers.
- **Runtime Status:** Hosted `windows-2025` loads all 4 drivers with the framework verifier enabled (`49080355806`), and Server 2025 Eval KVM guests load the 3 KMDF drivers under Driver Verifier (`49073090586` on PR #12 head `2a60fc7` = `main` `1512dbb`); no payload or class data has crossed any driver yet. Release archives ship **unsigned** binaries only.

### 4.2 Linux Virtualization & Kernel Modules (`PeripheralLink-Virtualization/linux/`)
- **User-Mode Orchestration (MIT License):** CMake C++23/C11 adapters driving built-in kernel subsystems first (`PTY`, `netns`/`veth`/`TUN`/`tc netem`, `dummy_hcd` + Gadget ConfigFS + FunctionFS + USB/IP, `hci_vhci`, `mac80211_hwsim` + `hostapd`/`wpa_supplicant`, `parport`/`ppdev`).
- **Optional Out-of-Tree Kernel Modules (`GPL-2.0-only`):** Built solely via standard Linux **Kbuild** (`make -C /lib/modules/$(uname -r)/build M=$(pwd) modules`), declaring `MODULE_LICENSE("GPL")`, target kernel series `6.x` (no assumed in-kernel ABI stability), and strictly isolated from MIT user-mode targets so no GPL-only kernel symbol license violation can occur.

---

## 5. Build & Verification Gates

> **Status Note:** Standard free GitHub-hosted CI pipelines enforce the Windows (`windows-2025` `x64`/`x86`, Modern & Win7-targeted `6.01` + `pl-studio` screenshot capture), Linux (`ubuntu-24.04` GCC Modern/Static, `veth`/PTY V3, Clang 19 ASan+fatal UBSan, 3x60s push / 3x10m scheduled `libFuzzer`, report-only `llvm-cov-19`), and macOS 15 (`arm64` `13.3+` & `x86_64` `11.0+`) matrix, while release workflows publish workflow-built archives, build-derived CycloneDX 1.5 SBOMs, `SHA256SUMS.txt`, and SLSA build-provenance attestations. Static analysis (`clang-tidy`, MSVC `/analyze` in SDK) and TSan remain unrun; privileged Windows/Linux driver & subsystem rigs run in `PeripheralLink-Virtualization`.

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
     - Any real hardware vendor/product name matched by the externalized `--denylist` file (excluding standard OS/IETF/IEEE/USB-IF/toolchain identifiers and the project-defined random RFC 4122 v4 BLE Wi-Fi Provisioning Service UUID `7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3`).
     - Any SHA-256 digest in a Markdown file of the working tree that has not 64 digits.
     - Any private keys (`-----BEGIN ... PRIVATE KEY-----`), API tokens, signing certificates (`.pfx`/`.p12`), or hardcoded real credentials.
8. **License & Dependency Pinning Gate:** Verifies every dependency against the vetted manifest and verifies `GPL-2.0-only` code stays strictly isolated inside Linux kernel module directories.
9. **SBOM & Packaging Gate:** Generates CycloneDX 1.5 JSON SBOM and verifies reproducible package install/uninstall smoke test.
10. **Hosted-CI Honesty Rule:** Privileged virtualization, WDK driver loading, Driver Verifier, KASAN/lockdep, and QEMU V4 suites execute ONLY inside isolated disposable virtual machines launched by dedicated CI rigs (`ubuntu-24.04` `/dev/kvm` booting pinned Linux `6.12.123` LTS and Windows Server 2025 Evaluation KVM guests, plus hosted `windows-2025` running WDF framework verifier only in `PeripheralLink-Virtualization`). Standard hosted CI workflows MUST NEVER claim to have executed kernel/driver tests they skipped.
11. **Repeated Under-Load Reliability Gate (`repeat-tests.yml`) & Pre-Push Gate (`scripts/check_and_push.py`):**
    - `.github/workflows/repeat-tests.yml` runs `scripts/test_cli_*.py` and `scripts/test_python_package.py --heavy` repeatedly against packaged release binaries and wheels (from a published tag or a `release.yml` run ID) across all six release runner images (`ubuntu-24.04`, `ubuntu-22.04`, `ubuntu-24.04-arm`, `macos-15`, `windows-2025`, `windows-2022`). Two jobs run per Linux image (`serve-proxy`, `rest-python`; four parallel copies each) and three per Windows image (`serve-proxy`, `rest`, `python`; two parallel copies each). On `windows-2022` `test_cli_rules.py` also has a job of its own, which fails below ten rounds. macOS has one job with everything, in a run of its own (`machines: macos`), which is cancelled when no machine comes within 20 minutes. All run with `scripts/hold_processor.py` plus busy loops on Linux and per-CPU busy loops on Windows and macOS. Each job stops starting new rounds before its wall-clock budget expires (45 minutes for a full soak, 10 minutes before a dry run, or 1 round with optional `--live-release` README verification after publication). Zero failures across `n` rounds establishes only that a test fails less often than about `3/n`.
    - `scripts/check_and_push.py` runs the full-history hygiene scan (requiring a non-empty external denylist), README version freshness, ABI compatibility against the latest release, short CI self-tests, and syntax-only C++23 checks on changed source files before invoking `git push`.

---

## 6. Release Packaging, SBOM, Checksums & Honest Signing Disclaimers

### 6.1 Versioning & Artifact Layout

- Each repository uses independent Semantic Versioning (`MAJOR.MINOR.PATCH`).
- Release archives contain:
  - Compiled libraries (`peripherallink`, `peripherallink_contract`; Windows ships default `/MD` in `lib/` and static `/MT` in `lib/mt/`, Linux builds on `ubuntu-22.04` with static `libgcc`/`libstdc++`, macOS builds for `arm64` `13.3+`), public C++23 & C11 headers, exported `PeripheralLinkConfig.cmake`, `PeripheralLinkConfigVersion.cmake`, `PeripheralLinkTargets.cmake`, and `PeripheralLinkContractConfig.cmake`, `pl-cli`, `pl-mcp-server`, `peripherallink_jni` (`.dll`/`.so`/`.dylib`), and `bindings/java/src/` for `windows-x64`, `linux-x64`, and `macos-arm64` (`pl-studio` builds in `ci.yml` / local Windows presets)
  - Built-in device schemas, generic profiles, reference-device (`PL-REF-LP1`) profile & models
  - Driver source/INF packages (`PeripheralLink-Virtualization`) + QEMU guest build/fetch scripts (never redistributing proprietary or third-party OS images)
  - **`sbom-peripherallink.cdx.json`** (build-derived CycloneDX 1.5 JSON SBOM capturing `siblings.lock`, archive SHA-256 hashes, and `dumpbin`/`ldd`/`otool` dynamic dependencies)
  - **`SHA256SUMS.txt`** covering every asset in the release
  - **`NOTICE.txt`** (MIT License across all four repositories; any future out-of-tree Linux `.ko` calling `EXPORT_SYMBOL_GPL` must be separately licensed `GPL-2.0-only`) plus GitHub SLSA build-provenance attestations (`actions/attest-build-provenance@v2`).
- **Zero Secrets Invariant:** No signing keys, passwords, certificates, or non-public internal records may ever enter any archive, repository commit, or log.

### 6.2 Honest Signing & Certification Disclaimers

PeripheralLink and PeripheralLink-Virtualization explicitly disclose:
1. **No Driver Signing Obtained:** Windows drivers in `PeripheralLink-Virtualization` are **unsigned source/test artifacts**. Neither EV Authenticode code signing, Microsoft Attestation Signing, nor WHQL/HLK certification has been obtained. Installing Windows drivers requires a **disposable test VM with test-signing enabled** using locally generated ephemeral test certificates, or future owner-obtained production signing prior to any non-VM deployment.
2. **No Hardware/Standards Certification Claimed:** No USB-IF compliance certification, Bluetooth SIG qualification, Wi-Fi Alliance certification, or regulatory RF approval is claimed.
3. **No Publication Without Owner Approval:** All commits and release packages remain strictly local until reviewed and published by the repository owner (Section 2.3 & 18.3).
