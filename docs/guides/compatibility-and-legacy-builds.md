# Modern & Legacy Operating System / Architecture Compatibility Guide

PeripheralLink is engineered for **dual-track compatibility**: full modern builds for contemporary OSes and architectures alongside clean, self-contained **legacy compatibility builds** for older Windows, Linux, and macOS platforms commonly encountered in industrial, retail, laboratory, and embedded peripheral fleets.

---

## 1. Compatibility Matrix (Modern + Legacy)

| Platform Track | Target OS & Minimum Version | Architecture(s) | CMake Preset / Build Flags | Runtime & API Compatibility Strategy | Host / CI Status |
|---|---|---|---|---|---|
| **Windows Modern** | Windows 10 (1809+) / Windows 11 / Server 2019–2025 | `x64`, `x86`, `ARM64` | `release` (`-DCMAKE_BUILD_TYPE=Release`) | Dynamic MSVC CRT (`/MD`), native Win32/Winsock2/SetupAPI/WinSpool/GDI+, dynamic `wlanapi.dll` & `CancelIoEx` | **Verified locally on host (`x64` only, 8/8 CTest + Clang 23 ASan+UBSan 8/8 CTest; see `docs/VERIFICATION.md`); `x86` and `ARM64` are configured in presets/CI workflows (not run locally; CI has never run)** |
| **Windows 7 SP1 Legacy** | Windows 7 SP1 / Server 2008 R2 SP1 | `x64`, `x86` (`/arch:SSE2`) | `win7-x64-legacy`, `win7-x86-legacy` (`-DPL_LEGACY_TARGET=win7 -DPL_STATIC_RUNTIME=ON`) | `_WIN32_WINNT=0x0601`, PE Subsystem `6.01`, static `/MT` CRT (avoids VCRUNTIME redistributable dependency), dynamic `wlanapi.dll`, `GetIpNetTable2` -> `GetIpNetTable`, `CancelIoEx` -> `CancelIo`, Winsock `select()` (no direct `WSAPoll`/`inet_pton`/`inet_ntop` calls in source) | **Configured in CMake presets only (not run or recorded in `docs/VERIFICATION.md`; CI has never run); live Win7 VM execution blocked (no Win7 VM provisioned; dry-run recipe in `lab-provisioning/`)** |
| **Windows Vista / XP Legacy** | Windows Vista SP2 (`6.00`) / Windows XP SP3 (`5.01`) / Server 2003 | `x86` (32-bit) | `winvista-x86-legacy`, `winxp-x86-legacy` (`-DPL_LEGACY_TARGET=winxp -DPL_STATIC_RUNTIME=ON`) | Dynamic Win32 fallback paths in SDK and RFC 2217 plugin (`CancelIo` fallback, `GetIpNetTable` fallback, `select()`, portable IPv4 parser/formatter). Requires legacy `v141_xp` (VS 2017) or MinGW-w64 (`win32` threads + `msvcrt`) toolchain for true XP CRT binary compatibility (MSVC 19.5x CRT targets Windows 10+ runtime). | **Configured in CMake presets only (no Vista/XP build or import-table check is recorded in `docs/VERIFICATION.md`; CI has never run); legacy `v141_xp`/MinGW-w64 compile & XP VM test blocked on current host** |
| **Linux Modern** | Ubuntu 22.04–26.04, Debian 12+, Fedora 39+, RHEL 9+ | `x86_64`, `aarch64` | `release` / `linux-aarch64` (`GCC 13+` / `Clang 17+`) | Standard POSIX (`termios`, `ioctl`, `ppdev`, `poll`, `dlopen`, `pthread`), zero external runtime deps | **Verified locally (`x86_64` GCC 15.2 in WSL2 Ubuntu 26.04 + live V3 PTY/netns; see `docs/VERIFICATION.md`); `aarch64` cross-preset configured but not run (CI has never run)** |
| **Linux Legacy** | Ubuntu 18.04/20.04, Debian 10/11, CentOS/RHEL 7/8, Alpine (`musl`) | `x86_64`, `i686` (32-bit), `armv7l` (`armhf`), `aarch64` | `linux-x64-legacy`, `linux-i686-legacy`, `linux-armhf-legacy` (`-DPL_STATIC_RUNTIME=ON`) | Links `-static-libgcc -static-libstdc++` for older distro C++ runtime environments; build inside target glibc container/VM (e.g., Debian 10 / Rocky 8 / manylinux_2_28) to pin minimum glibc symbol versions; `PeripheralLink-Contract` is freestanding C11 with zero libc dependency. | **Configured in CMake presets only (not run or recorded in `docs/VERIFICATION.md`; CI has never run); `i686`/`armhf`/`musl` VM recipes prepared in `lab-provisioning/` (not provisioned)** |
| **macOS Modern & Legacy** | Modern: macOS 12–15 (`arm64` + `x86_64` Universal); Legacy: macOS 10.15 Catalina / 11 Big Sur (`x86_64`) | `arm64`, `x86_64` | `macos-universal`, `macos-x86_64-legacy` (`CMAKE_OSX_DEPLOYMENT_TARGET=10.15`) | Pure POSIX + standard C++23 runtime (`clang++` AppleClang / LLVM); zero Cocoa/CoreBluetooth hard runtime link crash on headless macOS | **Configured in GitHub Actions CI matrix (`macos-14` ARM64 + `macos-13` Intel; CI has never run); `blocked` locally (no macOS host)** |
| **Java JNI Binding** | Java 8 (LTS) through Java 21+ | Windows `x64` & `x86`, Linux `x64` | `javac --release 8` + `peripherallink_jni.{dll,so}` | Compiled strictly against `--release 8` bytecode; intended for Java 8 JREs as well as modern JDK 17/21 | **Verified locally on Windows `x64` only (`javac --release 8`, live OpenJDK 21 `x64` with `peripherallink_jni.dll`; see `docs/VERIFICATION.md`); 32-bit `x86` JVM runtime is `blocked` (no 32-bit JVM on host), and 32-bit `x86` / Win7-legacy / Linux JNI builds are not recorded** |
| **Wire Contract (`PeripheralLink-Contract`)** | Freestanding C11 (kernel & bare-metal safe) | All little- and big-endian 32/64-bit targets (`x86`, `x64`, `ARM`, `ARM64`, `RISC-V`) | `-std=c11 -ffreestanding` | Explicit byte-level LE codecs, zero heap, zero libc, zero struct padding assumptions | **Verified locally in freestanding C11 under Clang 23 (`-ffreestanding -Werror -Wconversion` + ASan/UBSan) and GCC 15.2 (`-ffreestanding -Werror -Wconversion`) (see `PeripheralLink-Contract/docs/VERIFICATION.md`); C99 and 32-bit `x86` builds are not recorded** |

---

## 2. Dynamic Runtime Fallbacks Implemented for Legacy Windows

To avoid static imports of newer Win32 APIs when targeting Windows 7 SP1, Windows Server Core (no WLAN feature), Windows Vista, and Windows XP SP3 (when compiled with a legacy CRT such as `v141_xp` or MinGW-w64):

1. **`wlanapi.dll` (Wi-Fi Enumeration):** Removed from static link libraries; loaded dynamically via `LoadLibraryW(L"wlanapi.dll")` + `GetProcAddress` in `src/providers/wifi/wifi_provider.cpp`. Missing `wlanapi.dll` gracefully falls back to virtual Wi-Fi providers without crashing startup.
2. **`CancelIoEx` (`kernel32.dll`):** Resolved dynamically in `include/pl/win_compat.hpp`; uses `CancelIoEx(handle, &ov)` on Vista/7/8/10/11 and falls back cleanly to `CancelIo(handle)` on Windows XP / Server 2003.
3. **`GetIpNetTable2` / `FreeMibTable` (`iphlpapi.dll`):** Resolved dynamically in `src/protocols/protocols.cpp`; falls back cleanly to Windows 2000/XP `GetIpNetTable` when unavailable.
4. **Winsock `select()` & Portable IPv4 Codec:** Replaced all Vista-only `WSAPoll`, `inet_pton`, and `inet_ntop` calls across `PeripheralLink` and `PeripheralLink-Provider-Rfc2217` with Winsock2 `select()` (supported since Windows 98 / NT 4.0) and pure byte-level IPv4 helpers.

---

## 3. Reproducing Modern vs. Legacy Builds Locally

### Windows 7 SP1 Legacy x64 & x86 (Static `/MT` CRT, Subsystem `6.01`)
```powershell
# From VS x64 Native Tools Command Prompt:
cmake --preset win7-x64-legacy
cmake --build --preset win7-x64-legacy
ctest --test-dir build/win7-x64-legacy --output-on-failure
dumpbin /HEADERS /IMPORTS build\win7-x64-legacy\pl-cli.exe

# From VS x86 Native Tools Command Prompt:
cmake --preset win7-x86-legacy
cmake --build --preset win7-x86-legacy
ctest --test-dir build/win7-x86-legacy --output-on-failure
```

### Legacy Windows 7 SP1 & XP SP3 Toolchain Note (Unrecorded — Inspect with `dumpbin`)
PeripheralLink's source avoids static references to `wlanapi.dll`, `WSAPoll`, `inet_pton`, `inet_ntop`, `CancelIoEx`, and `GetIpNetTable2` through dynamic loading and Winsock `select()`. Note that Visual Studio 2022/2026 (`MSVC 19.4x–19.5x`) Universal CRT / C++ standard library (`std::mutex`) imports `WaitOnAddress` (`api-ms-win-core-synch-l1-2-0.dll`, Windows 8+) even under `/MT`. Therefore:
- For **true bare Windows 7 SP1 binary execution**, build the `win7-x64-legacy` / `win7-x86-legacy` preset with **VS 2019 `v142` (14.29)** or **MinGW-w64** (`x86_64-w64-mingw32-g++` / `i686-w64-mingw32-g++ -static`).
- For **true Windows XP SP3 binary execution**, build the `winxp-x86-legacy` preset with **VS 2017 `v141_xp`** (`-T v141_xp -A Win32`) or **MinGW-w64 targeting `msvcrt`**.

**Verification status:** No `win7-x64-legacy`, `win7-x86-legacy`, `winvista-x86-legacy`, `winxp-x86-legacy`, `v142`, `v141_xp`, or MinGW-w64 build or `dumpbin` check has been executed or recorded in `docs/VERIFICATION.md`; compile compatibility and PE imports on those toolchains remain unverified.

### Legacy Linux (`x86_64` Static `libstdc++`, `i686`, `armhf`)
```bash
# Static libgcc/libstdc++ on x86_64 (for older Linux distros):
cmake --preset linux-x64-legacy
cmake --build --preset linux-x64-legacy
ctest --test-dir build/linux-x64-legacy --output-on-failure
```
For glibc 2.17 (CentOS 7) or glibc 2.28 (Debian 10 / RHEL 8) binary portability, invoke the same preset inside the target legacy Linux container/VM (see `PeripheralLink-Virtualization/lab-provisioning/provision-legacy-vms.ps1`).
