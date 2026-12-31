# Modern & Legacy Operating System / Architecture Compatibility Guide

PeripheralLink is engineered for **dual-track compatibility**: full modern builds for contemporary OSes and architectures alongside clean, self-contained **legacy compatibility builds** for older Windows, Linux, and macOS platforms commonly encountered in industrial, retail, laboratory, and embedded peripheral fleets.

---

## 1. Compatibility Matrix (Modern + Legacy)

| Platform Track | Target OS & Minimum Version | Architecture(s) | CMake Preset / Build Flags | Runtime & API Compatibility Strategy | Host / CI Status |
|---|---|---|---|---|---|
| **Windows Modern** | Windows 10 (1809+) / Windows 11 / Server 2019–2025 | `x64`, `x86` (Windows ARM64 is not configured in CMake presets or CI) | `release` (`-DCMAKE_BUILD_TYPE=Release`) | Dynamic MSVC CRT (`/MD`), native Win32/Winsock2/SetupAPI/WinSpool/GDI+, dynamic `wlanapi.dll` & `CancelIoEx` | **Verified in `windows-2025` CI (`x64` & `x86`, MSVC `19.52`, `9/9` CTest + MCP E2E + Python V2 TCP oracle + `pl-studio --capture-screenshots` on `x64`) and locally (`x64` `9/9` CTest; see `docs/VERIFICATION.md`)** |
| **Windows 7 Target Profile** | Targeted for Windows 7 SP1 / Server 2008 R2 SP1 | `x64`, `x86` (`/arch:SSE2`) | `win7-x64-legacy`, `win7-x86-legacy` (`-DPL_LEGACY_TARGET=win7 -DPL_STATIC_RUNTIME=ON`) | `_WIN32_WINNT=0x0601`, PE Subsystem `6.01`, static `/MT` CRT (avoids VCRUNTIME redistributable dependency), dynamic `wlanapi.dll`, `GetIpNetTable2` -> `GetIpNetTable`, `CancelIoEx` -> `CancelIo`, Winsock `select()` (no direct `WSAPoll`/`inet_pton`/`inet_ntop` calls in source) | **Built targeting Windows 7 (PE Subsystem `6.01`, static `/MT`, `9/9` CTest + MCP E2E + Python V2 TCP oracle verified on `windows-2025` CI for `x64` & `x86`); never run on Windows 7 (`blocked`, see Section 3 CRT note)** |
| **Windows Vista / XP Legacy** | Windows Vista SP2 (`6.00`) / Windows XP SP3 (`5.01`) / Server 2003 | `x86` (32-bit) | `winvista-x86-legacy`, `winxp-x86-legacy` (`-DPL_LEGACY_TARGET=winxp -DPL_STATIC_RUNTIME=ON`) | Dynamic Win32 fallback paths in SDK and RFC 2217 plugin (`CancelIo` fallback, `GetIpNetTable` fallback, `select()`, portable IPv4 parser/formatter). Requires legacy `v141_xp` (VS 2017) or MinGW-w64 (`win32` threads + `msvcrt`) toolchain for true XP CRT binary compatibility (MSVC 19.5x CRT targets Windows 10+ runtime). | **Configured in CMake presets only (not built in CI or recorded in `docs/VERIFICATION.md`); legacy `v141_xp`/MinGW-w64 compile & Vista/XP VM execution remain `blocked`** |
| **Linux Modern** | Ubuntu 22.04–26.04, Debian 12+, Fedora 39+, RHEL 9+ | `x86_64`, `aarch64` | `linux-x64-modern`, `clang-san`, `clang-fuzz`, `linux-aarch64` (`GCC 13+` / `Clang 19+`) | Standard POSIX (`termios`, `ioctl`, `ppdev`, `poll`, `dlopen`, `pthread`), zero external runtime deps | **Verified in CI (`x86_64` GCC `13.3.0` `8/8` + V2 TCP oracle; Clang `19.1.1` ASan+UBSan `8/8` + V2 TCP oracle & 3-target libFuzzer smoke) and locally (WSL2 GCC `15.2` + live V3 PTY/netns); `aarch64` cross-preset configured, not run** |
| **Linux Legacy** | Ubuntu 18.04/20.04, Debian 10/11, CentOS/RHEL 7/8, Alpine (`musl`) | `x86_64`, `i686` (32-bit), `armv7l` (`armhf`), `aarch64` | `linux-x64-legacy`, `linux-i686-legacy`, `linux-armhf-legacy` (`-DPL_STATIC_RUNTIME=ON`) | Links `-static-libgcc -static-libstdc++` for older distro C++ runtime environments; build inside target glibc container/VM (e.g., Debian 10 / Rocky 8 / manylinux_2_28) to pin minimum glibc symbol versions; `PeripheralLink-Contract` is freestanding C11 with zero libc dependency. | **`linux-x64-legacy` verified in CI (`ubuntu-24.04` GCC `13.3.0`, static `libgcc`/`libstdc++`, `8/8` CTest + V2 TCP oracle); `i686`/`armhf`/`musl` presets configured only & legacy-glibc VM recipes in `lab-provisioning/` not provisioned** |
| **macOS Modern & Legacy** | Modern: macOS 13.3+ (`arm64`); Legacy: macOS 11.0+ Big Sur (`x86_64`) | `arm64`, `x86_64` | `macos-arm64-modern` (`13.3`), `macos-x86_64-legacy` (`11.0`), `macos-universal` (`12.0`) | Pure POSIX + standard C++23 runtime (`clang++` AppleClang with `-fexperimental-library`); zero Cocoa/CoreBluetooth hard runtime link crash on headless macOS. Note: macOS `10.15` Catalina is incompatible with Xcode 16.4 SDK (`std::stop_token` requires macOS `11.0+`). | **Verified headless in CI on `macos-15` (`macos-arm64-modern`) and `macos-15-intel` (`macos-x86_64-legacy`, AppleClang `17.0.0`, `8/8` CTest + Python V2 TCP oracle); `macos-universal` configured/not run; CoreBluetooth/IOKit/CoreWLAN hardware bindings remain `blocked`** |
| **Java JNI Binding** | Java 8 bytecode (`--release 8`) run only on JDK 17 & 21 `x64` | Windows `x64` (verified); Windows `x86` & Linux `x64` (configured) | `javac --release 8` + `peripherallink_jni.{dll,so}` | Compiled with `javac --release 8` bytecode; run only on OpenJDK 17 (CI) & OpenJDK 21 (local) `x64` | **Verified on Windows `x64` (`javac --release 8`, OpenJDK `17` x64 in CI & OpenJDK `21` x64 locally with `peripherallink_jni.dll`; see `docs/VERIFICATION.md`); 32-bit `x86` JVM, Java 8 JRE, Linux, and Windows 7-targeted JNI runtime runs are blocked/unrun** |
| **Wire Contract (`PeripheralLink-Contract`)** | Freestanding C99 / C11 (kernel & bare-metal safe) | All little- and big-endian 32/64-bit targets (`x86`, `x64`, `ARM`, `ARM64`, `RISC-V`) | `-std=c99` / `-std=c11 -ffreestanding` | Explicit byte-level LE codecs, zero heap, zero libc, zero struct padding assumptions | **Verified in CI & locally in freestanding C99 and C11 (`-Werror -Wconversion`) across Linux GCC/Clang (incl. ASan+UBSan + 25,000-run libFuzzer smoke), Windows MSVC `x64` & `x86`, and macOS 15 AppleClang (`PeripheralLink-Contract/docs/VERIFICATION.md`)** |

---

## 2. Dynamic Runtime Fallbacks Implemented for Legacy Windows

To avoid static imports of newer Win32 APIs when targeting Windows 7 SP1 or Windows Server Core (no WLAN feature), PeripheralLink builds for Windows 7 PE `6.01` with dynamic fallback loading and includes source-level fallback paths for older Win32 APIs (built for Windows 7/Vista/XP target profiles; never run on Windows 7, Vista, or XP):

1. **`wlanapi.dll` (Wi-Fi Enumeration):** Removed from static link libraries; loaded dynamically via `LoadLibraryW(L"wlanapi.dll")` + `GetProcAddress` in `src/providers/wifi/wifi_provider.cpp`. Missing `wlanapi.dll` gracefully falls back to virtual Wi-Fi providers without crashing startup.
2. **`CancelIoEx` (`kernel32.dll`):** Resolved dynamically in `include/pl/win_compat.hpp`; uses `CancelIoEx(handle, &ov)` on Vista/7/8/10/11 and falls back in source to `CancelIo(handle)` for older Win32 target profiles (never run on Windows XP / Server 2003).
3. **`GetIpNetTable2` / `FreeMibTable` (`iphlpapi.dll`):** Resolved dynamically in `src/protocols/protocols.cpp`; falls back in source to `GetIpNetTable` when `GetIpNetTable2` is unavailable (built for Windows 7 PE `6.01`; never run on Windows 2000, XP, or 7).
4. **Winsock `select()` & Portable IPv4 Codec:** Replaced all Vista-only `WSAPoll`, `inet_pton`, and `inet_ntop` calls across `PeripheralLink` and `PeripheralLink-Provider-Rfc2217` with Winsock2 `select()` (supported since Windows 98 / NT 4.0) and pure byte-level IPv4 helpers.

---

## 3. Reproducing Modern vs. Legacy Builds Locally

### Windows 7 SP1 Legacy x64 & x86 (Static `/MT` CRT, Subsystem `6.01`)
<!-- pl-not-run: builds from a checkout with Visual Studio for x64 and for x86; the matrix job windows-extended of ci.yml does it -->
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

### Legacy Windows 7 SP1 & XP SP3 Toolchain Note (Inspect with `dumpbin`)
PeripheralLink's source avoids static references to `wlanapi.dll`, `WSAPoll`, `inet_pton`, `inet_ntop`, `CancelIoEx`, and `GetIpNetTable2` through dynamic loading and Winsock `select()`. Note that Visual Studio 2022/2026 (`MSVC 19.4x–19.5x`) Universal CRT / C++ standard library (`std::mutex`) imports `WaitOnAddress` (`api-ms-win-core-synch-l1-2-0.dll`, Windows 8+) even under `/MT`. Therefore:
- For **true bare Windows 7 SP1 binary execution**, build the `win7-x64-legacy` / `win7-x86-legacy` preset with **VS 2019 `v142` (14.29)** or **MinGW-w64** (`x86_64-w64-mingw32-g++` / `i686-w64-mingw32-g++ -static`).
- For **true Windows XP SP3 binary execution**, build the `winxp-x86-legacy` preset with **VS 2017 `v141_xp`** (`-T v141_xp -A Win32`) or **MinGW-w64 targeting `msvcrt`**.

**Verification status:** `win7-x64-legacy` and `win7-x86-legacy` are built targeting Windows 7 (PE Subsystem `6.01`, static `/MT`), pass `9/9` CTest + MCP E2E + Python V2 TCP oracle under MSVC `19.52` on `windows-2025` CI (`docs/VERIFICATION.md`), and have never run on Windows 7. `winvista-x86-legacy`, `winxp-x86-legacy`, `v142`, `v141_xp`, MinGW-w64 builds, and live runtime execution on Windows 7/Vista/XP remain unverified/blocked.

### Legacy Linux (`x86_64` Static `libstdc++`, `i686`, `armhf`)
<!-- pl-not-run: builds the whole project from a checkout; the job linux-extended of ci.yml does it -->
```bash
# Static libgcc/libstdc++ on x86_64 (for older Linux distros):
cmake --preset linux-x64-legacy
cmake --build --preset linux-x64-legacy
ctest --test-dir build/linux-x64-legacy --output-on-failure
```
For glibc 2.17 (CentOS 7) or glibc 2.28 (Debian 10 / RHEL 8) binary portability, invoke the same preset inside the target legacy Linux container/VM (see `PeripheralLink-Virtualization/lab-provisioning/provision-legacy-vms.ps1`).
