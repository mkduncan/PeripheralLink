# PeripheralLink (`v0.16.0`)

**Pre-1.0 vendor-neutral C++23 hardware connectivity SDK, deterministic multi-interface simulator, CLI, Studio viewer, Java 8 bytecode JNI binding, Python package, and policy-gated MCP virtual-lab server** spanning Serial, Ethernet/IP, USB, Parallel (IEEE 1284), Bluetooth (Classic & LE GATT), and Wi-Fi — with **zero vendor-specific knowledge** and **zero third-party runtime dependencies**.

> **Status:** Pre-1.0 engineering preview (`v0.16.0`). **License:** [MIT License](LICENSE) (`SPDX: MIT`, Copyright (c) 2026 Michael Duncan).
> **USB Test Identifiers:** Virtual USB profiles and models use [pid.codes](https://pid.codes/1209/0001/) private test IDs (`VID 0x1209`, `PID 0x0001`-`0x000F`). These are **for private testing only, are not unique, and must not be redistributed on physical hardware**.

---

## Five-Minute Start (Download & Use)

Download a prebuilt release archive, verify its SHA-256 checksum, unpack it, and exercise the simulated Reference Label Printer (`PL-REF-LP1`) with zero hardware and zero drivers.

### Linux / macOS

<!-- pl-quickstart:bash -->
```bash
PL_VERSION="${PL_VERSION:-0.16.0}"
if [ "$(uname -s)" = "Darwin" ]; then
  PL_PLATFORM="macos-arm64"
elif [ "$(uname -m)" = "aarch64" ] || [ "$(uname -m)" = "arm64" ]; then
  PL_PLATFORM="linux-arm64"
else
  PL_PLATFORM="linux-x64"
fi
PL_RELEASE_URL="${PL_RELEASE_URL:-https://github.com/mkduncan/PeripheralLink/releases/download/v${PL_VERSION}}"
PL_ARCHIVE="${PL_ARCHIVE_NAME:-peripherallink-v${PL_VERSION}-${PL_PLATFORM}.tar.gz}"

curl -fsSLO "${PL_RELEASE_URL}/${PL_ARCHIVE}"
curl -fsSLO "${PL_RELEASE_URL}/SHA256SUMS.txt"
grep "  ${PL_ARCHIVE}$" SHA256SUMS.txt | (sha256sum -c - 2>/dev/null || shasum -a 256 -c -)

rm -rf pl-sdk && mkdir -p pl-sdk
tar -xzf "${PL_ARCHIVE}" -C pl-sdk

./pl-sdk/bin/pl-cli doctor
./pl-sdk/bin/pl-cli discover
./pl-sdk/bin/pl-cli send sim-tcp:192.0.2.10:9100 "@ID?"
./pl-sdk/bin/pl-cli record session.jsonl sim-tcp:192.0.2.10:9100
./pl-sdk/bin/pl-cli replay session.jsonl sim-tcp:192.0.2.10:9100
./pl-sdk/bin/pl-cli --json fault inject truncated_reply --uri sim-tcp:192.0.2.10:9100 --command "@ID?" --limit-bytes 8
```

### Windows (PowerShell)

<!-- pl-quickstart:powershell -->
```powershell
$ver = "0.16.0"
$baseUrl = if ($env:PL_RELEASE_URL) { $env:PL_RELEASE_URL } else { "https://github.com/mkduncan/PeripheralLink/releases/download/v$ver" }
$archive = if ($env:PL_ARCHIVE_NAME) { $env:PL_ARCHIVE_NAME } else { "peripherallink-v$ver-windows-x64.zip" }

Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archive
Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile "SHA256SUMS.txt"

$expected = (Select-String -Path "SHA256SUMS.txt" -Pattern "  $([regex]::Escape($archive))$" | Select-Object -First 1).Line.Split(" ")[0].ToLower()
$actual = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash.ToLower()
if (-not $expected -or $actual -ne $expected) { throw "SHA-256 mismatch for $archive (expected=$expected actual=$actual)" }

if (Test-Path pl-sdk) { Remove-Item -Recurse -Force pl-sdk }
Expand-Archive -Path $archive -DestinationPath pl-sdk -Force
$cli = (Get-ChildItem -Path pl-sdk -Recurse -Filter "pl-cli.exe" | Select-Object -First 1).FullName

& $cli doctor
& $cli discover
& $cli send sim-tcp:192.0.2.10:9100 "@ID?"
& $cli record session.jsonl sim-tcp:192.0.2.10:9100
& $cli replay session.jsonl sim-tcp:192.0.2.10:9100
& $cli --json fault inject truncated_reply --uri sim-tcp:192.0.2.10:9100 --command "@ID?" --limit-bytes 8
```

### Other Ways to Get It

- **vcpkg** (C++ and C, built from source with your own compiler and settings):

  ```bash
  curl -fsSLO https://github.com/mkduncan/PeripheralLink/releases/download/v0.16.0/peripherallink-v0.16.0-vcpkg-ports.tar.gz
  mkdir overlay-ports
  tar -xzf peripherallink-v0.16.0-vcpkg-ports.tar.gz -C overlay-ports
  vcpkg install peripherallink --overlay-ports=overlay-ports
  ```

  The C++ example below then builds without any other setting.
- **Java**: one file, `peripherallink-v0.16.0.jar`, with the native libraries for Windows x64, Linux x64, Linux ARM64 and Apple silicon inside. See the [Java example](#java-example-jni).
- **Python**: one wheel for each system, which needs no other package. See the [Python example](#python-example).

### A Recorded Device in Place of the Real One

The commands below call `pl-cli` by its name. In each terminal, first go to the folder of the five-minute start and put its `bin` folder on the `PATH`. On Linux and macOS:

<!-- pl-recorded:path-bash -->
```bash
export PATH="$PWD/pl-sdk/bin:$PATH"
```

On Windows (PowerShell):

<!-- pl-recorded:path-powershell -->
```powershell
$env:PATH = "$PWD\pl-sdk\bin;$env:PATH"
```

Then record what your own program and its device say to each other. `192.0.2.10:9100` stands for the address of your device. The program connects to `127.0.0.1:9200` instead of the device; every byte passes on unchanged:

```bash
pl-cli record device.jsonl tcp:192.0.2.10:9100 --proxy --tcp 127.0.0.1:9200
```

Without a device, start the simulated label printer in a second terminal, where it runs for two minutes:

<!-- pl-recorded:simulate -->
```bash
pl-cli simulate 9100 120000 127.0.0.1
```

Record that one instead:

<!-- pl-recorded:record-proxy -->
```bash
pl-cli record device.jsonl tcp:127.0.0.1:9100 --proxy --tcp 127.0.0.1:9200
```

In a third terminal, `pl-cli send` can take the part of your program, here and below:

<!-- pl-recorded:send -->
```bash
pl-cli send tcp:127.0.0.1:9200 "@ID?"
```

It waits for the reply as long as `--timeout` says (2 seconds by default), and exits with `1` if none comes. For a command that the device does not answer, add `--no-reply`, and it ends after 0.2 seconds.

When the program closes its port, or only says that it has finished sending (a TCP half-close), a `tcp:` device is told so once it has all that was sent before. A device that answers only then does so through the proxy too; `replay` does not tell it, so it gives no answer there. Other devices are not told. The recording then ends when the device closes the connection, or when it has been silent for `--timeout` (2 seconds by default), so a long `--timeout` makes the end wait as long; Ctrl+C ends it sooner and keeps what came until then. A device that is not a `tcp:` one, such as a serial or USB device, ends the recording with an error when it takes nothing for `--timeout`, so give a longer one if it can pause, such as a printer without paper.

From then on the recording answers the program, without the device: one client after another, until Ctrl+C.

<!-- pl-recorded:serve-loop -->
```bash
pl-cli serve device.jsonl --tcp 127.0.0.1:9200 --loop
```

A connected program that sends nothing more, or takes nothing more of a reply, for 10 seconds is disconnected; `--timeout <ms>` changes that. What the system has already buffered counts as taken, so a program that reads a large reply slowly needs a `--timeout` longer than its reading takes. A program that sends something else than the recording holds fails with exit code `3`, also if it sends one request too many after the last reply. The device waits for such a request until the program closes the port, over TCP for 0.15 seconds at most, and over UDP until the program has been quiet for a second. Over UDP, the last request once more counts as a repetition, because its reply can have been lost. Over a terminal with `--loop`, an extra request is taken for the first one of the next client.

To test how the program copes with a fault, let the first client meet a device that stays silent; the next one finds it working:

<!-- pl-recorded:serve-fault -->
```bash
pl-cli serve device.jsonl --tcp 127.0.0.1:9200 --loop --fault accept_never_reply --max-activations 1
```

With `pl-cli send` as the program, the first call reports after 2 seconds that no reply came, and the next one prints the answer.

#### Recordings That Fit the Next Run Too

Real devices send clocks, counters, measurements, and checksums that are different each time. Record the same conversation two or more times, and `pl-cli recording allow --learn` finds the fields that change. The example records a virtual printer three times and prints labels in between, because a recording does not change what the virtual printer has counted. The fourth recording, 500 labels later, is then equal:

Linux / macOS:
<!-- pl-recorded:learn-bash -->
```bash
pl-cli virtual create sim-tcp:192.0.2.10:9100 --name lp-old --firmware 1.0.0
printf '@ID?\n@PRINT 1\n@STAT?\n' > job.txt
pl-cli --commands job.txt record run1.jsonl lp-old
pl-cli send lp-old "@PRINT 8"
pl-cli --commands job.txt record run2.jsonl lp-old
pl-cli send lp-old "@PRINT 30"
pl-cli --commands job.txt record run3.jsonl lp-old
pl-cli recording allow --learn run1.jsonl run2.jsonl run3.jsonl --output job.jsonl
pl-cli send lp-old "@PRINT 500"
pl-cli --commands job.txt record run4.jsonl lp-old
pl-cli recording diff job.jsonl run4.jsonl
```

Windows (PowerShell):
<!-- pl-recorded:learn-powershell -->
```powershell
pl-cli virtual create sim-tcp:192.0.2.10:9100 --name lp-old --firmware 1.0.0
"@ID?", "@PRINT 1", "@STAT?" | Set-Content job.txt
pl-cli --commands job.txt record run1.jsonl lp-old
pl-cli send lp-old "@PRINT 8"
pl-cli --commands job.txt record run2.jsonl lp-old
pl-cli send lp-old "@PRINT 30"
pl-cli --commands job.txt record run3.jsonl lp-old
pl-cli recording allow --learn run1.jsonl run2.jsonl run3.jsonl --output job.jsonl
pl-cli send lp-old "@PRINT 500"
pl-cli --commands job.txt record run4.jsonl lp-old
pl-cli recording diff job.jsonl run4.jsonl
```

`--learn` prints each rule with two of the values that it has seen, and writes nothing without `--output`. It finds numbers, clocks, dates, hexadecimal fields, checksums, and parts of a reply that repeat the request. It does not mark what else differs, such as a version number or a word: it names it and exits with `3`. Read the rules before you rely on them, because it only knows what changed between these recordings.

After a firmware update, the comparison finds the one reply that is new, says nothing about the counters, and exits with `3`:

<!-- pl-recorded:diff -->
```bash
pl-cli virtual create sim-tcp:192.0.2.10:9100 --name lp-new --firmware 1.1.0
pl-cli --commands job.txt record new.jsonl lp-new
pl-cli recording diff job.jsonl new.jsonl
```

`diff` compares under the old recording's rules and lists what was added, removed, and changed. It exits with `0` when the two are equal and with `2` for a missing, damaged, or unknown file; `--suggest` proposes rules for fields of the same length. With more than 1,000 changes between two long recordings, it compares them by position and says so.

#### A Program That Asks in Another Order

So far, the program must send what was recorded, in that order. With `--any-order`, each request of the recording may come at any time and as often as the program likes, so one recording serves a program that polls, or many different tests:

<!-- pl-recorded:any-order-serve -->
```bash
pl-cli serve job.jsonl --tcp 127.0.0.1:9200 --loop --any-order
```

In another terminal, ask for the status first, and then print:

<!-- pl-recorded:any-order-send -->
```bash
pl-cli send tcp:127.0.0.1:9200 "@STAT?"
pl-cli send tcp:127.0.0.1:9200 "@PRINT 1"
pl-cli send tcp:127.0.0.1:9200 "@STAT?"
```

If a request was recorded several times, each client gets the answers one after another, and then the last one again, so a status that changed in the recording changes here too. A request that is not in the recording ends the session, names the exchange that is most like it, and makes the exit code `3`. Those that never came are no failure; with `--json`, the result lists them as `unused_requests`. If two requests of the recording fit the same bytes and their rules do not tell which one is meant, `serve` does not start and names both. Over UDP, every sender is a client of its own, and begins again after it was quiet for `--timeout`. The [specification](docs/specs/simulation-and-faults.md) has the details.

If your program asks something that was never recorded, there is no need to record again. With `--ask <device>`, such a request goes to the real device, your program gets its reply, and the recording has both from then on. Start the printer in the first terminal again (`pl-cli simulate`), and in the second one:

<!-- pl-recorded:ask-serve -->
```bash
pl-cli serve device.jsonl --tcp 127.0.0.1:9200 --loop --any-order --ask tcp:127.0.0.1:9100
```

<!-- pl-recorded:ask-send -->
```bash
pl-cli send tcp:127.0.0.1:9200 "@STAT?"
```

`serve` says for each request whether the reply came from the recording or from the device. Stop the printer, and `@STAT?` is still answered. Only a complete reply is added, about a second after its last byte, and one that holds credentials only with `--keep-credentials`. The device has to be the one that was recorded; to ask another one, add `--accept-other-device`.

#### A Device That Takes Its Time

`serve` answers at once, and a real device does not. With `--recorded-times`, each reply comes as long after its request as it did in the recording, so you see whether your program waits long enough:

<!-- pl-recorded:times-serve -->
```bash
pl-cli serve device.jsonl --tcp 127.0.0.1:9200 --loop --recorded-times
```

`--speed 10` makes everything ten times faster, and `--speed 0.5` takes twice as long. It works with `--any-order` and with `--fault`, whose delay comes on top. A reply that came in pieces comes in the same pieces again, with the pauses between them, if `record --proxy` or `terminal --record` of version 0.16 or later has recorded it.

#### Rules by Hand

You can also write the rules yourself. `pl-cli recording allow <file>` takes a place (`--offset`, `--after <text>`, or `--match <text>`) and what may stand there: `--kind any`, `digits`, `hex`, one of some `values`, or a `checksum` over a range of the same entry (`xor`, `sum`, `crc8`, or `crc16`). A field keeps its length unless you give `--max-length <n>`. It then ends at the byte that follows it in the recording, so a counter that goes from `JOBS=9` to `JOBS=1024` still fits, and a checksum behind it is looked for in its new place. `serve` can fill a field of a reply: with a part of the request (`--from-request <offset>`), the current UTC time (`--fill-time <format>`), or a counter (`--count-from <n>`) that rises by one with every request, over all clients. When the counter is too long for its field, it starts again at zero. The checksum comes after that, and `--fault` last.

`recording show <file>` prints each message with its rules, and `recording forbid` takes a rule back. If you edit rules by hand, run `pl-cli recording seal <file>` to check them and to renew the SHA-256 footer; without it, `serve` and `replay` refuse the file as tampered. They say so only if the checksum is wrong, not if the file is missing or damaged in another way. If the recorded bytes were changed too, `seal` says so and exits with `3`; with `--accept-edited-bytes` it seals them all the same. All of these write the new file beside the old one and then exchange the two, so a full disk leaves the recording as it was.

A recording without rules has format 1, and one with rules format 2. One with `--max-length` or `--count-from` has format 3, which needs version 0.13 of this SDK or later; an older one refuses the file. A reply that came in pieces has the time of each piece. Version 0.15 and older ignore that in a recording without rules, and refuse one with rules.

Datagram devices use `--udp`, and on Linux and macOS `--pty` opens a terminal in place of a serial port. That terminal is raw, without echo. On Linux it is so from the start, until a program sets another mode. macOS sets its default mode whenever a program opens the port, and `pl-cli` makes it raw again within milliseconds if the program sets no mode itself; what such a program sends before that has CR LF in place of LF. With `serve --loop` on Linux, a client that opens the port at the very moment when another one leaves gets its own replies at the first try, whenever it speaks, if it begins with the first request of the recording. A reply to the one before it can only reach it if that one leaves while the device is writing, so empty the input after opening the port, as serial libraries do. On a very busy machine, the rest of such a reply can come even after that. On macOS, nothing tells the device that the port was closed in between, so such a client can be taken for the one that broke off, and has to ask again. If a program there has opened the port with `O_NONBLOCK` and closes it right after a request, macOS can drop the request before the device reads it, and the device then does not report it.

### Talk to a Device Yourself

`pl-cli terminal` connects your keyboard to a serial port, a network port, a USB or a Bluetooth device. What the device says is shown as soon as it comes, also while you type. Give the address of your device, such as `serial:/dev/ttyUSB0@9600,8N1,none` on Linux:

```bash
pl-cli terminal serial:COM3@9600,8N1,none
```

Every key goes to the device at once and as it is, `Ctrl+C` included. `Ctrl+]` ends the session. The Enter key sends CR LF, or what `--line-end cr|lf|none` says. Many devices send back what you type; if yours does not, `--echo` shows it. `--hex` shows every byte as a number, `--time` puts the time before each line, and `--record session.jsonl` writes a recording that `pl-cli serve` can answer from later.

The input need not be a keyboard: the bytes of a file or of another program go to the device as they are, and the session ends when the device has then been silent for `--timeout` (2 seconds by default). With the printer of the section above in one terminal (`pl-cli simulate`), this asks it for its name:

Linux / macOS:
<!-- pl-recorded:terminal-bash -->
```bash
printf '@ID?\r\n' | pl-cli terminal tcp:127.0.0.1:9100 --record typed.jsonl
```

Windows (PowerShell):
<!-- pl-recorded:terminal-powershell -->
```powershell
"@ID?" | pl-cli terminal tcp:127.0.0.1:9100 --record typed.jsonl
```

And without the printer, the recording answers the same:

<!-- pl-recorded:terminal-serve -->
```bash
pl-cli serve typed.jsonl --tcp 127.0.0.1:9200 --loop --any-order
```

What you send before the device has said anything counts as one request. So the lines of a file that are sent all at once are one request in the recording, and `serve` answers them only together.

The terminal has its old settings again when `pl-cli` ends, also after an error, or when something else ends it. Only `kill -9` leaves Linux and macOS no time for that: type `stty sane` and press Enter, even if you do not see it. On Windows, a second `pl-cli` waits for this and puts them back; if both were killed, close the window.

The tests type and listen at the same time over TCP and over the terminals of Linux and macOS. For Windows, they do so over a virtual COM port in a virtual machine, not a real one (`V3`, [run `53263327237`](https://github.com/mkduncan/PeripheralLink-Virtualization/actions/runs/53263327237)), and over a virtual USB device there. No real serial port has been tried.

### Devices That Do Not Speak in Lines

`pl-cli send` waits for a pause to know that the reply is complete. Many devices say themselves where it ends, and `send` and `receive` then wait for exactly that: `--reply-length <n>` for a number of bytes, `--reply-until <hex>` for the bytes at its end, `--reply-frame slip|cobs` for a frame, and `--reply-length-at <offset>:<bytes>:<be|le>` for a field that says how many bytes follow it. With `--hex`, the command and the reply are hexadecimal numbers, so every byte from `00` to `FF` can be sent and is shown:

```bash
pl-cli send tcp:192.0.2.20:4001 "02 00 03 41 0D FF" --hex --reply-length-at 1:2:be
```

A [device profile](docs/guides/writing-device-profile.md#3-devices-that-do-not-speak-in-lines) can say the same, and then no option is needed.

### C++ Example (`find_package(PeripheralLink CONFIG REQUIRED)`)

On Windows, the full archive ships Release `/MD` (`lib/*.lib`), Release `/MT` (`lib/mt/*.lib`), Debug `/MDd` (`lib/debug/*.lib`), and Debug `/MTd` (`lib/mt-debug/*.lib`) static libraries, selected automatically by your build configuration and `CMAKE_MSVC_RUNTIME_LIBRARY` setting; a smaller tools-only archive (`peripherallink-v0.16.0-windows-x64-tools.zip`, `< 5.87 MB`) ships only `pl-cli.exe`, `pl-mcp-server.exe`, and the Java JNI library (`peripherallink_jni.dll` + Java sources). On Ubuntu 22.04, C++23 support requires GCC 12 (`sudo apt-get install g++-12`, then pass `CC=gcc-12 CXX=g++-12` when configuring). If you use `vcpkg`, download `peripherallink-v0.16.0-vcpkg-ports.tar.gz`, unpack it, run `vcpkg install peripherallink --overlay-ports=<dir>`, and configure the C++ project below with `-DCMAKE_TOOLCHAIN_FILE=<vcpkg-root>/scripts/buildsystems/vcpkg.cmake`.

`CMakeLists.txt`:
<!-- pl-example:cpp-cmake -->
```cmake
cmake_minimum_required(VERSION 3.24)
project(pl_cpp_consumer LANGUAGES CXX)
find_package(PeripheralLink CONFIG REQUIRED)
add_executable(pl_cpp_consumer main.cpp)
target_link_libraries(pl_cpp_consumer PRIVATE PeripheralLink::SDK)
```

`main.cpp`:
<!-- pl-example:cpp-main -->
```cpp
#include <iostream>
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

int main() {
    pl::DiagnosticsBus diag(64);
    auto hub = pl::SimulationHub::create_default();
    pl::ProviderRegistry reg(diag);
    if (!reg.register_provider(pl::make_ethernet_provider_descriptor(hub))) return 1;
    auto dev = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
    if (!dev || !(*dev)->open(pl::Deadline::from_ms(2000))) return 2;
    pl::DeviceSession s(**dev, pl::ProfileSessionConfig{}, &diag);
    auto r = s.send_command("@ID?", true, pl::Deadline::from_ms(2000));
    (void)(*dev)->close();
    if (!r) return 3;
    std::cout << r->reply << "\n";
    return r->reply == "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1" ? 0 : 4;
}
```

Linux / macOS:
<!-- pl-example:cpp-build-bash -->
```bash
PL_SDK_DIR="${PL_SDK_DIR:-$PWD/pl-sdk}"
cmake -S . -B build -DCMAKE_PREFIX_PATH="${PL_SDK_DIR}"
cmake --build build
./build/pl_cpp_consumer
```

Windows (PowerShell):
<!-- pl-example:cpp-build-powershell -->
```powershell
$sdkDir = if ($env:PL_SDK_DIR) { $env:PL_SDK_DIR } else { Join-Path $PWD "pl-sdk" }
cmake -S . -B build -DCMAKE_PREFIX_PATH="$sdkDir"
cmake --build build --config Release
if (Test-Path .\build\Release\pl_cpp_consumer.exe) { .\build\Release\pl_cpp_consumer.exe } else { .\build\pl_cpp_consumer.exe }
```

### C Example (`pl/c_api.h`)

`CMakeLists.txt`:
<!-- pl-example:c-cmake -->
```cmake
cmake_minimum_required(VERSION 3.24)
project(pl_c_consumer)
find_package(PeripheralLink CONFIG REQUIRED)
add_executable(pl_c_consumer main.c)
target_link_libraries(pl_c_consumer PRIVATE PeripheralLink::peripherallink)
```

`main.c`:
<!-- pl-example:c-main -->
```c
#include <stdio.h>
#include <string.h>
#include "pl/c_api.h"

int main(void) {
    const char *exp = "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1";
    pl_context_t ctx = NULL;
    pl_device_t dev = NULL;
    pl_session_t sess = NULL;
    char reply[256];
    size_t len = sizeof(reply);
    if (pl_context_create(&ctx) != PL_OK) return 1;
    if (pl_connect_uri(ctx, "sim-tcp:192.0.2.10:9100", 2000, &dev) != PL_OK) return 2;
    if (pl_session_create(ctx, dev, "pl-ref-lp1", &sess) != PL_OK) return 3;
    if (pl_session_command(sess, "@ID?", true, reply, &len, 2000) != PL_OK) return 4;
    pl_session_destroy(sess);
    pl_device_close(dev);
    pl_context_destroy(ctx);
    puts(reply);
    return (len == strlen(exp) && memcmp(reply, exp, len) == 0) ? 0 : 5;
}
```

Linux / macOS:
<!-- pl-example:c-build-bash -->
```bash
PL_SDK_DIR="${PL_SDK_DIR:-$PWD/pl-sdk}"
cmake -S . -B build -DCMAKE_PREFIX_PATH="${PL_SDK_DIR}"
cmake --build build
./build/pl_c_consumer
```

Windows (PowerShell):
<!-- pl-example:c-build-powershell -->
```powershell
$sdkDir = if ($env:PL_SDK_DIR) { $env:PL_SDK_DIR } else { Join-Path $PWD "pl-sdk" }
cmake -S . -B build -DCMAKE_PREFIX_PATH="$sdkDir"
cmake --build build --config Release
if (Test-Path .\build\Release\pl_c_consumer.exe) { .\build\Release\pl_c_consumer.exe } else { .\build\pl_c_consumer.exe }
```

### Java Example (JNI)

For zero-config usage without extracting platform libraries manually, download the standalone multi-platform jar `peripherallink-v0.16.0.jar` (embeds `windows-x64`, `linux-x64`, `linux-arm64`, and `macos-arm64` native libraries under `META-INF/native/<os>-<arch>/`), omit `PeripheralLink.loadNativeLibrary(...)`, and run with only `-cp peripherallink-v0.16.0.jar`. The example below uses the native library unpacked from a platform archive:

`QuickstartJava.java`:
<!-- pl-example:java-src -->
```java
import io.github.mkduncan.peripherallink.PeripheralLink;

public class QuickstartJava {
    public static void main(String[] args) {
        PeripheralLink.loadNativeLibrary(args[0]);
        try (PeripheralLink pl = new PeripheralLink();
             PeripheralLink.DeviceHandle dev = pl.connect("sim-tcp:192.0.2.10:9100", 2000);
             PeripheralLink.SessionHandle sess = dev.openSession("pl-ref-lp1")) {
            System.out.println(sess.sendCommand("@ID?", true, 2000));
        }
    }
}
```

Linux / macOS:
<!-- pl-example:java-bash -->
```bash
PL_SDK_DIR="${PL_SDK_DIR:-$PWD/pl-sdk}"
JNI_LIB="${PL_SDK_DIR}/lib/libperipherallink_jni.so"
if [ "$(uname -s)" = "Darwin" ]; then JNI_LIB="${PL_SDK_DIR}/lib/libperipherallink_jni.dylib"; fi
mkdir -p classes
javac --release 8 -d classes "${PL_SDK_DIR}"/bindings/java/src/io/github/mkduncan/peripherallink/*.java QuickstartJava.java
java -cp classes QuickstartJava "${JNI_LIB}"
```

Windows (PowerShell):
<!-- pl-example:java-powershell -->
```powershell
$sdkDir = if ($env:PL_SDK_DIR) { $env:PL_SDK_DIR } else { Join-Path $PWD "pl-sdk" }
$jniLib = Join-Path $sdkDir "bin\peripherallink_jni.dll"
$javac = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME "bin\javac.exe" } else { "javac" }
$java = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME "bin\java.exe" } else { "java" }
New-Item -ItemType Directory -Force -Path classes | Out-Null
$sources = @(Get-ChildItem "$sdkDir\bindings\java\src\io\github\mkduncan\peripherallink\*.java" | ForEach-Object { $_.FullName })
& $javac --release 8 -d classes $sources QuickstartJava.java
& $java -cp classes QuickstartJava $jniLib
```

### Python Example

The Python package needs Python 3.10 or later and nothing else: no compiler, no other package, and none of the archives above. It is not on PyPI. Download the wheel for your system from the [releases page](https://github.com/mkduncan/PeripheralLink/releases) into an empty folder; its name begins with `peripherallink-` and ends with

- `win_amd64.whl` for Windows x64,
- `x86_64.whl` for Linux x64, or `aarch64.whl` for Linux ARM64, with the glibc version in the name or a later one,
- `arm64.whl` for macOS 14 or later on Apple silicon.

`example.py`:
<!-- pl-example:python -->
```python
import sys

import peripherallink

# The simulated label printer. Your own device has an address such as tcp:192.0.2.20:9100 or serial:COM3@115200,8N1,none.
address = sys.argv[1] if len(sys.argv) > 1 else "sim-tcp:192.0.2.10:9100"

try:
    with peripherallink.open(address) as device:
        device.write(b"@ID?\r\n")
        print(device.read_until(b"\r\n").decode().strip())
except peripherallink.Error as error:
    sys.exit(f"{address}: {error}")
```

Linux / macOS:
<!-- pl-example:python-bash -->
```bash
python3 -m venv pl-venv
pl-venv/bin/python -m pip install ./peripherallink-*.whl
pl-venv/bin/python example.py
```

Windows (PowerShell):
<!-- pl-example:python-powershell -->
```powershell
python -m venv pl-venv
.\pl-venv\Scripts\python -m pip install (Get-Item peripherallink-*.whl).FullName
.\pl-venv\Scripts\python example.py
```

`write` takes `bytes` and returns when all of them are written. `read_until(b"\r\n")` returns the reply up to this end, `read_exactly(n)` returns `n` bytes, and `read` whatever has come, as soon as there is something. Each of them, and `open`, takes a `timeout` in seconds (5 by default, 300 at most), and if it is over, what has come is kept for the next read. One thread can write while another one reads. With a `udp:` address, `write` sends one datagram and `read` returns one.

A serial port also has `dtr` and `rts`, which can be set, `cts` and `dsr`, `send_break(seconds)`, `set_speed(baud_rate, ...)`, and `flush`, which returns when all has been sent. What a device cannot do raises `UNSUPPORTED`. The guide [Coming from a Package for Serial Ports](docs/guides/coming-from-a-serial-package.md) shows the same program with such a package and with this one.

`for line in device.lines():` reads one line after another, for as long as the device sends them.

A program with `asyncio` talks to many devices in one thread. This one asks each of the devices on its command line, all at the same time:

<!-- pl-example:python-async -->
```python
import asyncio
import sys

import peripherallink


async def ask(address: str) -> str:
    async with peripherallink.open_async(address) as device:
        await device.write(b"@ID?\r\n")
        return (await device.read_until(b"\r\n")).decode().strip()


async def main() -> None:
    for name in await asyncio.gather(*[ask(address) for address in sys.argv[1:]]):
        print(name)


asyncio.run(main())
```

What `open_async` gives has the same `write`, `read`, `read_until`, `read_exactly`, `lines`, `flush`, `send_break` and `set_speed`, each to `await`, and `async for line in device.lines():`. A read that is cancelled, by `asyncio.timeout` for example, loses nothing. The next one begins with what has come. `dtr`, `rts`, `cts` and `dsr` are only in what `open` gives. Each device has a thread that waits for it and one that writes, but your program needs none of its own.

`peripherallink.discover()` lists the devices; each has one or more `bindings`, and `f"{binding['scheme']}:{binding['locator']}"` is an address for `open`. `peripherallink.load_plugin(path)` adds the addresses of a plugin. Whatever fails raises `peripherallink.Error`; its `code` is one of `peripherallink.ErrorCode`, such as `TIMEOUT` or `DISCONNECTED`, and its `os_error` is the system's own number, if there is one.

#### Testing Your Program Without the Device

`peripherallink.testing.serve` starts a recorded device in place of the real one, honouring the recording's rules, and `peripherallink.testing.diff(old, new)` compares two recordings under the old recording's rules. `learn(recordings, output)`, `show(recording)`, and `forbid(recording, ...)` do what `recording allow --learn`, `show`, and `forbid` do on the command line, and return the rules and messages as Python objects. At the end of a `serve` block it fails the test if the program has sent something outside the recording or its rules, or more, or less, and names the exchange.

Here is a program `job.py` that prints a chosen number of labels and checks printer status, and a [pytest](https://docs.pytest.org) test `test_job.py`:

`job.py`:
<!-- pl-example:python-job -->
```python
import sys

import peripherallink


def _ask(printer: peripherallink.Device, command: bytes) -> str:
    printer.write(command)
    return printer.read_until(b"\r\n").decode().strip()


def run_job(address: str, copies: int = 1) -> tuple[str, str]:
    with peripherallink.open(address) as printer:
        printed = _ask(printer, f"@PRINT {copies}\r\n".encode())
        status = _ask(printer, b"@STAT?\r\n")
        return printed, status


if __name__ == "__main__":
    print(run_job(sys.argv[1]))
```

`test_job.py`:
<!-- pl-example:python-test -->
```python
import peripherallink.testing
from job import run_job


def test_prints_and_checks_status():
    with peripherallink.testing.serve("printer.jsonl") as printer:
        printed, status = run_job(printer.uri, copies=3)
    assert printed == "OK PRINTED 3" and "PAPER=OK" in status
```

These commands create a named virtual device, record a 1-copy session, allow any 1-digit copy count and echo it in the reply, and run the test with `copies=3`:

Linux / macOS:
<!-- pl-example:python-test-bash -->
```bash
pl-venv/bin/python -m peripherallink virtual create sim-tcp:192.0.2.10:9100 --name lab-lp
printf '@PRINT 1\n@STAT?\n' > commands.txt
pl-venv/bin/python -m peripherallink --commands commands.txt record printer.jsonl lab-lp
pl-venv/bin/python -m peripherallink recording allow printer.jsonl --after "@PRINT " --length 1 --kind digits
pl-venv/bin/python -m peripherallink recording allow printer.jsonl --after "PRINTED " --length 1 --kind digits --from-request 7
pl-venv/bin/python -m pip install pytest
pl-venv/bin/python -m pytest
```

Windows (PowerShell):
<!-- pl-example:python-test-powershell -->
```powershell
.\pl-venv\Scripts\python -m peripherallink virtual create sim-tcp:192.0.2.10:9100 --name lab-lp
@('@PRINT 1', '@STAT?') | Set-Content commands.txt
.\pl-venv\Scripts\python -m peripherallink --commands commands.txt record printer.jsonl lab-lp
.\pl-venv\Scripts\python -m peripherallink recording allow printer.jsonl --after "@PRINT " --length 1 --kind digits
.\pl-venv\Scripts\python -m peripherallink recording allow printer.jsonl --after "PRINTED " --length 1 --kind digits --from-request 7
.\pl-venv\Scripts\python -m pip install pytest
.\pl-venv\Scripts\python -m pytest
```

Break `job.py` so it sends `@WHO?` instead of `@STAT?`, and `pytest` fails (exit `1`) naming exchange 2:

Linux / macOS:
<!-- pl-example:python-test-wrong-bash -->
```bash
pl-venv/bin/python -c "from pathlib import Path; p = Path('job.py'); p.write_text(p.read_text().replace('@STAT?', '@WHO?'))"
pl-venv/bin/python -m pytest
```

Windows (PowerShell):
<!-- pl-example:python-test-wrong-powershell -->
```powershell
.\pl-venv\Scripts\python -c "from pathlib import Path; p = Path('job.py'); p.write_text(p.read_text().replace('@STAT?', '@WHO?'))"
.\pl-venv\Scripts\python -m pytest
```

`python -m peripherallink` is the `pl-cli` of the package, so it also records what your own program and its device say to each other (`record --proxy`, see [above](#a-recorded-device-in-place-of-the-real-one)). The device in a test has its `address`, such as `127.0.0.1:49152`, and its `uri` with the transport in front. It takes one connection. With `serve(..., recorded_times=True)`, it takes as long for each reply as the real one did, or with `speed=10` a tenth of that. With `serve(..., any_order=True)`, it takes several, and the program may send the recorded requests in any order and as often as it likes; after the block, `printer.unused` lists those that never came. `serve(..., transport="udp")` is for a program that sends datagrams, and on Linux and macOS `transport="terminal"` takes the place of a serial port. `fault="accept_never_reply"`, or another name from `python -m peripherallink fault list`, shows how the program copes with it; what it sends after the fault is not judged. The device ends with the test, even if the test is interrupted or killed.

---

## What Problem This Solves

Device connectivity stacks often hardcode vendor IDs, force incompatible buses (write-only print queues, BLE GATT attributes, USB control endpoints) behind leaky byte streams, and require physical hardware on every desk just to exercise protocol parsers or fault handling. PeripheralLink separates those concerns with:

- **Orthogonal Capability Interfaces** (`IDevice`, `IStream`, `IDatagram`, `IMessage`, `IWriteOnlySink`, `IUsbEndpoint`, `IGattAttribute`, `IRawFrame`, `IManagement`) queried dynamically by string identifier.
- **Open Extension ABI (`pl/extension_abi.h`, ABI v2; v1 backwards-compatible)** — built-in families and external plugins (demonstrated out of tree by [`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217)) register via `pl_provider_v1_init` with Draft 2020-12 configuration schemas. `PlUsbEndpointVTableV1` is unchanged from `v0.1.2`; cancel-aware USB signatures live in the new `PlUsbEndpointVTableV2` table negotiated via `PL_EXTENSION_ABI_VERSION`.
- **Canonical Freestanding C11 Wire Contract** — consumes [`PeripheralLink-Contract`](https://github.com/mkduncan/PeripheralLink-Contract) (`v0.1.1`, `PLK1` wire major `1`, pinned in `siblings.lock` for release builds) alongside [`PeripheralLink-Virtualization`](https://github.com/mkduncan/PeripheralLink-Virtualization) (`v0.6.1`).
- **Hardware-Free Simulation Lab** — seeded discrete-event simulator, fault injection across all 23 scenarios, named persistent virtual devices (`virtual create --name`), synthetic Reference Label Printer (`PL-REF-LP1`, invented **PLDL** command language), and multi-interface scenario runner.

---

## Implemented Scope, Platforms & Achieved Fidelity

> **Honest Native vs. Simulated Distinction:** Results strictly distinguish in-process simulation (**V1**), out-of-process OS loopback transports (**V2**), OS-visible virtual devices (**V3**), hardware-controller / VM emulation (**V4**), and physical hardware (**V5**). Every verified claim below is backed by a recorded local or GitHub Actions CI run on a clean committed tree in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

| Interface Family / Surface | Implemented Scope | Platforms Built & Tested | Highest Verified Fidelity | Honest Native vs. Simulated Status |
|---|---|---|---|---|
| **Serial** (`serial:`, `sim-serial:`) | RS-232/422/485 options, baud sweep, flow control, floating-CTS simulation, BT-COM sweep-skip, Linux modem-line control (`get_modem_lines`/`set_modem_lines`/`send_break` via `TIOCMGET`/`TIOCMSET`/`TIOCSBRK`/`TIOCCBRK`) | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` on `windows-2025` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan & `llvm-cov`), macOS 15 (`arm64` `13.3+` & `x86_64` `11.0+` headless CI) | **V3 (Linux & macOS PTY, `pl_vtty`, Windows `pl_vserial` in CI)** | Live Linux `/dev/pts/*` V3 and macOS `/dev/ttys*` V3 (`PTY_SERIAL_OK`, `REAL_RECORD_REPLAY_OK transport=pty` with `reply_mismatch_exit=3` & `digest_tamper_exit=3`) verified in SDK CI; Linux `pl_vtty` modem-line/break V3 (`6.6.165` LTS and `6.12.123` LTS; clean unload logged; Ubuntu `6.8` ran module C runtime test only) and Windows `pl_vserial` UMDF `COM3` + null-modem pair (`SDK_PL_VSERIAL_NULLMODEM_V3_OK`) verified in `PeripheralLink-Virtualization` `v0.6.1` (`cdb7b20`, pinned SDK `v0.8.0` `0c40ab1`, PR #59 same-tree runs `51583610772`, `51583610751`, `51583610771`). Note: `pl_vserial` documents an upstream UMDF 2 wait-mask race limit (`3/300` trace run `50980015895`, `22/1000` in PR #48 sequential baseline `50725032270`; bounded by a 200-trial `<=6%` gate). Physical hardware (`V5`) unverified. |
| **Ethernet / IP** (`tcp:`, `udp:`, `sim-tcp:`, `sim-udp:`) | Raw TCP 9100, UDP (kernel-connected peer filtering by default; non-peer `send_to()` refusal exits `2` naming `?accept_any_peer=1`; honest `--timeout` exiting `1` naming timeout when no reply arrives; optional `?local_port=<1..65535>` and `pl-cli receive` / `send --batch-hex`; `bind_interface` / `SO_BINDTODEVICE` on Linux, refused outside Linux with `PL_ERR_UNSUPPORTED`), LPD, FTP, TFTP, Telnet, HTTP/1.1 chunked, SNMP v1/v2c BER, CLI-only bounded active IPv4 TCP probe (`discover --probe`), Tier 2 codecs | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan, `libFuzzer`, `llvm-cov`), macOS 15 (`arm64` & `x86_64` CI) | **V3 (Linux netns/veth & Windows `pl_vnet` UDP in CI)** / **V2 (Win/Linux/macOS loopback TCP & UDP)** | Out-of-process Python V2 TCP oracle, native UDP loopback round trip + peer-filter drop + `accept_any_peer` delivery + `local_port` binding (`NATIVE_UDP_LOOPBACK_ROUNDTRIP_OK`, `NATIVE_UDP_LOCAL_PORT_OK`), `CLI_UDP_HONEST_TIMEOUT_OK`, `CLI_UDP_REFUSAL_ERROR_PATH_OK`, `CLI_UDP_BATCH_RECEIVE_OK`, Linux two-namespace `veth` with `pl-cli`, and Windows SDK UDP across `pl_vnet` (including two concurrent Server 2025 Eval KVM guests exchanging `1,000/1,000` datagrams cleanly, `50/50` planted loss matching drop log, and bidirectional `20/20` swapped pairs each way: `TWO_WINDOWS_GUEST_UDP_OK clean=1000/1000 loss5_gaps_eq_drop_log=50/50 bidi_reorder_ab=20/20 bidi_reorder_ba=20/20 arp_dynamic=true`, `51583610771` job `159436165174`; 64-slot vs 256-slot queue measurement at `--pace-us 2500` passed `40/40` each in `51555359521`, no test distinguishes them) verified in `PeripheralLink-Virtualization` `v0.6.1` (`cdb7b20`, pinned SDK `v0.8.0` `0c40ab1`, hosted `51583610751` and Server 2025 Eval KVM `51583610771`, DV `0x001209bb`, `0` bugchecks). Active probing excluded from `pl-mcp-server`; TLS is policy-only. |
| **USB** (`usb:`, `printqueue:`, `sim-usb:`) | Native Linux `usbfs` (`/dev/bus/usb` via direct `ioctl`s: sysfs enumeration, descriptor parsing, EP0 control, bulk & interrupt transfers with timeouts and `std::stop_token` cancellation, alt settings, unplug detection); simulated Printer Class `0x07/0x01/0x02`, `printqueue` write-only sink, multi-binding dedup, CDC/HID/Vendor/Composite/MSC | Win (MSVC x64/x86 Modern & Win7-targeted `6.01` CI), Linux (GCC 13/15 Modern & Static, Clang 19 ASan+fatal UBSan & `llvm-cov`, **Linux `6.12.123` KVM KASAN+UBSAN+lockdep guest**), macOS 15 (`arm64` & `x86_64` CI) | **V4 (Linux `usbfs`; Windows WinUSB on `pl_vusb` in Lab `v0.6.1`)** / **V1 (macOS simulated)** | On Linux, `usb:` runs natively over `usbfs` in the `6.12.123` KASAN+UBSAN+lockdep KVM guest against ConfigFS `sslb`, `printer`, `acm`, `hid`, and CDC ECM (`0x1209:0x0007`), reporting `V4` only when backed by `dummy_hcd` and `unverified` otherwise. On Windows, dynamic `winusb.dll` passed against `pl_vusb` (`comp_fail=0`, live non-`pl_vusb` checked in KVM guest only) in `PeripheralLink-Virtualization` `v0.6.1` (`cdb7b20`, pinned SDK `v0.8.0` `0c40ab1`, hosted `51583610751` and KVM `51583610771`). macOS IOKit is unimplemented and USBTMC has no automated test. |
| **Parallel** (`parallel:`, `sim-parallel:`) | Forward `IWriteOnlySink` & stuck-BUSY simulation; IEEE 1284 reverse modes declared as strings only | Win, Linux, macOS 15 | **V1 (simulated)** | Never uses raw port I/O; IEEE 1284 reverse modes unverified; OS LPT/`ppdev` V4/V5 **blocked**. |
| **Bluetooth** (`bt:`, `ble:`) | Native Linux Classic RFCOMM/L2CAP over `AF_BLUETOOTH` (`HCIGETDEVINFO`, non-blocking timeouts, `std::stop_token` cancellation); simulated Classic SPP and BLE `IGattAttribute` + BLE Wi-Fi Provisioning Service (`7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3`) | Win, Linux (**`6.12.123` KVM guest**), macOS 15 | **V3 (Linux RFCOMM/L2CAP over `hci_vhci` in KVM CI)** / **V1 (Win/macOS & BLE simulated)** | Native Classic RFCOMM and L2CAP sockets pass in KVM against `hci_vhci` + `btvirt` (reported as `V3`, `unverified` otherwise). Native BLE GATT, SDP, and Windows/macOS Bluetooth remain simulated (`V1`). |
| **Wi-Fi** (`wifi:`) | Native Linux `nl80211` over `AF_NETLINK` (discovery, status, scan; association refused by default; opt-in `allow_explicit_associate` via ephemeral `wpa_supplicant`); SDK UDP `bind_interface` (`SO_BINDTODEVICE` on Linux); native Windows `wlanapi.dll` enumeration only | Win, Linux (**`6.12.123` KVM guest**), macOS 15 | **V4 (Linux `nl80211` + SDK UDP over `mac80211_hwsim` in KVM CI)** / **V1 (Win/macOS simulated)** | Passes in KVM against `mac80211_hwsim` (`V4`, `unverified` otherwise). Native Windows `wlanapi` lists adapters only (`unverified`); macOS CoreWLAN remains unimplemented. |
| **Out-of-Tree RFC 2217** (`rfc2217:`, `sim-rfc2217:`) | Sibling DLL/SO/DYLIB ([`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217)) loaded via `pl_provider_v1_init` | Win, Linux, macOS 15 | **V3 (Linux `ser2net 4.6.0` PTY interop in CI)** / **V2 (loopback TCP)** | Verified `27/27` against `ser2net 4.6.0` in `PeripheralLink-Provider-Rfc2217` `v0.2.5` (`80ece39`, `51921405920`), plus real `pl-cli record`/`replay` over RFC 2217 on Windows, Linux, and macOS in SDK CI and release `verify-package`, with the plugin that `siblings.lock` pins. |
| **Tools & Java Binding** | `pl-cli` (`--json`, bounded `discover --probe`, live `record`/`replay` with readable mismatch location, SHA-256 verification & rules for fields that change or grow, `recording allow`/`show`/`forbid`/`seal`/`diff`, `recording allow --learn`, `record --proxy` for another program's traffic with its device, `serve <recording>` over loopback/RFC 5737 TCP, UDP, and POSIX PTY, with `--loop` for one client after another, `--any-order` for requests in any order and `--ask <device>` for those that are not in the recording, `--recorded-times` for replies that take as long as they did, reply echo/UTC clock/counter/checksum synthesis, and `--fault <name>` for a device that stays silent, answers late or wrongly, or disappears, `--plugin <lib> verify`, named persistent `virtual` `list`/`create`/`remove`, `fault` `list`/`schema`/`inject`/`clear` across all 23 scenarios, honest UDP timeout, UDP batch `send`/`receive`, `terminal` for typing to a device, `--reply-length`/`--reply-until`/`--reply-frame`/`--reply-length-at` for replies that are not lines), plugin author's kit (`scripts/new_provider.py`), Win32+GDI+ `pl-studio`, Java 8 bytecode JNI (`--release 8`, tested on Temurin `17`, `11`, `8` x64 Windows & Temurin `17` Linux/macOS) plus standalone multi-platform `peripherallink-<tag>.jar` (zero-config `-cp`), Python package (`ctypes`, Python 3.10 or later) with a recorded device, recording diff, and rules for tests (`peripherallink.testing.serve`, `diff`, `learn`, `show`, `forbid`), `pl-mcp-server` (`pl_inject_fault` `kind` max `602`) | Win `x64`/`x86`, Linux `x86_64`/`arm64`, macOS 15 `arm64`/`x86_64` | **V1 / V2 / V3 (PTY & RFC 2217 record/replay)** | `pl-cli`, `pl-mcp-server`, `peripherallink_jni`, `bindings/java/src/`, `scripts/new_provider.py`, `PeripheralLinkConfig.cmake`, and Windows `/MD`, `/MT`, `/MDd`, and `/MTd` libraries all ship in release archives (plus `peripherallink-v0.16.0-windows-x64-tools.zip` under `5.87 MB` for Windows tools only, `peripherallink-v0.16.0-linux-arm64.tar.gz`, `peripherallink-v0.16.0-vcpkg-ports.tar.gz` for `vcpkg install peripherallink --overlay-ports=...`, `peripherallink-v0.16.0.jar`, and the Python wheels for Windows `x64`, Linux `x86_64`/`arm64`, and macOS `arm64`) and are verified unpacked on `windows-2025`, `windows-2022`, `ubuntu-24.04`, `ubuntu-22.04`, `ubuntu-24.04-arm`, and `macos-15`. |

See [`inventory/interface-inventory.csv`](inventory/interface-inventory.csv), [`inventory/interface-inventory.json`](inventory/interface-inventory.json), [`verification/traceability-matrix.md`](verification/traceability-matrix.md), and [`docs/VERIFICATION.md`](docs/VERIFICATION.md) for the complete item-by-item breakdown.

---

## Build from Source (Optional)

### Windows (MSVC x64 + Ninja + CMake 3.24+)
```powershell
cmake -S . -B build/msvc-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DPL_BUILD_GUI=ON -DPL_BUILD_MCP=ON -DPL_BUILD_JAVA=ON
cmake --build build/msvc-x64 -j 4
ctest --test-dir build/msvc-x64 --output-on-failure
```

### Linux (GCC 13+ / Clang, Standard User)
```bash
sh scripts/verify_linux_full.sh
sh ../PeripheralLink-Virtualization/scripts/verify_linux_v3.sh
```

---

## Unsupported, Pre-1.0 Limitations & Blocked Items

- **Physical Hardware (`V5`):** Not tested; host peripherals are never written to without explicit opt-in.
- **CLI-Only Active Probing:** `pl-cli discover --probe <cidr>` is restricted to loopback (`127.0.0.0/8`), RFC 5737 test ranges, and RFC 1918 private subnets (`/24`-`/32`, `<= 254` hosts), and is intentionally **not exposed** in `pl-mcp-server`.
- **Native OS Transports:** Automated CI verifies simulated (`V1`), loopback TCP/UDP (`V2`), Linux PTY/two-namespace `veth` (`V3`), native Linux `usbfs` USB (`V4`), `AF_BLUETOOTH` RFCOMM/L2CAP over `hci_vhci` (`V3`), and `nl80211` Wi-Fi + SDK UDP over `wlan1` (`V4`), plus in `PeripheralLink-Virtualization` `v0.6.1` (`cdb7b20`, pinned SDK `v0.8.0` `0c40ab1`): native Windows WinUSB on `pl_vusb` (`V4`, `51583610751`/`51583610771`, `comp_fail=0`), Windows `pl_vserial` null-modem pair (`V3`, hosted & KVM), Windows `pl_vnet` UDP (`V3`, hosted & KVM, plus two concurrent KVM guests `51583610771` job `159436165174` with bidirectional `20/20` reordering), Linux `pl_vtty` modem-line/break (`V3`, `6.6.165`/`6.12.123` LTS; Ubuntu `6.8` ran module C runtime test only), and QEMU TCG (`51583610772`). Native Windows USBPRINT, macOS IOKit USB, native BLE GATT/SDP, Windows/macOS Bluetooth, non-Linux Wi-Fi association, physical parallel port I/O, and live TLS sockets remain incomplete or unverified.
- **Windows WDF Drivers (`PeripheralLink-Virtualization` `v0.6.1`):** In `windows-guest-rig.yml` (`51583610771`, Server 2025 Eval KVM), `pl_vhid.sys` (**V3**), `pl_vnet.sys` (**V3**), and `pl_vusb.sys` (**V4**) were test-signed with a throwaway certificate and loaded in a disposable virtual machine under Driver Verifier (`0x001209bb`, `0` bugchecks), and `pl_vserial.dll` (**V3**, UMDF user-mode `COM3`/`COM4` null-modem pair; kernel Driver Verifier does not apply to user-mode UMDF) was test-signed with a throwaway certificate and loaded in a disposable virtual machine, in CI runs `51583610771` (KVM) and `51583610751` (hosted). Release archives ship **unsigned** binaries only.
- **CLI Exit Codes & Named Virtual Devices:** `0` OK, `1` general/runtime/I/O error (including command and UDP reply timeouts and missing/removed named virtual devices), `2` usage/argument/schema error (including UDP `send_to` non-peer refusal without `accept_any_peer`), `3` verification/conformance failure, `4` unsupported/blocked on host.
- **Windows 7 Target Builds:** `win7-x64-legacy` and `win7-x86-legacy` target PE subsystem `6.01` with `/MT` and `_WIN32_WINNT=0x0601` and have **never run on Windows 7**.
- **macOS Hardware Bindings & macOS 10.15:** Headless SDK/CLI is verified on `macos-15` (`arm64`, `13.3+`) and `macos-15` cross-compiled `x86_64` (`11.0+`) in a single macOS CI job. Since `v0.8.0` the `x86_64` build is tested under Rosetta 2 on Apple silicon, no longer on an Intel Mac. CoreBluetooth/IOKit/CoreWLAN bindings remain **blocked**, and macOS `10.15` is unsupported under Xcode 16.4 (`std::stop_token` requires `11.0+`).
- **Remaining Unrun / Blocked Presets:** Windows `ARM64`, Linux `i686`/`armhf`/`aarch64` cross-presets, Vista/XP toolchains, live Windows 7 execution, 32-bit `x86` JVM runtime execution, and TSan remain unrun or blocked.
- **Tier 3 Extended Protocols & USB Isochronous / BT HOGP:** Explicitly `deferred`.

---

## Documentation & Authorship

- **Verification Ledger:** [`docs/VERIFICATION.md`](docs/VERIFICATION.md) and [`verification/internal-review.md`](verification/internal-review.md)
- **Normative Specifications:** [`docs/specs/`](docs/specs/)
- **Guides:** [`coming-from-a-serial-package.md`](docs/guides/coming-from-a-serial-package.md), [`writing-device-profile.md`](docs/guides/writing-device-profile.md), [`adding-transport-provider.md`](docs/guides/adding-transport-provider.md), [`testing-and-troubleshooting.md`](docs/guides/testing-and-troubleshooting.md), [`compatibility-and-legacy-builds.md`](docs/guides/compatibility-and-legacy-builds.md)
- **Engineering Case Study:** [`docs/portfolio/case-study.md`](docs/portfolio/case-study.md)
- **Authorship Disclosure:** Designed and directed by Michael Duncan (`mkduncan`) with substantial AI engineering assistance for specification drafting, C/C++/Java/Python implementation, internal code review, and test tooling. All verification results are restricted strictly to reproducible local and GitHub Actions CI runs recorded in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).
