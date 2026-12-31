# Writing and Loading a Device Profile

A profile is a JSON file that says how to talk to one kind of device: how its lines end, how long a reply may take, which command asks for its name. PeripheralLink ships four of them in `profiles/`: `generic-serial.json`, `generic-raw-tcp.json`, `generic-usb-printer.json`, and `reference-label-printer.json` for the simulated label printer (`pl-ref-lp1`). A profile for a real product is a file of your own, outside this repository.

The commands below run in an empty folder. They expect `pl-cli` on the `PATH` and the unpacked SDK in `PL_SDK_DIR`, as the README's examples do. CI runs each block of this page that can run there.

## 1. A Complete Profile

Save this as `my-device.profile.json`. The first six names are required, and so are the first three of `session`:

<!-- pl-guide:file my-device.profile.json -->
```json
{
  "schema_version": "1.0.0",
  "profile_id": "com.example.line-device",
  "name": "Example device that answers in lines",
  "identification": {
    "friendly_name_patterns": ["Example Line Device"]
  },
  "link_defaults": {
    "serial": {
      "baud_rate": 115200,
      "data_bits": 8,
      "stop_bits": 1,
      "parity": "none",
      "flow_control": "none",
      "sweep_candidates": [
        { "baud_rate": 115200, "data_bits": 8, "stop_bits": 1, "parity": "none", "flow_control": "none" },
        { "baud_rate": 9600, "data_bits": 8, "stop_bits": 1, "parity": "none", "flow_control": "none" }
      ]
    },
    "ports": { "raw_tcp": 9100 }
  },
  "session": {
    "line_ending": "CRLF",
    "idle_gap_ms": 50,
    "reply_hard_cap_ms": 1500,
    "echo_enabled": false,
    "probe_command": "@ID?",
    "probe_reply_regex": "PL-REF-LP1",
    "unsolicited_prefix": "!EVENT ",
    "download_chunk_bytes": 1024,
    "download_pace_ms": 2
  }
}
```

[`schemas/device-profile.schema.json`](../../schemas/device-profile.schema.json) (JSON Schema Draft 2020-12) lists every name with its limits and its default.

## 2. Rules

1. **No secrets.** A profile holds no Wi-Fi passphrase, FTP password, SNMP community string or private key. Pass them when you connect.
2. **`probe_command` only reads.** It is sent while the connection is tried with one setting after another, so it must never change the device.
3. **No control characters** in commands and names: the schema refuses them.
4. **Check the file against the schema yourself.** `pl-cli` needs `profile_id` and `name`, and ignores a name that it does not know, so a misspelled one goes unnoticed. The program below loads the schema first, and then a wrong name is an error.

## 3. Loading It

### With `pl-cli`

`--profile-file` takes a file. `--profile` takes the `profile_id` of a profile that is built in, such as `pl-ref-lp1`.

<!-- pl-guide:shell expect="PL-REF-LP1 FW=1.0.0" -->
```bash
pl-cli --profile-file my-device.profile.json send sim-tcp:192.0.2.10:9100 "@ID?"
```

### From C++23

`CMakeLists.txt`:

<!-- pl-guide:file CMakeLists.txt -->
```cmake
cmake_minimum_required(VERSION 3.24)
project(profile_example LANGUAGES CXX)
find_package(PeripheralLink CONFIG REQUIRED)
add_executable(profile_example main.cpp)
target_link_libraries(profile_example PRIVATE PeripheralLink::SDK)
```

`main.cpp`:

<!-- pl-guide:file main.cpp -->
```cpp
#include <iostream>
#include "pl/diagnostics.hpp"
#include "pl/profile.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

// profile_example <schema file> <profile file>
int main(int argc, char** argv) {
    if (argc != 3) return 1;
    pl::ProfileStore profiles;
    if (auto loaded = profiles.load_schema_file(argv[1]); !loaded) {
        std::cerr << loaded.error().message << "\n";
        return 2;
    }
    auto id = profiles.load_profile_file(argv[2]);
    if (!id) {
        std::cerr << id.error().message << "\n";
        return 3;
    }
    auto profile = profiles.get(*id);
    if (!profile) return 4;

    pl::DiagnosticsBus diag(64);
    pl::ProviderRegistry registry(diag);
    if (!registry.register_provider(pl::make_ethernet_provider_descriptor(pl::SimulationHub::create_default()))) return 5;
    auto device = registry.create_from_uri("sim-tcp:192.0.2.10:9100");
    if (!device || !(*device)->open(pl::Deadline::from_ms(2000))) return 6;

    pl::DeviceSession session(**device, profile->session, &diag);
    auto answer = session.send_command(profile->session.probe_command, true, pl::Deadline::from_ms(2000));
    (void)(*device)->close();
    if (!answer) return 7;
    std::cout << *id << ": " << answer->reply << "\n";
}
```

Linux and macOS:

<!-- pl-guide:bash expect="com.example.line-device: PL-REF-LP1 FW=1.0.0" -->
```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH="$PL_SDK_DIR"
cmake --build build
schema="$(find "$PL_SDK_DIR" -name device-profile.schema.json | head -n 1)"
./build/profile_example "$schema" my-device.profile.json
```

Windows (PowerShell):

<!-- pl-guide:powershell expect="com.example.line-device: PL-REF-LP1 FW=1.0.0" -->
```powershell
cmake -S . -B build -DCMAKE_PREFIX_PATH="$env:PL_SDK_DIR"
cmake --build build --config Release
$schema = (Get-ChildItem -Recurse $env:PL_SDK_DIR -Filter device-profile.schema.json | Select-Object -First 1).FullName
.\build\Release\profile_example.exe $schema my-device.profile.json
```

### From C, Python and Java

The C function `pl_load_profile_file` loads a file and gives back its `profile_id`, which `pl_session_create` takes. The Python and Java packages use the built-in profiles by name; they have no function that loads a file.
