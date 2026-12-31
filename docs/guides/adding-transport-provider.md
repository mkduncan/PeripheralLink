# Adding a New Transport Provider (Out-of-Tree Walkthrough)

PeripheralLink enforces a **Zero Core Privilege** invariant (`REQ-ARCH-003`, `REQ-ARCH-005`): all six built-in transport families (`serial`, `ethernet`, `usb`, `parallel`, `bluetooth`, `wifi`) and all third-party providers compile against the same public versioned C ABI (`include/pl/extension_abi.h`, ABI v1). Adding a new transport requires **zero edits** to PeripheralLink core, `pl-cli`, PeripheralLink Studio, or Java bindings.

For a complete, independently built out-of-tree reference implementation, inspect the sibling repository [`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217) and its [`docs/extension-proof.md`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217/blob/main/docs/extension-proof.md) (built solely against `pl/extension_abi.h` with zero core SDK edits).

The commands below run in an empty folder. They expect `pl-cli` on the `PATH` and the unpacked SDK in `PL_SDK_DIR`, as the README's examples do. CI runs each block of this page that can run there.

## Step 1 — Generate a Starter Scaffold

The SDK holds a generator that writes a CMake project of its own. Linux and macOS:

<!-- pl-guide:bash expect="PeripheralLink-Provider-My_bus" -->
```bash
python3 "$PL_SDK_DIR/scripts/new_provider.py" my_bus --scheme mybus --out-dir .
```

Windows (PowerShell):

<!-- pl-guide:powershell expect="PeripheralLink-Provider-My_bus" -->
```powershell
python "$env:PL_SDK_DIR\scripts\new_provider.py" my_bus --scheme mybus --out-dir .
```

This creates `PeripheralLink-Provider-My_bus` with a `CMakeLists.txt` and `src/my_bus_provider.cpp`, which refers **only** to `pl/extension_abi.h`. It builds and answers as it is, so you can change it step by step.

## Step 2 — Implement `pl_provider_v1_init`

Your shared library (`.dll` on Windows, `.so` on Linux, `.dylib` on macOS) MUST export a single C symbol:

<!-- pl-not-run: a declaration, which the generated source already defines -->
```c
PL_EXPORT PlStatus pl_provider_v1_init(
    const PlHostApiV1* host_api,
    PlProviderDescriptorV1* out_descriptor);
```

Checklist of invariants verified by the Provider Conformance Kit:
1. **ABI Version Guard:** Reject `host_api->abi_version != PL_EXTENSION_ABI_VERSION` with `PL_ERR_VERSION_MISMATCH`. (The host probes `PL_EXTENSION_ABI_VERSION_V2` (`2`) first and automatically retries `PL_EXTENSION_ABI_VERSION_V1` (`1`) when a `v0.1.2` plugin returns `PL_ERR_VERSION_MISMATCH`, copying strictly `out_descriptor->struct_size` bytes.)
2. **Open Metadata & Schema:** Populate `provider_id` (reverse-DNS), `transport_kind`, `uri_schemes` (NULL-terminated), `capabilities` (subset of `device`, `stream`, `datagram`, `message`, `write_only_sink`, `usb_endpoint`, `gatt_attribute`, `raw_frame`, `management`), and a Draft 2020-12 `config_schema_json`.
3. **Strict URI & Config Validation:** Reject ASCII control characters (`0x00–0x1F`, `0x7F`), empty targets, and schema violations with `PL_ERR_INVALID_ARG` or `PL_ERR_SCHEMA_INVALID`.
4. **Honest Capability VTables:** Implement ONLY the orthogonal capability vtables (`PlStreamVTableV1`, `PlDatagramVTableV1`, etc.) that match your transport's true semantics. Never disguise write-only sinks or attribute protocols as fake streams.
5. **Lifecycle & Cancellation:** Make `close()` idempotent, reject double `open()` with `PL_ERR_ALREADY_OPEN`, preserve 8-bit binary transparency (`0x00..0xFF`), and poll `PlCancelCheckFn` cooperatively on blocking waits.
6. **Hardware-Free Test Mode:** Include a `virtual` / `sim-<scheme>:` mode so CI and users can test your provider at V1/V2 without physical hardware.

## Step 3 — Build Out of Tree Against an Unpacked SDK

Linux and macOS:

<!-- pl-guide:bash -->
```bash
cmake -S PeripheralLink-Provider-My_bus -B build -DCMAKE_PREFIX_PATH="$PL_SDK_DIR"
cmake --build build
```

Windows (PowerShell):

<!-- pl-guide:powershell -->
```powershell
cmake -S PeripheralLink-Provider-My_bus -B build -DCMAKE_PREFIX_PATH="$env:PL_SDK_DIR"
cmake --build build --config Release
```

On Windows, look at what the library exports. It should be `pl_provider_v1_init` alone, and `/DEPENDENTS` should name no PeripheralLink library:

<!-- pl-not-run: dumpbin is only on the PATH of a Visual Studio developer prompt -->
```powershell
dumpbin /EXPORTS /DEPENDENTS build\Release\pl_provider_my_bus.dll
```

## Step 4 — Use It From Everywhere

Nothing of PeripheralLink is compiled again. The commands list the new transport, look for its devices, and talk to its simulated one. Linux and macOS:

<!-- pl-guide:bash expect="PL-EXT-MY_BUS" -->
```bash
plugin="$(ls "$PWD"/build/pl_provider_my_bus.*)"
pl-cli --plugin "$plugin" --json list
pl-cli --plugin "$plugin" --json discover
pl-cli --plugin "$plugin" send sim-mybus:target "@ID?"
```

Windows (PowerShell):

<!-- pl-guide:powershell expect="PL-EXT-MY_BUS" -->
```powershell
$plugin = "$PWD\build\Release\pl_provider_my_bus.dll"
pl-cli --plugin $plugin --json list
pl-cli --plugin $plugin --json discover
pl-cli --plugin $plugin send sim-mybus:target "@ID?"
```

PeripheralLink Studio draws a form from the provider's own schema:

<!-- pl-not-run: opens a window; Studio is built from a checkout and is not in the packages -->
```powershell
pl-studio --plugin build\Release\pl_provider_my_bus.dll
```

In Java, `PeripheralLink.loadPlugin(path)` loads the same file, in Python `peripherallink.load_plugin(path)`, and in C `pl_load_plugin`.

## Step 5 — Run the Provider Conformance Kit

`verify` checks your provider and the built-in ones. Linux and macOS:

<!-- pl-guide:bash expect="my_bus" -->
```bash
plugin="$(ls "$PWD"/build/pl_provider_my_bus.*)"
pl-cli --plugin "$plugin" --json verify
```

Windows (PowerShell):

<!-- pl-guide:powershell expect="my_bus" -->
```powershell
pl-cli --plugin "$PWD\build\Release\pl_provider_my_bus.dll" --json verify
```

You can also pass an address that is right and one that is wrong (`verify <valid_uri> <invalid_uri>`), or call `pl::run_provider_conformance(registry, "<kind>", "<valid_sim_uri>", "<invalid_uri>")` in C++ (see `tests/test_tier2_extensions.cpp`). A conforming provider has **0 failed** checks, and the exit code is `0`.
