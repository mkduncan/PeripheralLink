# Adding a New Transport Provider (Out-of-Tree Walkthrough)

PeripheralLink enforces a **Zero Core Privilege** invariant (`REQ-ARCH-003`, `REQ-ARCH-005`): all six built-in transport families (`serial`, `ethernet`, `usb`, `parallel`, `bluetooth`, `wifi`) and all third-party providers compile against the same public versioned C ABI (`include/pl/extension_abi.h`, ABI v1). Adding a new transport requires **zero edits** to PeripheralLink core, `pl-cli`, PeripheralLink Studio, or Java bindings.

For a complete, independently built out-of-tree reference implementation, inspect the sibling repository [`PeripheralLink-Provider-Rfc2217`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217) and its [`docs/extension-proof.md`](https://github.com/mkduncan/PeripheralLink-Provider-Rfc2217/blob/main/docs/extension-proof.md) (built solely against `pl/extension_abi.h` with zero core SDK edits).

## Step 1 — Generate a Starter Scaffold

Use the bundled scaffold generator to create a standalone CMake project:

```powershell
python scripts/new_provider.py my_bus --scheme mybus --out-dir ..\
```

This creates `..\PeripheralLink-Provider-My_bus\` containing `CMakeLists.txt` and `src/my_bus_provider.cpp` referencing **only** `pl/extension_abi.h`.

## Step 2 — Implement `pl_provider_v1_init`

Your shared library (`.dll` on Windows, `.so` on Linux, `.dylib` on macOS) MUST export a single C symbol:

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

```powershell
cmake -S ..\PeripheralLink-Provider-My_bus -B ..\PeripheralLink-Provider-My_bus\build -DCMAKE_PREFIX_PATH=<unpacked-sdk-dir>
cmake --build ..\PeripheralLink-Provider-My_bus\build --config Release
```

Verify exported symbols (Windows):
```powershell
dumpbin /EXPORTS ..\PeripheralLink-Provider-My_bus\build\Release\pl_provider_my_bus.dll
```
Only `pl_provider_v1_init` should be exported, and zero PeripheralLink libraries should appear in `/DEPENDENTS`.

## Step 4 — Verify Automatic Integration Across All Surfaces

Without recompiling PeripheralLink:

```powershell
# 1. CLI automatically discovers your provider, schema, and URI scheme
pl-cli --plugin path\to\pl_provider_my_bus.dll --json list
pl-cli --plugin path\to\pl_provider_my_bus.dll --json discover
pl-cli --plugin path\to\pl_provider_my_bus.dll --json send "sim-mybus:target" "@ID?"

# 2. Studio GUI automatically renders your Draft 2020-12 schema form
pl-studio --plugin path\to\pl_provider_my_bus.dll

# 3. Java 8+ JNI loads and invokes your provider directly
java -cp build\java-classes io.github.mkduncan.peripherallink.PeripheralLinkJavaTest build\msvc-x64\peripherallink_jni.dll path\to\pl_provider_my_bus.dll
```

## Step 5 — Run the Provider Conformance Kit

Run the packaged CLI conformance runner directly against your built plugin:

```powershell
pl-cli --plugin path\to\pl_provider_my_bus.dll --json verify
```

You can also pass an explicit test URI pair (`verify <valid_uri> <invalid_uri>`) or invoke `pl::run_provider_conformance(registry, "<kind>", "<valid_sim_uri>", "<invalid_uri>")` in C++ (see `tests/test_tier2_extensions.cpp` for the RFC 2217 conformance invocation). A conforming provider must achieve **0 failed** across all applicable checks (exit code `0`).
