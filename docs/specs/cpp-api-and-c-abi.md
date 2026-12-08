# C++23 Public API, Stable C ABI & Java JNI Specification

## 1. C++23 SDK Surface (`namespace pl`)

- **Error Handling:** `std::expected<T, pl::Error>` everywhere; no exceptions cross public library boundaries (`noexcept` destructors and error paths). `pl::Error` carries `{ErrorCode code, int64_t os_error, std::string source, std::string operation, std::string message, uint64_t request_id}`.
- **Buffers:** `std::span<const std::byte>` for writes, `std::span<std::byte>` for reads — zero raw pointer+length ambiguity.
- **Cancellation & Deadlines:** Every blocking or async I/O call accepts `pl::Deadline` (monotonic steady/virtual clock bound — infinite waits are forbidden by type design) and `std::stop_token`.
- **RAII Ownership:** `pl::SdkContext`, `pl::DeviceHandle`, `pl::Session`, `pl::Simulator`, `pl::Recorder`, `pl::VirtualLabClient` are move-only RAII types with deterministic shutdown.

## 2. Stable C ABI (`include/pl/c_api.h`)

All exported symbols use `PL_API` (`__declspec(dllexport)` / `__attribute__((visibility("default")))`), C11 calling conventions, opaque handles (`pl_context_t*`, `pl_device_t*`, `pl_session_t*`, `pl_simulator_t*`), explicit `uint32_t abi_version` (`PL_C_ABI_VERSION = 1`), explicit buffer capacities, and caller-owned output buffers (or `pl_free_string(char*)`).

### Core Export Groups
1. **Lifecycle & Version:** `pl_abi_version()`, `pl_context_create()`, `pl_context_destroy()`, `pl_load_plugin()`, `pl_list_providers_json()`.
2. **Profiles & Discovery:** `pl_load_profile_file()`, `pl_load_profile_json()`, `pl_discover_json()`.
3. **Connections & Capabilities:** `pl_connect_uri()`, `pl_connect_with_policy()`, `pl_device_close()`, `pl_device_info_json()`, `pl_device_capabilities_json()`, `pl_stream_write()`, `pl_stream_read()`, `pl_sink_write()`.
4. **Device Session:** `pl_session_create()`, `pl_session_destroy()`, `pl_session_command()`, `pl_session_download()`, `pl_session_poll_unsolicited()`, `pl_session_check_liveness()`.
5. **BLE Wi-Fi Provisioning:** `pl_ble_prov_scan()`, `pl_ble_prov_set_config()`, `pl_ble_prov_get_status()`, `pl_ble_prov_forget_config()`.
6. **Simulation & Faults:** `pl_sim_create()`, `pl_sim_destroy()`, `pl_sim_load_definition()`, `pl_sim_step_ms()`, `pl_sim_inject_fault()`.
7. **Diagnostics Polling:** `pl_diag_poll_json(ctx, max_events, out_json, inout_len)` — drains bounded ring buffer without requiring cross-language callbacks on background threads.

## 3. Java 8+ JNI Binding (`bindings/java/`)

- **Bytecode Target:** `javac --release 8` (compatible with Java 8 through Java 25).
- **Architectures:** 64-bit (`x86_64`) and 32-bit (`x86`) native JNI shared libraries (`peripherallink_jni.dll` / `libperipherallink_jni.so`), statically or dynamically linked solely to the stable C ABI.
- **Public Package:** `io.github.mkduncan.peripherallink`:
  - `PeripheralLinkContext` (`AutoCloseable`)
  - `DeviceDescriptor`, `ConnectionResult`, `DiagnosticEvent`, `WifiNetworkInfo`, `ProvisioningStatus` (typed value classes)
  - `PeripheralDevice` (`AutoCloseable`, exposes `InputStream`/`OutputStream` when `"stream"` capability is present, write-only `OutputStream` when `"write_only_sink"` is present)
  - `DeviceSession` (`AutoCloseable`, typed `sendCommand`, `bulkDownload`, `pollUnsolicited`, `checkLiveness`)
  - `BleWifiProvisioner` (typed `scanNetworks`, `setConfig`, `getStatus`, `forgetConfig`, exposing `securityLevel` warning flag)
  - `DiagnosticsPoller` (polls ring buffer into typed `List<DiagnosticEvent>`)
  - `PeripheralLinkException` (carries `ErrorCode`, `osError`, `operation`, `requestId`)
