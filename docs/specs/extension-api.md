# PeripheralLink Extension API & Provider Plugin Specification

**Owner:** PeripheralLink Maintainers.  
**ABI Version:** `PL_EXTENSION_ABI_VERSION = 2` (`PL_EXTENSION_ABI_VERSION_V1 = 1` remains supported; `include/pl/extension_abi.h`).

---

## 1. Core Design Invariants

1. **Zero Core Privilege:** The six built-in transport families (`serial`, `usb`, `parallel`, `bluetooth`, `ethernet`, `wifi`) register through the exact same public `ProviderRegistry` / `PlProviderDescriptorV1` API available to third-party out-of-tree providers.
2. **Open String Identifiers:** Transport kinds (`"serial"`, `"usb"`, `"rfc2217"`), URI schemes (`"serial"`, `"tcp"`, `"usb"`, `"rfc2217"`), and capability identifiers (`"device"`, `"stream"`, `"datagram"`, `"message"`, `"write_only_sink"`, `"usb_endpoint"`, `"gatt_attribute"`, `"raw_frame"`, `"management"`) are open UTF-8 strings. The SDK core NEVER switches on a closed transport enumeration.
3. **Schema-Driven Surfaces:** Every provider exports a JSON Schema Draft 2020-12 configuration schema (`config_schema_json`). The CLI option generator, Studio GUI configuration panel builder, device-definition validator, and Java binding configuration map all read this schema dynamically. Adding a provider automatically surfaces its configuration everywhere with zero edits to core, CLI, GUI, or bindings.
4. **Dual Registration:**
   - **Static registration** (C++23 `ProviderRegistry::register_provider(...)` or C ABI `pl_registry_register_provider(...)`).
   - **Dynamic plugin loading** via `pl_registry_load_plugin(path)` (`LoadLibraryW` on Windows, `dlopen` on Linux/macOS), resolving exported C symbol:
     ```c
     #define PL_PLUGIN_ENTRY_SYMBOL "pl_provider_v1_init"
     typedef int32_t (*PlProviderV1InitFn)(const PlHostApiV1* host_api,
                                           PlProviderDescriptorV1* out_desc);
     ```

---

## 2. Versioned C Extension Entry Point (`PlProviderDescriptorV1`)

```c
typedef struct PlProviderDescriptorV1 {
    uint32_t struct_size;               /* Must equal v1 prefix size (ABI 1) or sizeof(PlProviderDescriptorV1) (ABI 2) */
    uint32_t abi_version;               /* PL_EXTENSION_ABI_VERSION_V1 (1) or PL_EXTENSION_ABI_VERSION_V2 (2) */
    const char* provider_id;            /* Unique reverse-DNS or short ID, e.g. "io.github.mkduncan.peripherallink.ext.rfc2217" */
    const char* transport_kind;         /* Open transport kind string, e.g. "rfc2217" */
    const char* display_name;           /* Human-readable name for Studio / CLI */
    const char* version;                /* SemVer string, e.g. "1.0.0" */
    const char* const* uri_schemes;     /* Null-terminated array of schemes, e.g. {"rfc2217", NULL} */
    const char* const* capabilities;    /* Null-terminated array of capability names, e.g. {"device", "stream", NULL} */
    const char* config_schema_json;     /* JSON Schema Draft 2020-12 describing provider options */
    uint32_t supported_fidelity_mask;   /* Bitmask: V1(1<<1) | V2(1<<2) | V3(1<<3) | V4(1<<4) */
    void* provider_ctx;                 /* Opaque provider context passed to callbacks */

    /* Lifecycle & URI parsing */
    int32_t (*parse_uri)(void* ctx, const char* uri, char* out_json_cfg, size_t* inout_len);
    int32_t (*validate_config)(void* ctx, const char* json_cfg, char* err_buf, size_t err_len);

    /* Device factory */
    int32_t (*create_instance)(void* ctx, const char* json_cfg, PlTransportHandle* out_handle);
    void    (*destroy_instance)(void* ctx, PlTransportHandle handle);

    /* Optional discovery, simulation, and virtualization hooks (NULL if unsupported) */
    int32_t (*discover)(void* ctx, const char* filter_json, char* out_devices_json, size_t* inout_len);
    int32_t (*create_sim_endpoint)(void* ctx, const char* sim_cfg_json, PlTransportHandle* out_handle);
    int32_t (*shutdown)(void* ctx);

    /* Capability vtables bound on created instances */
    const PlDeviceVTableV1* device_vtable;
    const PlStreamVTableV1* stream_vtable;
    const PlDatagramVTableV1* datagram_vtable;
    const PlMessageVTableV1* message_vtable;
    const PlWriteOnlySinkVTableV1* sink_vtable;
    const PlUsbEndpointVTableV1* usb_vtable;
    const PlGattAttributeVTableV1* gatt_vtable;
    const PlRawFrameVTableV1* frame_vtable;
    const PlManagementVTableV1* management_vtable;
    const PlUsbEndpointVTableV2* usb_vtable_v2; /* ABI v2 only: cancel-aware USB table (V1 unchanged from v0.1.2) */
} PlProviderDescriptorV1;
```

## 3. Host Services Provided to Plugins (`PlHostApiV1`)

Plugins receive a versioned `PlHostApiV1` table providing:
- `emit_diagnostic(...)` — emits correlated events into the host SDK's structured diagnostic bus.
- `validate_json_schema(...)` — reuses the SDK's bounded Draft 2020-12 validator.
- `clock_now_ns(...)` — accesses virtual/real simulation clock when attached to a simulator.
- `allocate` / `free` — optional host allocator hooks for safe cross-DLL memory release.

### Optional management actions

A provider with the capability `management` answers `query_json` for actions of its own, and returns `PL_ERR_UNSUPPORTED` for one that it does not know. One action has the same meaning for every provider:

- `finish_sending` (no arguments, answers `{}`): the program will write nothing more, and still reads. A TCP provider closes its sending direction (`shutdown`), so the device reads the end after all that was written before. A later write fails. `pl-cli record --proxy` calls it when the program has finished sending; a provider that does not know the action needs no change, and its device is not told. The built-in provider for `tcp:` has it.

## 4. Provider Conformance Kit

`pl_provider_conformance` is a reusable parameterized test suite driven strictly by the provider's declared `capabilities` and `config_schema_json`. Every built-in provider AND the out-of-tree RFC 2217 provider MUST pass all applicable checks:

1. **Schema & Metadata:** Valid Draft 2020-12 schema, non-empty `provider_id`, valid SemVer, invalid config rejected cleanly with diagnostic message.
2. **URI Grammar:** Round-trip URI parsing and rejection of malformed URIs and control characters.
3. **Lifecycle:** Open -> idempotent/rejected double-open -> close -> idempotent double-close -> repeated create/destroy leak check (under ASan).
4. **Transfer Integrity (capability-gated):** Empty buffer, 1-byte, boundary payload sizes (63/64/65/1024/4096/65536), full 8-bit binary transparency (`0x00..0xFF`), partial transfer handling.
5. **Deadlines & Cancellation:** Bounded timeout on silent peer; active cancellation via stop token returns `Cancelled` within strict bound.
6. **Error Mapping:** Transport failures map to canonical `ErrorCode` + preserved OS error code.
7. **Reconnection & Shutdown Under Load:** Clean disconnect detection, reconnect, and graceful teardown while async ops are pending.

## 5. Out-of-Tree Extension Proof Requirement

`PeripheralLink-Provider-Rfc2217` implements **RFC 2217 (Telnet Com Port Control Option)** completely out of tree in its own CMake project & git repo, compiling solely against installed/exported `PeripheralLink` public headers (`pl/extension_abi.h`), loaded dynamically via `pl_registry_load_plugin(...)`, automatically usable from `pl-cli`, Studio GUI, and Java JNI, and passing 100% of the Provider Conformance Kit. Any core edit discovered to be necessary is logged and fixed in the extension API itself.
