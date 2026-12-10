#include "pl/providers.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <wlanapi.h>
#endif

namespace pl {
namespace {

constexpr const char* kWifiConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["adapter"],
  "properties": {
    "adapter": { "type": "string", "minLength": 1, "maxLength": 128 },
    "virtual": { "type": "boolean" },
    "allow_explicit_associate": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct WifiProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

struct WifiInstance {
    WifiProviderCtx* pctx{nullptr};
    std::string adapter;
    bool is_virtual{true};
    bool allow_explicit_associate{false};

    std::mutex mu;
    bool opened{false};
    bool associated{false};
    std::string current_ssid;
    std::string current_bssid;
    int32_t rssi_dbm{-45};
    std::string security_type{"WPA2-PSK"};
};

int32_t wifi_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
    if (!uri_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view uri(uri_c);
    if (contains_control_chars(uri)) return PL_ERR_INVALID_ARG;
    auto col = uri.find(':');
    if (col == std::string_view::npos) return PL_ERR_INVALID_ARG;
    std::string scheme(uri.substr(0, col));
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::string_view rest = uri.substr(col + 1);
    while (rest.starts_with("//")) rest.remove_prefix(2);
    if (rest.empty()) return PL_ERR_INVALID_ARG;

    JsonValue cfg = JsonValue::object();
    cfg["adapter"] = std::string(rest);
    cfg["virtual"] = (scheme == "sim-wifi" || rest.starts_with("vradio") || rest.starts_with("hwsim"));
    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_validate(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;
    auto* a = j->find("adapter");
    if (!a || !a->is_string() || a->as_string().empty() || contains_control_chars(a->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid Wi-Fi adapter");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

int32_t wifi_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!ctx || !j || !out_handle) return PL_ERR_INVALID_ARG;
    auto* a = j->find("adapter");
    if (!a || !a->is_string() || a->as_string().empty()) return PL_ERR_INVALID_ARG;
    auto* inst = new WifiInstance();
    inst->pctx = static_cast<WifiProviderCtx*>(ctx);
    inst->adapter = a->as_string();
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    if (auto* v = j->find("allow_explicit_associate"); v && v->is_bool()) inst->allow_explicit_associate = v->as_bool();
    *out_handle = inst;
    return PL_OK;
}

void wifi_destroy(void*, PlTransportHandle h) { delete static_cast<WifiInstance*>(h); }

int32_t wifi_open(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    inst->opened = true;
    return PL_OK;
}

int32_t wifi_close(PlTransportHandle h) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->opened = false;
    return PL_OK;
}

int32_t wifi_reset(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->associated = false;
    inst->current_ssid.clear();
    return PL_OK;
}

int32_t wifi_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    JsonValue j = JsonValue::object();
    j["display_name"] = "Wi-Fi Adapter " + inst->adapter;
    j["topology_key"] = (inst->is_virtual ? "virtual:wifi:" : "native:wifi:") + inst->adapter;
    j["associated"] = inst->associated;
    j["ssid"] = inst->current_ssid;
    j["rssi_dbm"] = static_cast<int64_t>(inst->rssi_dbm);
    j["security_type"] = inst->security_type;
    j["ip_stack_note"] = "IP traffic reuses Ethernet/IP provider without duplication (Section 7.6)";
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_get_state(PlTransportHandle h) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->mu);
    return inst->opened ? 1 : 0;
}

int32_t wifi_mgmt_query(PlTransportHandle h, const char* action_c, const char* args_c,
                        char* out_json, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<WifiInstance*>(h);
    if (!inst || !action_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view act(action_c);
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;

    JsonValue out = JsonValue::object();
    if (!inst->is_virtual) {
        /* Never fabricate scan/status/association results for real OS Wi-Fi adapters */
        if (act == "associate" || act == "disassociate") {
            return inst->allow_explicit_associate ? PL_ERR_UNSUPPORTED : PL_ERR_PERMISSION_DENIED;
        }
        return PL_ERR_UNSUPPORTED;
    }

    if (act == "scan") {
        JsonValue nets = JsonValue::array();
        auto add_n = [&](std::string ssid, std::string bssid, std::string sec, int rssi, int ch) {
            JsonValue n = JsonValue::object();
            n["ssid"] = std::move(ssid); n["bssid"] = std::move(bssid);
            n["security"] = std::move(sec); n["rssi_dbm"] = rssi; n["channel"] = ch;
            nets.push_back(std::move(n));
        };
        add_n("LabTestNet-5G", "02:50:4C:AA:00:01", "WPA2-PSK", -44, 36);
        add_n("IsolatedBench-2G", "02:50:4C:AA:00:02", "WPA3-SAE", -58, 6);
        out["networks"] = std::move(nets);
    } else if (act == "associate") {
        /* Section 7.6: NEVER alter host saved Wi-Fi credentials or associate host adapter without explicit approval */
        if (!inst->is_virtual && !inst->allow_explicit_associate) {
            return PL_ERR_PERMISSION_DENIED;
        }
        auto j = parse_json(args_c ? args_c : "{}");
        std::string ssid = (j && j->find("ssid")) ? j->find("ssid")->as_string() : "";
        if (ssid.empty() || contains_control_chars(ssid)) return PL_ERR_INVALID_ARG;
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine &&
            inst->pctx->hub->engine->faults().check_and_fire(FaultKind::WifiAssocFailed, inst->adapter, "wifi",
                                                             inst->pctx->hub->engine->now_ns(), nullptr, "auth rejected")) {
            return PL_ERR_SECURITY;
        }
        inst->associated = true;
        inst->current_ssid = ssid;
        inst->current_bssid = "02:50:4C:AA:00:01";
        out["associated"] = true;
        out["ssid"] = ssid;
    } else if (act == "disassociate") {
        if (!inst->is_virtual && !inst->allow_explicit_associate) return PL_ERR_PERMISSION_DENIED;
        inst->associated = false;
        inst->current_ssid.clear();
        out["associated"] = false;
    } else if (act == "status") {
        out["adapter"] = inst->adapter;
        out["associated"] = inst->associated;
        out["ssid"] = inst->current_ssid;
        out["rssi_dbm"] = static_cast<int64_t>(inst->rssi_dbm);
    } else {
        return PL_ERR_UNSUPPORTED;
    }

    std::string s = out.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_discover(void*, const char*, char* out_json, size_t* inout_len) {
    JsonValue arr = JsonValue::array();
    /* Virtual Wi-Fi radio */
    {
        JsonValue d = JsonValue::object();
        d["logical_device_id"] = "sim-wifi-vradio0";
        d["topology_key"] = "virtual:wifi:vradio0";
        d["transport_kind"] = "wifi";
        d["display_name"] = "PeripheralLink Virtual Wi-Fi Radio (vradio0)";
        d["is_virtual"] = true;
        d["fidelity"] = "V1";
        arr.push_back(std::move(d));
    }
#if defined(_WIN32)
    /*
     * Read-only Windows Native Wifi adapter enumeration loaded dynamically from wlanapi.dll
     * (Legacy compatibility: binaries launch cleanly on Windows Server Core, Windows 7
     * without WLAN AutoConfig, and Windows XP without static wlanapi.dll import failures).
     * Never modifies host profiles or associations.
     */
    HMODULE h_wlan = LoadLibraryW(L"wlanapi.dll");
    if (h_wlan) {
        using WlanOpenHandleFn = DWORD(WINAPI*)(DWORD, PVOID, PDWORD, PHANDLE);
        using WlanEnumInterfacesFn = DWORD(WINAPI*)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
        using WlanFreeMemoryFn = VOID(WINAPI*)(PVOID);
        using WlanCloseHandleFn = DWORD(WINAPI*)(HANDLE, PVOID);

        auto pOpen  = reinterpret_cast<WlanOpenHandleFn>(GetProcAddress(h_wlan, "WlanOpenHandle"));
        auto pEnum  = reinterpret_cast<WlanEnumInterfacesFn>(GetProcAddress(h_wlan, "WlanEnumInterfaces"));
        auto pFree  = reinterpret_cast<WlanFreeMemoryFn>(GetProcAddress(h_wlan, "WlanFreeMemory"));
        auto pClose = reinterpret_cast<WlanCloseHandleFn>(GetProcAddress(h_wlan, "WlanCloseHandle"));

        if (pOpen && pEnum && pFree && pClose) {
            DWORD neg_ver = 0;
            HANDLE client = nullptr;
            if (pOpen(2, nullptr, &neg_ver, &client) == ERROR_SUCCESS && client) {
                PWLAN_INTERFACE_INFO_LIST list = nullptr;
                if (pEnum(client, nullptr, &list) == ERROR_SUCCESS && list) {
                    for (DWORD i = 0; i < list->dwNumberOfItems; ++i) {
                        const auto& info = list->InterfaceInfo[i];
                        char desc[256] = {};
                        WideCharToMultiByte(CP_UTF8, 0, info.strInterfaceDescription, -1, desc, sizeof(desc), nullptr, nullptr);
                        JsonValue d = JsonValue::object();
                        d["logical_device_id"] = "native-wifi-" + std::to_string(i);
                        d["topology_key"] = "native:wifi:" + std::to_string(i);
                        d["transport_kind"] = "wifi";
                        d["display_name"] = std::string(desc);
                        d["is_virtual"] = false;
                        d["fidelity"] = "V0";
                        arr.push_back(std::move(d));
                    }
                    pFree(list);
                }
                pClose(client, nullptr);
            }
        }
        FreeLibrary(h_wlan);
    }
#endif
    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t wifi_shutdown(void* ctx) { delete static_cast<WifiProviderCtx*>(ctx); return PL_OK; }

const char* const kWifiSchemes[] = {"wifi", "sim-wifi", nullptr};
const char* const kWifiCaps[]    = {"device", "management", nullptr};

const PlDeviceVTableV1     kWifiDevVt  = {&wifi_open, &wifi_close, &wifi_reset, &wifi_get_info, &wifi_get_state};
const PlManagementVTableV1 kWifiMgmtVt = {&wifi_mgmt_query};

} // namespace

PlProviderDescriptorV1 make_wifi_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new WifiProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.wifi";
    d.transport_kind = "wifi";
    d.display_name = "Wi-Fi Access Management (Native Read-Only / Virtual Radio)";
    d.version = "0.1.1";
    d.uri_schemes = kWifiSchemes;
    d.capabilities = kWifiCaps;
    d.config_schema_json = kWifiConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V4;
    d.provider_ctx = ctx;
    d.parse_uri = &wifi_parse_uri;
    d.validate_config = &wifi_validate;
    d.create_instance = &wifi_create;
    d.destroy_instance = &wifi_destroy;
    d.discover = &wifi_discover;
    d.shutdown = &wifi_shutdown;
    d.device_vtable = &kWifiDevVt;
    d.management_vtable = &kWifiMgmtVt;
    return d;
}

} // namespace pl
