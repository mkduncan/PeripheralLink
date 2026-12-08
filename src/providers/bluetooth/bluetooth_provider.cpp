#include "pl/providers.hpp"
#include "pl/ble_provisioning.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2bth.h>
  #include <bluetoothapis.h>
#endif

namespace pl {
namespace {

constexpr const char* kBluetoothConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["address"],
  "properties": {
    "address": { "type": "string", "minLength": 1, "maxLength": 64 },
    "mode": { "type": "string", "enum": ["classic_spp", "classic_l2cap", "le_gatt", "hid_hogp"] },
    "channel": { "type": "integer", "minimum": 1, "maximum": 30 },
    "psm": { "type": "integer", "minimum": 1, "maximum": 65535 },
    "virtual": { "type": "boolean" },
    "simulate_stale_bond": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct BtProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

struct BtInstance {
    BtProviderCtx* pctx{nullptr};
    std::string address;
    std::string mode{"classic_spp"};
    uint8_t rfcomm_channel{1};
    bool is_virtual{true};

    std::mutex mu;
    bool opened{false};
    bool encrypted{false};
    bool authenticated{false}; /* JustWorks = encrypted=true, authenticated=false (Level 2!) */
    bool stale_bond_pending{false};
    uint32_t security_level{1};
    int32_t rssi_dbm{-52};
    std::deque<uint8_t> spp_rx_buf;
    std::deque<std::pair<std::string, std::vector<uint8_t>>> gatt_notifs;
};

int32_t bt_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
    if (!uri_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view uri(uri_c);
    if (contains_control_chars(uri)) return PL_ERR_INVALID_ARG;

    auto colon = uri.find(':');
    if (colon == std::string_view::npos) return PL_ERR_INVALID_ARG;
    std::string scheme(uri.substr(0, colon));
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::string_view rest = uri.substr(colon + 1);
    while (rest.starts_with("//")) rest.remove_prefix(2);
    if (rest.empty()) return PL_ERR_INVALID_ARG;

    JsonValue cfg = JsonValue::object();
    cfg["address"] = std::string(rest);
    cfg["mode"] = (scheme == "ble" || scheme == "sim-ble") ? "le_gatt" : "classic_spp";
    cfg["virtual"] = (scheme == "sim-bt" || scheme == "sim-ble" || rest.starts_with("02:50:4C") || rest.starts_with("00:00:5E"));

    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t bt_validate_config(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;
    auto* a = j->find("address");
    if (!a || !a->is_string() || a->as_string().empty() || contains_control_chars(a->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid Bluetooth address");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

int32_t bt_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    if (!ctx || !json_cfg || !out_handle) return PL_ERR_INVALID_ARG;
    auto j = parse_json(json_cfg);
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;

    auto* inst = new BtInstance();
    inst->pctx = static_cast<BtProviderCtx*>(ctx);
    inst->address = j->find("address")->as_string();
    if (auto* v = j->find("mode"); v && v->is_string()) inst->mode = v->as_string();
    if (auto* v = j->find("channel"); v && v->is_int()) inst->rfcomm_channel = static_cast<uint8_t>(v->as_int());
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    if (auto* v = j->find("simulate_stale_bond"); v && v->is_bool()) inst->stale_bond_pending = v->as_bool();
    *out_handle = inst;
    return PL_OK;
}

void bt_destroy(void*, PlTransportHandle h) {
    delete static_cast<BtInstance*>(h);
}

int32_t bt_open(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (!inst->is_virtual) {
        /* Physical BT devices are never contacted without explicit owner approval (Section 14) */
        return PL_ERR_NOT_FOUND;
    }

    if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
        auto& fi = inst->pctx->hub->engine->faults();
        int64_t now = inst->pctx->hub->engine->now_ns();
        if (fi.check_and_fire(FaultKind::PairingRejected, inst->address, "bluetooth", now, nullptr, "pairing rejected")) {
            return PL_ERR_SECURITY;
        }
        if (fi.check_and_fire(FaultKind::StaleBond, inst->address, "bluetooth", now, nullptr, "stale bond")) {
            inst->stale_bond_pending = true;
        }
    }
    if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        if (inst->pctx->hub->reference_printer->traits().ble_stale_bond_fault) {
            inst->stale_bond_pending = true;
        }
    }

    inst->spp_rx_buf.clear();
    inst->gatt_notifs.clear();
    inst->opened = true;
    return PL_OK;
}

int32_t bt_close(PlTransportHandle h) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->opened = false;
    return PL_OK;
}

int32_t bt_reset(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->spp_rx_buf.clear();
    inst->gatt_notifs.clear();
    return PL_OK;
}

int32_t bt_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    JsonValue j = JsonValue::object();
    j["display_name"] = "PL-REF-LP1 (" + inst->mode + " " + inst->address + ")";
    j["topology_key"] = "virtual:ref-lp1";
    j["bt_address"] = inst->address;
    j["mode"] = inst->mode;
    j["rssi_dbm"] = static_cast<int64_t>(inst->rssi_dbm);
    j["security_level"] = static_cast<int64_t>(inst->security_level);
    j["encrypted"] = inst->encrypted;
    j["authenticated"] = inst->authenticated;
    j["is_virtual"] = inst->is_virtual;
    /* Instance-level capability separation (BLE GATT NEVER exposes stream capability!) */
    JsonValue caps = JsonValue::array();
    caps.push_back("device");
    if (inst->mode == "le_gatt") {
        caps.push_back("gatt_attribute");
    } else {
        caps.push_back("stream");
    }
    caps.push_back("management");
    j["capabilities"] = std::move(caps);
    if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        j["serial_number"] = inst->pctx->hub->reference_printer->serial_number();
        j["adv_flags"] = static_cast<int64_t>(inst->pctx->hub->reference_printer->ble_advertisement_flags());
    }
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t bt_get_state(PlTransportHandle h) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->mu);
    return inst->opened ? 1 : 0;
}

/* Classic RFCOMM / SPP stream path (GATT is NOT hidden behind this) */
int32_t bt_stream_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                        uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    *out_written = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->mode == "le_gatt") return PL_ERR_UNSUPPORTED; /* Use IGattAttribute for BLE GATT! */
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        auto resp = inst->pctx->hub->reference_printer->feed_bytes("bt", std::span<const uint8_t>(data, len));
        inst->spp_rx_buf.insert(inst->spp_rx_buf.end(), resp.bytes.begin(), resp.bytes.end());
    }
    *out_written = len;
    return PL_OK;
}

int32_t bt_stream_read(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
                       uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !out_read) return PL_ERR_INVALID_ARG;
    *out_read = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->mode == "le_gatt") return PL_ERR_UNSUPPORTED;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->spp_rx_buf.empty()) {
        if (deadline_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(deadline_ms, 5u)));
        return PL_ERR_TIMEOUT;
    }
    size_t n = std::min(cap, inst->spp_rx_buf.size());
    for (size_t i = 0; i < n; ++i) { buf[i] = inst->spp_rx_buf.front(); inst->spp_rx_buf.pop_front(); }
    *out_read = n;
    return PL_OK;
}

int32_t bt_stream_drain(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) { return PL_OK; }
int32_t bt_stream_flush(PlTransportHandle h, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->spp_rx_buf.clear();
    return PL_OK;
}
int32_t bt_stream_avail(PlTransportHandle h, size_t* out_bytes) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !out_bytes) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    *out_bytes = inst->spp_rx_buf.size();
    return PL_OK;
}

/* Low Energy GATT Attribute Transport (IGattAttribute) */
int32_t bt_gatt_discover(PlTransportHandle h, char* out_json, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;

    JsonValue svcs = JsonValue::array();
    JsonValue prov = JsonValue::object();
    prov["uuid"] = std::string(proto::kNordicWifiProvServiceUuid);
    prov["name"] = "Nordic Wi-Fi Provisioning Service";
    JsonValue chars = JsonValue::array();
    auto add_c = [&](std::string_view uuid, std::string props) {
        JsonValue c = JsonValue::object();
        c["uuid"] = std::string(uuid);
        c["properties"] = std::move(props);
        c["requires_encryption"] = true;
        chars.push_back(std::move(c));
    };
    add_c(proto::kNordicWifiProvVersionUuid, "read");
    add_c(proto::kNordicWifiProvCtrlPtUuid, "write,indicate");
    add_c(proto::kNordicWifiProvDataOutUuid, "notify");
    prov["characteristics"] = std::move(chars);
    svcs.push_back(std::move(prov));

    std::string s = svcs.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t bt_gatt_ensure_encrypted_locked(BtInstance* inst) {
    if (inst->stale_bond_pending) {
        return PL_ERR_SECURITY; /* Caller must invoke replace_bond() per Section 3.5! */
    }
    if (!inst->encrypted) {
        /* OS pairs without authentication (JustWorks = Security Level 2) on first encrypted access (Section 3.5) */
        inst->encrypted = true;
        inst->authenticated = false;
        inst->security_level = 2;
    }
    return PL_OK;
}

int32_t bt_gatt_read(PlTransportHandle h, const char* svc_uuid, const char* char_uuid,
                     uint8_t* out_buf, size_t* inout_len, uint32_t, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !svc_uuid || !char_uuid || !out_buf || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (int32_t sec = bt_gatt_ensure_encrypted_locked(inst); sec != PL_OK) return sec;

    if (std::string_view(char_uuid) == proto::kNordicWifiProvVersionUuid) {
        uint8_t ver[4] = {0x01, 0x00, 0x00, 0x00}; /* Version 1 */
        if (*inout_len < sizeof(ver)) return PL_ERR_BUFFER_TOO_SMALL;
        std::memcpy(out_buf, ver, sizeof(ver));
        *inout_len = sizeof(ver);
        return PL_OK;
    }
    return PL_ERR_NOT_FOUND;
}

int32_t bt_gatt_write(PlTransportHandle h, const char* svc_uuid, const char* char_uuid,
                      const uint8_t* data, size_t len, bool, uint32_t, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !svc_uuid || !char_uuid || (!data && len > 0)) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (int32_t sec = bt_gatt_ensure_encrypted_locked(inst); sec != PL_OK) return sec;

    if (std::string_view(svc_uuid) == proto::kNordicWifiProvServiceUuid &&
        std::string_view(char_uuid) == proto::kNordicWifiProvCtrlPtUuid) {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine &&
            inst->pctx->hub->engine->faults().check_and_fire(FaultKind::ProvisioningTimeout, inst->address, "bluetooth",
                                                             inst->pctx->hub->engine->now_ns(), nullptr, "prov timeout")) {
            return PL_ERR_TIMEOUT;
        }
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            std::vector<std::vector<uint8_t>> data_notifs;
            auto ctrl_reply = proto::handle_wifi_prov_peripheral_write(
                *inst->pctx->hub->reference_printer, std::span<const uint8_t>(data, len), data_notifs);
            inst->gatt_notifs.emplace_back(std::string(proto::kNordicWifiProvCtrlPtUuid), std::move(ctrl_reply));
            for (auto& dn : data_notifs) {
                inst->gatt_notifs.emplace_back(std::string(proto::kNordicWifiProvDataOutUuid), std::move(dn));
            }
            return PL_OK;
        }
    }
    return PL_ERR_NOT_FOUND;
}

int32_t bt_gatt_poll_notif(PlTransportHandle h, char* out_uuid, size_t uuid_cap,
                           uint8_t* out_buf, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !out_uuid || !out_buf || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (inst->gatt_notifs.empty()) return PL_ERR_TIMEOUT;
    auto front = std::move(inst->gatt_notifs.front());
    inst->gatt_notifs.pop_front();
    if (front.second.size() > *inout_len) { *inout_len = front.second.size(); return PL_ERR_BUFFER_TOO_SMALL; }
    std::snprintf(out_uuid, uuid_cap, "%s", front.first.c_str());
    if (!front.second.empty()) std::memcpy(out_buf, front.second.data(), front.second.size());
    *inout_len = front.second.size();
    return PL_OK;
}

int32_t bt_gatt_get_sec(PlTransportHandle h, uint32_t* out_level, bool* out_enc, bool* out_auth) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (out_level) *out_level = inst->security_level;
    if (out_enc)   *out_enc = inst->encrypted;
    if (out_auth)  *out_auth = inst->authenticated;
    return PL_OK;
}

int32_t bt_gatt_replace_bond(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    /* Clears stale bond and re-pairs cleanly (Section 3.5) */
    inst->stale_bond_pending = false;
    inst->encrypted = true;
    inst->authenticated = false;
    inst->security_level = 2;
    return PL_OK;
}

/* Management query hook exposing C ABI BLE provisioning helpers cleanly */
int32_t bt_mgmt_query(PlTransportHandle h, const char* action_c, const char* args_c,
                      char* out_json, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<BtInstance*>(h);
    if (!inst || !action_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view act(action_c);
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (!inst->pctx || !inst->pctx->hub || !inst->pctx->hub->reference_printer) return PL_ERR_UNSUPPORTED;

    /* Enforce stale_bond_pending identically to GATT; never silently clear without explicit replace_stale_bond */
    bool explicit_replace = false;
    auto parsed_args = parse_json(args_c ? args_c : "{}");
    if (parsed_args && parsed_args->is_object()) {
        if (auto* v = parsed_args->find("replace_stale_bond"); v && v->is_bool()) explicit_replace = v->as_bool();
    }
    if (inst->stale_bond_pending) {
        if (!explicit_replace) {
            return PL_ERR_SECURITY;
        }
        inst->stale_bond_pending = false;
        inst->encrypted = true;
        inst->authenticated = false;
        inst->security_level = 2;
    } else if (!inst->encrypted) {
        inst->encrypted = true;
        inst->authenticated = false;
        inst->security_level = 2;
    }

    auto& pr = *inst->pctx->hub->reference_printer;
    proto::WifiProvRequest req;
    if (act == "ble_prov_get_status") req.op_code = proto::WifiProvOpCode::GetStatus;
    else if (act == "ble_prov_scan")  req.op_code = proto::WifiProvOpCode::StartScan;
    else if (act == "ble_prov_forget_config") req.op_code = proto::WifiProvOpCode::ForgetConfig;
    else if (act == "ble_prov_set_config") {
        req.op_code = proto::WifiProvOpCode::SetConfig;
        if (auto j = parse_json(args_c ? args_c : "{}"); j && j->is_object()) {
            if (auto* v = j->find("ssid"); v && v->is_string()) req.ssid = v->as_string();
            if (auto* v = j->find("passphrase"); v && v->is_string()) req.passphrase = v->as_string();
            if (auto* v = j->find("security_type"); v && v->is_int()) req.security_type = static_cast<uint32_t>(v->as_int());
        }
    } else {
        return PL_ERR_UNSUPPORTED;
    }

    auto wire = proto::wifi_prov_encode_request(req);
    if (!wire) return static_cast<int32_t>(wire.error().code);
    std::vector<std::vector<uint8_t>> notifs;
    auto rep_wire = proto::handle_wifi_prov_peripheral_write(pr, *wire, notifs);
    auto rep = proto::wifi_prov_decode_response(rep_wire);
    if (!rep) return static_cast<int32_t>(rep.error().code);
    rep->security_level = inst->security_level;
    rep->unauthenticated_link_warning = !inst->authenticated;

    std::string s = rep->to_json().dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t bt_discover(void* ctx, const char*, char* out_json, size_t* inout_len) {
    auto* pctx = static_cast<BtProviderCtx*>(ctx);
    JsonValue arr = JsonValue::array();
    if (pctx && pctx->hub && pctx->hub->reference_printer) {
        JsonValue d = JsonValue::object();
        d["logical_device_id"] = "sim-ref-lp1";
        d["topology_key"] = "virtual:ref-lp1";
        d["transport_kind"] = "bluetooth";
        d["display_name"] = "PL-REF-LP1-PROV (BT Classic SPP + BLE Wi-Fi Prov)";
        d["manufacturer"] = "PeripheralLink Reference Lab";
        d["model"] = "PL-REF-LP1";
        d["serial_number"] = pctx->hub->reference_printer->serial_number();
        d["bt_address"] = "02:50:4C:00:00:01";
        d["is_virtual"] = true;
        JsonValue bs = JsonValue::array();
        JsonValue b1 = JsonValue::object();
        b1["scheme"] = "bt"; b1["locator"] = "02:50:4C:00:00:01"; b1["driver_binding"] = "v1-bt-spp";
        b1["is_virtual"] = true; b1["priority"] = 60;
        bs.push_back(std::move(b1));
        JsonValue b2 = JsonValue::object();
        b2["scheme"] = "ble"; b2["locator"] = "02:50:4C:00:00:01"; b2["driver_binding"] = "v1-ble-gatt";
        b2["is_virtual"] = true; b2["priority"] = 65;
        bs.push_back(std::move(b2));
        d["bindings"] = std::move(bs);
        arr.push_back(std::move(d));
    }
    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t bt_shutdown(void* ctx) {
    delete static_cast<BtProviderCtx*>(ctx);
    return PL_OK;
}

const char* const kBtSchemes[] = {"bt", "ble", "sim-bt", "sim-ble", nullptr};
const char* const kBtCaps[]    = {"device", "stream", "gatt_attribute", "management", nullptr};

const PlDeviceVTableV1        kBtDevVt  = {&bt_open, &bt_close, &bt_reset, &bt_get_info, &bt_get_state};
const PlStreamVTableV1        kBtStrVt  = {&bt_stream_write, &bt_stream_read, &bt_stream_drain, &bt_stream_flush, &bt_stream_avail};
const PlGattAttributeVTableV1 kBtGattVt = {&bt_gatt_discover, &bt_gatt_read, &bt_gatt_write, &bt_gatt_poll_notif, &bt_gatt_get_sec, &bt_gatt_replace_bond};
const PlManagementVTableV1    kBtMgmtVt = {&bt_mgmt_query};

} // namespace

PlProviderDescriptorV1 make_bluetooth_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new BtProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.bluetooth";
    d.transport_kind = "bluetooth";
    d.display_name = "Bluetooth (Classic RFCOMM/SPP, L2CAP, BLE GATT & Wi-Fi Provisioning)";
    d.version = "0.1.0";
    d.uri_schemes = kBtSchemes;
    d.capabilities = kBtCaps;
    d.config_schema_json = kBluetoothConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V4;
    d.provider_ctx = ctx;
    d.parse_uri = &bt_parse_uri;
    d.validate_config = &bt_validate_config;
    d.create_instance = &bt_create;
    d.destroy_instance = &bt_destroy;
    d.discover = &bt_discover;
    d.shutdown = &bt_shutdown;
    d.device_vtable = &kBtDevVt;
    d.stream_vtable = &kBtStrVt;
    d.gatt_vtable = &kBtGattVt;
    d.management_vtable = &kBtMgmtVt;
    return d;
}

} // namespace pl
