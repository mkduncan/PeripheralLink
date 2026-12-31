#include "pl/c_api.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>

#include "pl/connection_policy.hpp"
#include "pl/diagnostics.hpp"
#include "pl/profile.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

namespace {

/* So that a failure in one thread does not hide that of another. The number outlives the context, an address can come again. */
struct ThreadError {
    uint64_t context_id{0};
    pl::Error error{};
};
thread_local ThreadError t_last_error;
std::atomic<uint64_t> g_contexts{0};

} // namespace

struct PlContextOpaque {
    const uint64_t id{++g_contexts};
    pl::DiagnosticsBus diag;
    pl::ProviderRegistry registry;
    pl::ProfileStore profiles;
    std::shared_ptr<pl::SimulationHub> sim_hub;
    std::mutex err_mu;
    pl::Error last_error{};

    PlContextOpaque() : diag(4096), registry(diag), sim_hub(pl::SimulationHub::create_default()) {
        profiles.register_builtin_profiles();
#ifdef PL_ENABLE_SERIAL
        (void)registry.register_provider(pl::make_serial_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_ETHERNET
        (void)registry.register_provider(pl::make_ethernet_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_USB
        (void)registry.register_provider(pl::make_usb_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_PARALLEL
        (void)registry.register_provider(pl::make_parallel_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_BLUETOOTH
        (void)registry.register_provider(pl::make_bluetooth_provider_descriptor(sim_hub));
#endif
#ifdef PL_ENABLE_WIFI
        (void)registry.register_provider(pl::make_wifi_provider_descriptor(sim_hub));
#endif
    }

    void set_err(const pl::Error& e) {
        t_last_error = {id, e};
        std::lock_guard lk(err_mu);
        last_error = e;
    }

    pl::Error get_err() {
        if (t_last_error.context_id == id) return t_last_error.error;
        std::lock_guard lk(err_mu);
        return last_error;
    }
};

struct PlDeviceOpaque {
    PlContextOpaque* ctx{nullptr};
    std::shared_ptr<pl::IDevice> device;
};

struct PlSessionOpaque {
    PlContextOpaque* ctx{nullptr};
    std::unique_ptr<pl::DeviceSession> session;
};

namespace {

/* Two-call sizing convention: out==nullptr queries required buffer size */
int32_t copy_str_out(const std::string& s, char* out, size_t* inout_len) {
    if (!inout_len) return PL_ERR_INVALID_ARG;
    if (!out || s.size() + 1 > *inout_len) {
        *inout_len = s.size() + 1;
        return PL_ERR_BUFFER_TOO_SMALL;
    }
    std::memcpy(out, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t failed(pl_device_t dev, const pl::Error& e) {
    if (dev->ctx) dev->ctx->set_err(e);
    return static_cast<int32_t>(e.code);
}

int32_t cannot(pl_device_t dev, const std::string& what) {
    const std::string kind = dev->device->identity().transport_kind;
    return failed(dev, pl::Error::make(pl::ErrorCode::Unsupported, "the " + kind + " transport does not support " + what + " on this device", kind, what));
}

#define PL_C_TRY try {
#define PL_C_CATCH } catch (const std::bad_alloc&) { return PL_ERR_RESOURCE_LIMIT; } catch (...) { return PL_ERR_INTERNAL; }

class RegistryConnectionOps final : public pl::IConnectionOps {
public:
    RegistryConnectionOps(pl::ProviderRegistry& reg, std::string kind, pl::JsonValue base_cfg,
                          const pl::ProfileSessionConfig& sess_cfg)
        : reg_(reg), kind_(std::move(kind)), base_cfg_(std::move(base_cfg)), sess_cfg_(sess_cfg) {}

    bool is_serial() const noexcept override { return kind_ == "serial"; }
    bool is_bluetooth_serial() const noexcept override {
        auto* v = base_cfg_.find("bt_serial");
        return v && v->is_bool() && v->as_bool();
    }
    bool is_write_only_sink() const noexcept override {
        return kind_ == "parallel" || (base_cfg_.find("access_path") && base_cfg_.find("access_path")->as_string() == "printqueue");
    }

    pl::VoidResult try_open(const std::optional<pl::SerialSettings>& serial_override, pl::Deadline deadline) override {
        pl::JsonValue cfg = base_cfg_;
        if (serial_override) {
            cfg["baud_rate"] = static_cast<int64_t>(serial_override->baud_rate);
            cfg["data_bits"] = static_cast<int64_t>(serial_override->data_bits);
            cfg["stop_bits"] = static_cast<int64_t>(serial_override->stop_bits);
            cfg["parity"] = std::string(1, serial_override->parity);
            cfg["flow_control"] = serial_override->flow_control;
        }
        auto dev = reg_.create_device(kind_, cfg);
        if (!dev) return std::unexpected(dev.error());
        auto opened = (*dev)->open(deadline);
        if (!opened) return std::unexpected(opened.error());
        active_ = std::move(*dev);
        return {};
    }

    void close_handle() override {
        if (active_) { (void)active_->close(); active_.reset(); }
    }

    pl::Result<std::string> run_readonly_probe(std::string_view probe_cmd, uint32_t timeout_ms) override {
        if (!active_) return std::unexpected(pl::Error::make(pl::ErrorCode::NotOpen, "Not open"));
        pl::DeviceSession s(*active_, sess_cfg_);
        auto r = s.send_command(probe_cmd, true, pl::Deadline::from_ms(timeout_ms));
        if (!r) return std::unexpected(r.error());
        return r->reply;
    }

    void sleep_ms(uint32_t ms) override {
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }

    pl::DevicePtr take_device() { return std::move(active_); }

private:
    pl::ProviderRegistry& reg_;
    std::string kind_;
    pl::JsonValue base_cfg_;
    pl::ProfileSessionConfig sess_cfg_;
    pl::DevicePtr active_;
};

} // namespace

extern "C" {

uint32_t pl_abi_version(void) { return PL_C_ABI_VERSION; }
const char* pl_sdk_version(void) { return "0.14.0"; }
const char* pl_status_name(int32_t status) {
    return pl::error_code_name(static_cast<pl::ErrorCode>(status)).data();
}

int32_t pl_context_create(pl_context_t* out_ctx) {
    PL_C_TRY
    if (!out_ctx) return PL_ERR_INVALID_ARG;
    *out_ctx = new PlContextOpaque();
    return PL_OK;
    PL_C_CATCH
}

void pl_context_destroy(pl_context_t ctx) {
    try { delete ctx; } catch (...) {}
}

int32_t pl_register_provider(pl_context_t ctx, const PlProviderDescriptorV1* desc) {
    PL_C_TRY
    if (!ctx || !desc) return PL_ERR_INVALID_ARG;
    auto r = ctx->registry.register_provider(*desc);
    if (!r) { ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_load_plugin(pl_context_t ctx, const char* shared_lib_path) {
    PL_C_TRY
    if (!ctx || !shared_lib_path) return PL_ERR_INVALID_ARG;
    auto r = ctx->registry.load_plugin(shared_lib_path);
    if (!r) { ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_list_providers_json(pl_context_t ctx, char* out_json, size_t* inout_len) {
    PL_C_TRY
    if (!ctx || !inout_len) return PL_ERR_INVALID_ARG;
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& p : ctx->registry.list_providers()) arr.push_back(p.to_json());
    return copy_str_out(arr.dump(), out_json, inout_len);
    PL_C_CATCH
}

int32_t pl_load_profile_file(pl_context_t ctx, const char* path, char* out_profile_id, size_t id_cap) {
    PL_C_TRY
    if (!ctx || !path) return PL_ERR_INVALID_ARG;
    auto r = ctx->profiles.load_profile_file(path);
    if (!r) { ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    if (out_profile_id && id_cap) std::snprintf(out_profile_id, id_cap, "%s", r->c_str());
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_load_profile_json(pl_context_t ctx, const char* json_text, char* out_profile_id, size_t id_cap) {
    PL_C_TRY
    if (!ctx || !json_text) return PL_ERR_INVALID_ARG;
    auto r = ctx->profiles.load_profile_json(json_text);
    if (!r) { ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    if (out_profile_id && id_cap) std::snprintf(out_profile_id, id_cap, "%s", r->c_str());
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_discover_json(pl_context_t ctx, const char* filter_json, char* out_json, size_t* inout_len) {
    PL_C_TRY
    if (!ctx || !inout_len) return PL_ERR_INVALID_ARG;
    pl::JsonValue filt = pl::JsonValue::object();
    if (filter_json && filter_json[0]) {
        if (auto p = pl::parse_json(filter_json); p) filt = std::move(*p);
    }
    auto r = ctx->registry.discover_all(filt);
    if (!r) { ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& d : *r) arr.push_back(d.to_json());
    return copy_str_out(arr.dump(), out_json, inout_len);
    PL_C_CATCH
}

int32_t pl_connect_uri(pl_context_t ctx, const char* uri, uint32_t deadline_ms, pl_device_t* out_dev) {
    PL_C_TRY
    if (!ctx || !uri || !out_dev) return PL_ERR_INVALID_ARG;
    auto dev = ctx->registry.create_from_uri(uri);
    if (!dev) { ctx->set_err(dev.error()); return static_cast<int32_t>(dev.error().code); }
    auto opened = (*dev)->open(pl::Deadline::from_ms(deadline_ms));
    if (!opened) { ctx->set_err(opened.error()); return static_cast<int32_t>(opened.error().code); }
    *out_dev = new PlDeviceOpaque{ctx, std::shared_ptr<pl::IDevice>(std::move(*dev))};
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_connect_with_policy(pl_context_t ctx, const char* uri, const char* profile_id,
                               uint32_t deadline_ms, pl_device_t* out_dev,
                               char* out_report_json, size_t* inout_report_len) {
    PL_C_TRY
    if (!ctx || !uri || !out_dev) return PL_ERR_INVALID_ARG;
    auto parsed = ctx->registry.parse_uri(uri);
    if (!parsed) { ctx->set_err(parsed.error()); return static_cast<int32_t>(parsed.error().code); }
    auto prof = ctx->profiles.get(profile_id && profile_id[0] ? profile_id : "pl-ref-lp1");
    if (!prof) { ctx->set_err(prof.error()); return static_cast<int32_t>(prof.error().code); }

    std::optional<pl::SerialSettings> caller_serial;
    if (parsed->first == "serial") {
        if (auto s = pl::SerialSettings::from_json(parsed->second); s) caller_serial = *s;
    }

    RegistryConnectionOps ops(ctx->registry, parsed->first, parsed->second, prof->session);
    pl::ConnectionPolicy pol;
    pl::ConnectionPolicyConfig pcfg;
    auto outcome = pol.execute(ops, *prof, caller_serial, pcfg, pl::Deadline::from_ms(deadline_ms));
    if (inout_report_len) {
        (void)copy_str_out(outcome.to_json().dump(), out_report_json, inout_report_len);
    }
    if (!outcome.connected) {
        ctx->set_err(pl::Error::make(pl::ErrorCode::Io, outcome.summary, "policy", "connect"));
        return PL_ERR_IO;
    }
    *out_dev = new PlDeviceOpaque{ctx, std::shared_ptr<pl::IDevice>(ops.take_device())};
    return PL_OK;
    PL_C_CATCH
}

void pl_device_close(pl_device_t dev) {
    try {
        if (!dev) return;
        if (dev->device) (void)dev->device->close();
        delete dev;
    } catch (...) {}
}

int32_t pl_device_info_json(pl_device_t dev, char* out_json, size_t* inout_len) {
    PL_C_TRY
    if (!dev || !dev->device || !inout_len) return PL_ERR_INVALID_ARG;
    return copy_str_out(dev->device->identity().to_json().dump(), out_json, inout_len);
    PL_C_CATCH
}

int32_t pl_device_capabilities_json(pl_device_t dev, char* out_json, size_t* inout_len) {
    PL_C_TRY
    if (!dev || !dev->device || !inout_len) return PL_ERR_INVALID_ARG;
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& c : dev->device->capabilities()) arr.push_back(c);
    return copy_str_out(arr.dump(), out_json, inout_len);
    PL_C_CATCH
}

int32_t pl_stream_write(pl_device_t dev, const uint8_t* data, size_t len, size_t* out_written, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !out_written || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    auto* st = dev->device->as_stream();
    if (!st) return cannot(dev, "a stream of bytes");
    auto r = st->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), len), pl::Deadline::from_ms(deadline_ms));
    if (!r) { if (dev->ctx) dev->ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    *out_written = *r;
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_stream_read(pl_device_t dev, uint8_t* buf, size_t cap, size_t* out_read, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !out_read || (cap > 0 && !buf)) return PL_ERR_INVALID_ARG;
    auto* st = dev->device->as_stream();
    if (!st) return cannot(dev, "a stream of bytes");
    auto r = st->read(std::span<std::byte>(reinterpret_cast<std::byte*>(buf), cap), pl::Deadline::from_ms(deadline_ms));
    if (!r) { if (dev->ctx) dev->ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    *out_read = *r;
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_sink_write(pl_device_t dev, const uint8_t* data, size_t len, size_t* out_written, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !out_written || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    auto* sk = dev->device->as_sink();
    if (!sk) return PL_ERR_UNSUPPORTED;
    auto r = sk->write_sink(std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), len), pl::Deadline::from_ms(deadline_ms));
    if (!r) { if (dev->ctx) dev->ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    *out_written = *r;
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_stream_drain(pl_device_t dev, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device) return PL_ERR_INVALID_ARG;
    auto* st = dev->device->as_stream();
    if (!st) return cannot(dev, "a stream of bytes");
    if (auto r = st->drain(pl::Deadline::from_ms(deadline_ms)); !r) return failed(dev, r.error());
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_datagram_send(pl_device_t dev, const uint8_t* data, size_t len, const char* peer, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    auto* dg = dev->device->as_datagram();
    if (!dg) return cannot(dev, "datagrams");
    auto r = dg->send_to(std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), len), peer ? peer : "", pl::Deadline::from_ms(deadline_ms));
    if (!r) return failed(dev, r.error());
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_datagram_receive(pl_device_t dev, uint8_t* buf, size_t cap, size_t* out_len,
                            char* out_peer, size_t peer_cap, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !out_len || (cap > 0 && !buf)) return PL_ERR_INVALID_ARG;
    auto* dg = dev->device->as_datagram();
    if (!dg) return cannot(dev, "datagrams");
    auto r = dg->recv_from(std::span<std::byte>(reinterpret_cast<std::byte*>(buf), cap), pl::Deadline::from_ms(deadline_ms));
    if (!r) return failed(dev, r.error());
    *out_len = r->first;
    if (out_peer && peer_cap) std::snprintf(out_peer, peer_cap, "%s", r->second.c_str());
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_device_query_json(pl_device_t dev, const char* action, const char* args_json,
                             char* out_json, size_t* inout_len, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !action || (out_json && !inout_len)) return PL_ERR_INVALID_ARG;
    pl::JsonValue args = pl::JsonValue::object();
    if (args_json && args_json[0]) {
        auto parsed = pl::parse_json(args_json);
        if (!parsed || !parsed->is_object()) return failed(dev, pl::Error::make(pl::ErrorCode::InvalidArg, "args_json is not a JSON object", "c_api", action));
        args = std::move(*parsed);
    }
    auto* mgmt = dev->device->as_management();
    if (!mgmt) return cannot(dev, action);
    auto r = mgmt->query(action, args, pl::Deadline::from_ms(deadline_ms));
    if (!r) return r.error().code == pl::ErrorCode::Unsupported ? cannot(dev, action) : failed(dev, r.error());
    return inout_len ? copy_str_out(r->dump(), out_json, inout_len) : PL_OK;
    PL_C_CATCH
}

int32_t pl_session_create(pl_context_t ctx, pl_device_t dev, const char* profile_id, pl_session_t* out_session) {
    PL_C_TRY
    if (!ctx || !dev || !dev->device || !out_session) return PL_ERR_INVALID_ARG;
    pl::ProfileSessionConfig scfg;
    if (profile_id && profile_id[0]) {
        auto prof = ctx->profiles.get(profile_id);
        if (!prof) { ctx->set_err(prof.error()); return static_cast<int32_t>(prof.error().code); }
        scfg = prof->session;
    }
    *out_session = new PlSessionOpaque{ctx, std::make_unique<pl::DeviceSession>(dev->device, scfg, &ctx->diag)};
    return PL_OK;
    PL_C_CATCH
}

void pl_session_destroy(pl_session_t session) {
    try { delete session; } catch (...) {}
}

int32_t pl_session_command(pl_session_t session, const char* cmd, bool idempotent,
                           char* out_reply, size_t* inout_len, uint32_t deadline_ms) {
    PL_C_TRY
    /* Validate output pointers BEFORE transmitting command */
    if (!session || !session->session || !cmd || !inout_len || (!out_reply && *inout_len > 0)) {
        return PL_ERR_INVALID_ARG;
    }
    auto r = session->session->send_command(cmd, idempotent, pl::Deadline::from_ms(deadline_ms));
    if (!r) { if (session->ctx) session->ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    return copy_str_out(r->reply, out_reply, inout_len);
    PL_C_CATCH
}

int32_t pl_session_download(pl_session_t session, const uint8_t* payload, size_t len,
                            uint32_t chunk_bytes, uint32_t pace_ms, uint32_t deadline_ms) {
    PL_C_TRY
    if (!session || !session->session || (!payload && len > 0)) return PL_ERR_INVALID_ARG;
    pl::BulkDownloadOptions opts;
    opts.chunk_bytes = chunk_bytes ? chunk_bytes : 1024u;
    opts.pace_ms = pace_ms;
    auto r = session->session->bulk_download("", std::span<const std::byte>(reinterpret_cast<const std::byte*>(payload), len),
                                             opts, pl::Deadline::from_ms(deadline_ms));
    if (!r) { if (session->ctx) session->ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_session_poll_unsolicited(pl_session_t session, char* out_line, size_t* inout_len) {
    PL_C_TRY
    if (!session || !session->session || !inout_len) return PL_ERR_INVALID_ARG;
    auto lines = session->session->take_unsolicited();
    std::string joined;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i > 0) joined.push_back('\n');
        joined += lines[i];
    }
    return copy_str_out(joined, out_line, inout_len);
    PL_C_CATCH
}

int32_t pl_session_check_liveness(pl_session_t session, uint32_t deadline_ms) {
    PL_C_TRY
    if (!session || !session->session) return PL_ERR_INVALID_ARG;
    auto r = session->session->check_liveness(pl::Deadline::from_ms(deadline_ms));
    if (!r) { if (session->ctx) session->ctx->set_err(r.error()); return static_cast<int32_t>(r.error().code); }
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_ble_prov_get_status_json(pl_device_t dev, char* out_json, size_t* inout_len, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !inout_len) return PL_ERR_INVALID_ARG;
    auto* mgmt = dev->device->as_management();
    if (!mgmt) return PL_ERR_UNSUPPORTED;
    auto r = mgmt->query("ble_prov_get_status", pl::JsonValue::object(), pl::Deadline::from_ms(deadline_ms));
    if (!r) return static_cast<int32_t>(r.error().code);
    return copy_str_out(r->dump(), out_json, inout_len);
    PL_C_CATCH
}

int32_t pl_ble_prov_scan_json(pl_device_t dev, char* out_json, size_t* inout_len, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !inout_len) return PL_ERR_INVALID_ARG;
    auto* mgmt = dev->device->as_management();
    if (!mgmt) return PL_ERR_UNSUPPORTED;
    auto r = mgmt->query("ble_prov_scan", pl::JsonValue::object(), pl::Deadline::from_ms(deadline_ms));
    if (!r) return static_cast<int32_t>(r.error().code);
    return copy_str_out(r->dump(), out_json, inout_len);
    PL_C_CATCH
}

int32_t pl_ble_prov_set_config(pl_device_t dev, const char* ssid, const char* passphrase,
                               uint32_t security_type, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device || !ssid) return PL_ERR_INVALID_ARG;
    auto* mgmt = dev->device->as_management();
    if (!mgmt) return PL_ERR_UNSUPPORTED;
    pl::JsonValue args = pl::JsonValue::object();
    args["ssid"] = ssid;
    args["passphrase"] = passphrase ? passphrase : "";
    args["security_type"] = static_cast<int64_t>(security_type);
    auto r = mgmt->query("ble_prov_set_config", args, pl::Deadline::from_ms(deadline_ms));
    if (!r) return static_cast<int32_t>(r.error().code);
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_ble_prov_forget_config(pl_device_t dev, uint32_t deadline_ms) {
    PL_C_TRY
    if (!dev || !dev->device) return PL_ERR_INVALID_ARG;
    auto* mgmt = dev->device->as_management();
    if (!mgmt) return PL_ERR_UNSUPPORTED;
    auto r = mgmt->query("ble_prov_forget_config", pl::JsonValue::object(), pl::Deadline::from_ms(deadline_ms));
    if (!r) return static_cast<int32_t>(r.error().code);
    return PL_OK;
    PL_C_CATCH
}

int32_t pl_diag_poll_json(pl_context_t ctx, size_t max_events, char* out_json, size_t* inout_len) {
    PL_C_TRY
    if (!ctx || !inout_len) return PL_ERR_INVALID_ARG;
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& ev : ctx->diag.poll(max_events)) arr.push_back(ev.to_json());
    return copy_str_out(arr.dump(), out_json, inout_len);
    PL_C_CATCH
}

void pl_last_error_json(pl_context_t ctx, char* out_json, size_t* inout_len) {
    try {
        if (!ctx || !inout_len) return;
        const pl::Error error = ctx->get_err();
        pl::JsonValue j = pl::JsonValue::object();
        j["code"] = static_cast<int64_t>(error.code);
        j["code_name"] = std::string(pl::error_code_name(error.code));
        j["os_error"] = error.os_error;
        j["source"] = error.source;
        j["operation"] = error.operation;
        j["message"] = error.message;
        (void)copy_str_out(j.dump(), out_json, inout_len);
    } catch (...) {}
}

} // extern "C"
