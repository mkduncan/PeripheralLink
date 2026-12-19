#include "pl/providers.hpp"
#include "pl/win_compat.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <errno.h>
  #include <fcntl.h>
  #include <unistd.h>
  #if defined(__linux__)
    #include <sys/ioctl.h>
    #include <linux/ppdev.h>
    #include <linux/parport.h>
  #endif
#endif

namespace pl {
namespace {

constexpr const char* kParallelConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["port"],
  "properties": {
    "port": { "type": "string", "minLength": 1, "maxLength": 128 },
    "ieee1284_mode": { "type": "string", "enum": ["compat", "nibble", "byte", "epp", "ecp"] },
    "virtual": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct ParProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

struct ParInstance {
    ParProviderCtx* pctx{nullptr};
    std::string port;
    std::string ieee1284_mode{"compat"};
    bool is_virtual{true};

    std::mutex mu;
    bool opened{false};
    uint8_t control_lines{0x0Cu}; /* nInit=1, SelectIn=1 */
#if defined(_WIN32)
    HANDLE win_lpt{INVALID_HANDLE_VALUE};
#else
    int ppdev_fd{-1};
#endif
};

int32_t par_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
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
    cfg["port"] = std::string(rest);
    cfg["virtual"] = (scheme == "sim-parallel" || rest.starts_with("sim:"));
    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t par_validate(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;
    auto* p = j->find("port");
    if (!p || !p->is_string() || p->as_string().empty() || contains_control_chars(p->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid parallel port name");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

int32_t par_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!ctx || !j || !out_handle) return PL_ERR_INVALID_ARG;
    auto* p = j->find("port");
    if (!p || !p->is_string() || p->as_string().empty()) return PL_ERR_INVALID_ARG;
    auto* inst = new ParInstance();
    inst->pctx = static_cast<ParProviderCtx*>(ctx);
    inst->port = p->as_string();
    if (auto* v = j->find("ieee1284_mode"); v && v->is_string()) inst->ieee1284_mode = v->as_string();
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    *out_handle = inst;
    return PL_OK;
}

void par_destroy(void*, PlTransportHandle h) { delete static_cast<ParInstance*>(h); }

int32_t par_open(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        inst->opened = true;
        return PL_OK;
    }

#if defined(_WIN32)
    /* Native Windows LPT forward channel only; NEVER performs raw inb/outb port I/O (Section 7.3) */
    std::string path = inst->port.starts_with("\\\\.\\") ? inst->port : ("\\\\.\\" + inst->port);
    HANDLE fh = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (fh == INVALID_HANDLE_VALUE) {
        if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
        return PL_ERR_NOT_FOUND;
    }
    inst->win_lpt = fh;
    inst->opened = true;
    return PL_OK;
#elif defined(__linux__)
    int fd = ::open(inst->port.c_str(), O_RDWR | O_NONBLOCK);
    if (fd < 0) { if (out_os_err) *out_os_err = errno; return PL_ERR_NOT_FOUND; }
    if (ioctl(fd, PPCLAIM) != 0) { ::close(fd); return PL_ERR_BUSY; }
    inst->ppdev_fd = fd;
    inst->opened = true;
    return PL_OK;
#else
    (void)out_os_err;
    return PL_ERR_UNSUPPORTED;
#endif
}

int32_t par_close(PlTransportHandle h) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_OK;
#if defined(_WIN32)
    if (inst->win_lpt != INVALID_HANDLE_VALUE) { win_compat::cancel_io_ex(inst->win_lpt, nullptr); CloseHandle(inst->win_lpt); inst->win_lpt = INVALID_HANDLE_VALUE; }
#elif defined(__linux__)
    if (inst->ppdev_fd >= 0) { ioctl(inst->ppdev_fd, PPRELEASE); ::close(inst->ppdev_fd); inst->ppdev_fd = -1; }
#endif
    inst->opened = false;
    return PL_OK;
}

int32_t par_reset(PlTransportHandle, uint32_t, int64_t*) { return PL_OK; }

int32_t par_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    JsonValue j = JsonValue::object();
    j["display_name"] = "Parallel " + inst->port + " (IEEE 1284 " + inst->ieee1284_mode + ")";
    j["topology_key"] = inst->is_virtual ? "virtual:ref-lp1" : ("native:parallel:" + inst->port);
    j["is_usb_to_parallel_adapter"] = false;
#if defined(_WIN32)
    j["reverse_channel_os_support"] = inst->is_virtual
        ? "simulated_nibble_byte_ecp_epp"
        : "unavailable_on_stock_win32_lpt_forward_only";
#elif defined(__linux__)
    j["reverse_channel_os_support"] = "linux_ppdev_nibble_byte_ecp_epp";
#else
    j["reverse_channel_os_support"] = "unavailable_on_platform";
#endif
    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        j["status_register"] = static_cast<int64_t>(inst->pctx->hub->reference_printer->parallel_status_byte());
        j["ieee1284_id"] = inst->pctx->hub->reference_printer->ieee1284_device_id();
    }
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t par_get_state(PlTransportHandle h) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->mu);
    return inst->opened ? 1 : 0;
}

/* Forward-only write sink: strictly bounded & cancellable — NEVER hangs on stuck BUSY (Section 3.3 & 7.3) */
int32_t par_sink_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                       uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    *out_written = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        bool stuck_busy = false;
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            stuck_busy = inst->pctx->hub->reference_printer->traits().parallel_stuck_busy;
        }
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine &&
            inst->pctx->hub->engine->faults().check_and_fire(FaultKind::ParallelStuckBusy, inst->port, "parallel",
                                                             inst->pctx->hub->engine->now_ns(), nullptr, "BUSY stuck high")) {
            stuck_busy = true;
        }
        if (stuck_busy) {
            return PL_ERR_BUSY; /* Bounded failure; never hangs! */
        }
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            (void)inst->pctx->hub->reference_printer->feed_bytes("parallel", std::span<const uint8_t>(data, len));
        }
        *out_written = len;
        return PL_OK;
    }

#if defined(_WIN32)
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    DWORD written = 0;
    BOOL ok = WriteFile(inst->win_lpt, data, static_cast<DWORD>(len), &written, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov.hEvent, deadline_ms) == WAIT_TIMEOUT) {
            win_compat::cancel_io_ex(inst->win_lpt, &ov);
            DWORD cancelled_bytes = 0;
            (void)GetOverlappedResult(inst->win_lpt, &ov, &cancelled_bytes, TRUE);
            CloseHandle(ov.hEvent);
            return PL_ERR_TIMEOUT;
        }
        GetOverlappedResult(inst->win_lpt, &ov, &written, FALSE);
    } else if (!ok) {
        if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
        CloseHandle(ov.hEvent);
        return PL_ERR_IO;
    }
    CloseHandle(ov.hEvent);
    *out_written = written;
    return PL_OK;
#else
    if (inst->ppdev_fd < 0) return PL_ERR_NOT_OPEN;
    ssize_t w = ::write(inst->ppdev_fd, data, len);
    if (w < 0) {
        if (out_os_err) *out_os_err = errno;
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? PL_ERR_TIMEOUT : PL_ERR_IO;
    }
    *out_written = static_cast<size_t>(w);
    (void)deadline_ms;
    return PL_OK;
#endif
}

int32_t par_sink_drain(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    std::lock_guard lk(inst->mu);
    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer &&
        inst->pctx->hub->reference_printer->traits().parallel_stuck_busy) {
        return PL_ERR_BUSY; /* Flush NEVER blocks indefinitely on busy device (Section 7.3) */
    }
    return PL_OK;
}

int32_t par_mgmt_query(PlTransportHandle h, const char* action_c, const char*, char* out_json, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<ParInstance*>(h);
    if (!inst || !action_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view act(action_c);
    std::lock_guard lk(inst->mu);
    JsonValue out = JsonValue::object();
    if (act == "ieee1284_id") {
        if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            out["ieee1284_id"] = inst->pctx->hub->reference_printer->ieee1284_device_id();
            out["mode"] = "nibble_reverse";
        } else {
            return PL_ERR_UNSUPPORTED;
        }
    } else if (act == "status_lines") {
        uint8_t st = (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer)
                   ? inst->pctx->hub->reference_printer->parallel_status_byte() : 0x18u;
        out["raw"] = static_cast<int64_t>(st);
        out["busy"] = (st & 0x80u) != 0;
        out["paper_out"] = (st & 0x20u) != 0;
        out["select"] = (st & 0x10u) != 0;
        out["no_fault"] = (st & 0x08u) != 0;
    } else {
        return PL_ERR_UNSUPPORTED;
    }
    std::string s = out.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t par_discover(void* ctx, const char*, char* out_json, size_t* inout_len) {
    auto* pctx = static_cast<ParProviderCtx*>(ctx);
    JsonValue arr = JsonValue::array();
    if (pctx && pctx->hub && pctx->hub->reference_printer) {
        JsonValue d = JsonValue::object();
        d["logical_device_id"] = "sim-ref-lp1";
        d["topology_key"] = "virtual:ref-lp1";
        d["transport_kind"] = "parallel";
        d["display_name"] = "PL-REF-LP1 (Simulated IEEE 1284 Parallel LPT1)";
        d["is_virtual"] = true;
        JsonValue bs = JsonValue::array();
        JsonValue b = JsonValue::object();
        b["scheme"] = "sim-parallel"; b["locator"] = "LPT1"; b["driver_binding"] = "v1-ieee1284-sink";
        b["is_virtual"] = true; b["priority"] = 80;
        bs.push_back(std::move(b));
        d["bindings"] = std::move(bs);
        arr.push_back(std::move(d));
    }
    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t par_shutdown(void* ctx) { delete static_cast<ParProviderCtx*>(ctx); return PL_OK; }

const char* const kParSchemes[] = {"parallel", "sim-parallel", nullptr};
/* Strictly write_only_sink (NO stream capability!), enforcing Section 9.1 compile & runtime safety */
const char* const kParCaps[]    = {"device", "write_only_sink", "management", nullptr};

const PlDeviceVTableV1       kParDevVt  = {&par_open, &par_close, &par_reset, &par_get_info, &par_get_state};
const PlWriteOnlySinkVTableV1 kParSnkVt = {&par_sink_write, &par_sink_drain};
const PlManagementVTableV1   kParMgmtVt = {&par_mgmt_query};

} // namespace

PlProviderDescriptorV1 make_parallel_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new ParProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.parallel";
    d.transport_kind = "parallel";
    d.display_name = "Parallel (IEEE 1284 Forward Sink / ppdev / QEMU Parport)";
    d.version = "0.4.0";
    d.uri_schemes = kParSchemes;
    d.capabilities = kParCaps;
    d.config_schema_json = kParallelConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V4;
    d.provider_ctx = ctx;
    d.parse_uri = &par_parse_uri;
    d.validate_config = &par_validate;
    d.create_instance = &par_create;
    d.destroy_instance = &par_destroy;
    d.discover = &par_discover;
    d.shutdown = &par_shutdown;
    d.device_vtable = &kParDevVt;
    d.sink_vtable = &kParSnkVt;
    d.management_vtable = &kParMgmtVt;
    return d;
}

} // namespace pl
