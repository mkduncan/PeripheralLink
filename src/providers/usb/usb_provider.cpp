#include "pl/providers.hpp"
#include "pl/win_compat.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <setupapi.h>
  #include <winspool.h>
  #include <winioctl.h>
  /* USBPRINT device interface GUID {28D78FAD-5A12-11D1-AE5B-0000F803A8C2} (documented WDK usbprint.h) */
  [[maybe_unused]] static const GUID kGuidDevInterfaceUsbPrint = {
      0x28D78FAD, 0x5A12, 0x11D1, {0xAE, 0x5B, 0x00, 0x00, 0xF8, 0x03, 0xA8, 0xC2}
  };
  /* Documented USBPRINT IOCTLs (FILE_DEVICE_UNKNOWN = 0x22, method buffered) */
  #ifndef IOCTL_USBPRINT_GET_LPT_STATUS
    #define IOCTL_USBPRINT_GET_LPT_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 12, METHOD_BUFFERED, FILE_ANY_ACCESS)
    #define IOCTL_USBPRINT_GET_1284_ID    CTL_CODE(FILE_DEVICE_UNKNOWN, 13, METHOD_BUFFERED, FILE_ANY_ACCESS)
    #define IOCTL_USBPRINT_SOFT_RESET     CTL_CODE(FILE_DEVICE_UNKNOWN, 16, METHOD_BUFFERED, FILE_ANY_ACCESS)
  #endif
#endif

namespace pl {
namespace {

constexpr const char* kUsbConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["selector"],
  "properties": {
    "selector": { "type": "string", "minLength": 1, "maxLength": 256 },
    "access_path": { "type": "string", "enum": ["auto", "usbprint", "winusb", "printqueue", "usbfs", "sim"] },
    "usb_class": { "type": "string", "enum": ["printer", "cdc_acm", "hid", "vendor_bulk", "composite", "usbtmc", "msc_fixture"] },
    "vid": { "type": "integer", "minimum": 0, "maximum": 65535 },
    "pid": { "type": "integer", "minimum": 0, "maximum": 65535 },
    "interface": { "type": "integer", "minimum": 0, "maximum": 15 },
    "alt_setting": { "type": "integer", "minimum": 0, "maximum": 15 },
    "virtual": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct UsbProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

struct UsbInstance {
    UsbProviderCtx* pctx{nullptr};
    std::string selector;
    std::string access_path{"auto"}; /* auto, usbprint, winusb, printqueue, sim */
    std::string usb_class{"printer"};
    uint16_t vid{0x1209u}; /* pid.codes private test VID (0x1209:0x0001..0x000F): for private testing only, not unique, never for physical hardware redistribution */
    uint16_t pid{0x0001u};
    uint8_t claimed_iface{0};
    uint8_t alt_setting{0};
    bool is_virtual{true};
    bool is_write_only_queue{false};

    std::mutex mu;
    bool opened{false};
    std::chrono::steady_clock::time_point enum_time;
    std::deque<uint8_t> bulk_in_buf;
    std::deque<uint8_t> intr_in_buf;
    bool ep_out_stalled{false};
    bool ep_in_stalled{false};
    std::vector<uint8_t> hid_feature_report{0x01, 0x50, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> msc_sector_zero = std::vector<uint8_t>(512, 0x00);

#if defined(_WIN32)
    HANDLE win_dev{INVALID_HANDLE_VALUE};
    HANDLE spool_printer{nullptr};
#endif
};

int32_t usb_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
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
    cfg["selector"] = std::string(rest);

    if (scheme == "printqueue") {
        cfg["access_path"] = "printqueue";
        cfg["usb_class"] = "printer";
        cfg["virtual"] = rest.starts_with("sim:") || rest.starts_with("PL-REF");
    } else if (scheme == "sim-usb") {
        cfg["access_path"] = "sim";
        cfg["virtual"] = true;
        if (rest.find("cdc") != std::string_view::npos) { cfg["usb_class"] = "cdc_acm"; cfg["pid"] = 2; }
        else if (rest.find("hid") != std::string_view::npos) { cfg["usb_class"] = "hid"; cfg["pid"] = 3; }
        else if (rest.find("vendor") != std::string_view::npos) { cfg["usb_class"] = "vendor_bulk"; cfg["pid"] = 4; }
        else if (rest.find("composite") != std::string_view::npos) { cfg["usb_class"] = "composite"; cfg["pid"] = 5; }
        else if (rest.find("usbtmc") != std::string_view::npos) { cfg["usb_class"] = "usbtmc"; cfg["pid"] = 9; }
        else if (rest.find("msc") != std::string_view::npos) { cfg["usb_class"] = "msc_fixture"; cfg["pid"] = 7; }
        else if (rest.find("winusb") != std::string_view::npos) { cfg["access_path"] = "winusb"; cfg["usb_class"] = "printer"; cfg["pid"] = 1; }
        else if (rest.find("usbprint") != std::string_view::npos) { cfg["access_path"] = "usbprint"; cfg["usb_class"] = "printer"; cfg["pid"] = 1; }
        else { cfg["usb_class"] = "printer"; cfg["pid"] = 1; }
        cfg["vid"] = 0x1209;
    } else {
        /* usb:<vid>:<pid> or usb:sim:... (0x1209:0x0001..0x000F are pid.codes private test IDs only) */
        if (rest.starts_with("sim:") || rest.starts_with("1209:") || rest.starts_with("vid=1209")) {
            cfg["virtual"] = true;
            cfg["access_path"] = "sim";
            cfg["vid"] = 0x1209;
            cfg["pid"] = 1;
        } else {
            cfg["virtual"] = false;
            cfg["access_path"] = "auto";
        }
    }

    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_validate_config(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid JSON");
        return PL_ERR_SCHEMA_INVALID;
    }
    auto* sel = j->find("selector");
    if (!sel || !sel->is_string() || sel->as_string().empty() || contains_control_chars(sel->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Missing or invalid USB selector");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

int32_t usb_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    if (!ctx || !json_cfg || !out_handle) return PL_ERR_INVALID_ARG;
    auto j = parse_json(json_cfg);
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;

    auto* inst = new UsbInstance();
    inst->pctx = static_cast<UsbProviderCtx*>(ctx);
    inst->selector = j->find("selector")->as_string();
    if (auto* v = j->find("access_path"); v && v->is_string()) inst->access_path = v->as_string();
    if (auto* v = j->find("usb_class"); v && v->is_string()) inst->usb_class = v->as_string();
    if (auto* v = j->find("vid"); v && v->is_int()) inst->vid = static_cast<uint16_t>(v->as_int());
    if (auto* v = j->find("pid"); v && v->is_int()) inst->pid = static_cast<uint16_t>(v->as_int());
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    inst->is_write_only_queue = (inst->access_path == "printqueue");
    inst->enum_time = std::chrono::steady_clock::now();
    *out_handle = inst;
    return PL_OK;
}

void usb_destroy(void*, PlTransportHandle h) {
    delete static_cast<UsbInstance*>(h);
}

int32_t usb_open(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        /* Section 3.1 trait: post-enumeration silence — bounded wait-and-retry, never uninstall/fail prematurely */
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            uint32_t silence_ms = inst->pctx->hub->reference_printer->traits().usb_post_enum_silence_ms;
            if (silence_ms > 0) {
                if (silence_ms > deadline_ms) return PL_ERR_TIMEOUT;
                std::this_thread::sleep_for(std::chrono::milliseconds(silence_ms));
            }
        }
        inst->bulk_in_buf.clear();
        inst->ep_out_stalled = false;
        inst->ep_in_stalled = false;
        inst->opened = true;
        return PL_OK;
    }

#if defined(_WIN32)
    if (inst->access_path == "printqueue") {
        std::string qname = inst->selector;
        HANDLE hp = nullptr;
        if (!OpenPrinterA(qname.data(), &hp, nullptr)) {
            if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
            return PL_ERR_NOT_FOUND;
        }
        inst->spool_printer = hp;
        inst->opened = true;
        return PL_OK;
    }
    /* Native USBPRINT or WinUSB device interface path (never detaches or rebinds any driver!) */
    HANDLE fh = CreateFileA(inst->selector.c_str(), GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (fh == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (out_os_err) *out_os_err = static_cast<int64_t>(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) return PL_ERR_BUSY;
        return PL_ERR_NOT_FOUND;
    }
    inst->win_dev = fh;
    inst->opened = true;
    return PL_OK;
#else
    (void)deadline_ms; (void)out_os_err;
    return PL_ERR_NOT_FOUND;
#endif
}

int32_t usb_close(PlTransportHandle h) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_OK;
#if defined(_WIN32)
    if (inst->win_dev != INVALID_HANDLE_VALUE) { CloseHandle(inst->win_dev); inst->win_dev = INVALID_HANDLE_VALUE; }
    if (inst->spool_printer) { ClosePrinter(inst->spool_printer); inst->spool_printer = nullptr; }
#endif
    inst->opened = false;
    return PL_OK;
}

int32_t usb_reset(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->bulk_in_buf.clear();
    inst->ep_out_stalled = false;
    inst->ep_in_stalled = false;
    /* Section 3.1: SOFT_RESET stall is normal, NOT a failure! */
    if (inst->is_virtual && inst->usb_class == "printer" && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        auto sr = inst->pctx->hub->reference_printer->usb_soft_reset();
        if (!sr && sr.error().code == ErrorCode::Stalled) {
            return PL_OK; /* Stall on SOFT_RESET treated as normal per Section 3.1 */
        }
    }
    return PL_OK;
}

int32_t usb_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    JsonValue j = JsonValue::object();
    j["display_name"] = "USB[" + inst->usb_class + ":" + inst->access_path + "] " + inst->selector;
    j["topology_key"] = inst->is_virtual ? "virtual:ref-lp1" : ("native:usb:" + inst->selector);
    j["usb_vid"] = static_cast<int64_t>(inst->vid);
    j["usb_pid"] = static_cast<int64_t>(inst->pid);
    j["access_path"] = inst->access_path;
    j["usb_class"] = inst->usb_class;
    j["is_virtual"] = inst->is_virtual;
    /* Instance-level capability separation (printqueue is strictly write_only_sink, NEVER stream) */
    JsonValue caps = JsonValue::array();
    caps.push_back("device");
    if (inst->is_write_only_queue) {
        caps.push_back("write_only_sink");
    } else {
        caps.push_back("stream");
        caps.push_back("usb_endpoint");
    }
    j["capabilities"] = std::move(caps);
    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        j["serial_number"] = inst->pctx->hub->reference_printer->serial_number();
        j["ieee1284_id"] = inst->pctx->hub->reference_printer->ieee1284_device_id();
    }
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_get_state(PlTransportHandle h) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->mu);
    return inst->opened ? 1 : 0;
}

int32_t usb_feed_out_locked(UsbInstance* inst, const uint8_t* data, size_t len) {
    if (inst->ep_out_stalled) return PL_ERR_STALLED;
    /* Full-speed 64-byte bulk packet segmentation semantics preserved */
    if (inst->usb_class == "printer" || inst->usb_class == "cdc_acm" || inst->usb_class == "composite") {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto resp = inst->pctx->hub->reference_printer->feed_bytes(
                inst->is_write_only_queue ? "parallel" : "usb", std::span<const uint8_t>(data, len));
            if (!inst->is_write_only_queue) {
                inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), resp.bytes.begin(), resp.bytes.end());
            }
        }
    } else if (inst->usb_class == "vendor_bulk" || inst->usb_class == "usbtmc") {
        /* Echo framed response for generic vendor bulk / USBTMC test model */
        inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), data, data + len);
    } else if (inst->usb_class == "hid") {
        /* HID output report -> mirrored into interrupt IN report */
        inst->intr_in_buf.insert(inst->intr_in_buf.end(), data, data + std::min<size_t>(len, 64u));
        inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), data, data + std::min<size_t>(len, 64u));
    } else if (inst->usb_class == "msc_fixture") {
        /* Minimal Mass Storage CBW (31 bytes, signature USBC 0x43425355) -> CSW (13 bytes USBS) */
        if (len >= 31 && data[0] == 'U' && data[1] == 'S' && data[2] == 'B' && data[3] == 'C') {
            uint8_t csw[13] = {'U','S','B','S', data[4], data[5], data[6], data[7], 0, 0, 0, 0, 0};
            inst->bulk_in_buf.insert(inst->bulk_in_buf.end(), csw, csw + sizeof(csw));
        }
    }
    return PL_OK;
}

int32_t usb_stream_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                         uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_written || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    *out_written = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->is_write_only_queue) return PL_ERR_UNSUPPORTED; /* Use IWriteOnlySink for printqueue! */
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        int32_t rc = usb_feed_out_locked(inst, data, len);
        if (rc != PL_OK) return rc;
        *out_written = len;
        return PL_OK;
    }
#if defined(_WIN32)
    /* Proper overlapped WriteFile + CancelIoEx + GetOverlappedResult drain on FILE_FLAG_OVERLAPPED handle */
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    DWORD written = 0;
    BOOL ok = WriteFile(inst->win_dev, data, static_cast<DWORD>(len), &written, &ov);
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, deadline_ms == 0 ? 1000u : deadline_ms) == WAIT_TIMEOUT) {
                win_compat::cancel_io_ex(inst->win_dev, &ov);
                DWORD drained = 0;
                (void)GetOverlappedResult(inst->win_dev, &ov, &drained, TRUE);
                CloseHandle(ov.hEvent);
                return PL_ERR_TIMEOUT;
            }
            if (!GetOverlappedResult(inst->win_dev, &ov, &written, FALSE)) {
                if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
                CloseHandle(ov.hEvent);
                return PL_ERR_IO;
            }
        } else {
            if (out_os_err) *out_os_err = static_cast<int64_t>(err);
            CloseHandle(ov.hEvent);
            return PL_ERR_IO;
        }
    }
    CloseHandle(ov.hEvent);
    *out_written = written;
    return PL_OK;
#else
    (void)deadline_ms; (void)out_os_err;
    return PL_ERR_UNSUPPORTED;
#endif
}

int32_t usb_stream_read(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
                        uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_read || (cap > 0 && !buf)) return PL_ERR_INVALID_ARG;
    *out_read = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->is_write_only_queue) return PL_ERR_UNSUPPORTED;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    if (inst->ep_in_stalled) return PL_ERR_STALLED;

    if (inst->is_virtual) {
        if (inst->bulk_in_buf.empty()) {
            if (deadline_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(deadline_ms, 5u)));
            return PL_ERR_TIMEOUT;
        }
        size_t n = std::min(cap, inst->bulk_in_buf.size());
        for (size_t i = 0; i < n; ++i) { buf[i] = inst->bulk_in_buf.front(); inst->bulk_in_buf.pop_front(); }
        *out_read = n;
        return PL_OK;
    }
#if defined(_WIN32)
    /* Proper overlapped ReadFile + CancelIoEx + GetOverlappedResult drain */
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    DWORD nread = 0;
    BOOL ok = ReadFile(inst->win_dev, buf, static_cast<DWORD>(cap), &nread, &ov);
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, deadline_ms == 0 ? 1000u : deadline_ms) == WAIT_TIMEOUT) {
                win_compat::cancel_io_ex(inst->win_dev, &ov);
                DWORD drained = 0;
                (void)GetOverlappedResult(inst->win_dev, &ov, &drained, TRUE);
                CloseHandle(ov.hEvent);
                return PL_ERR_TIMEOUT;
            }
            if (!GetOverlappedResult(inst->win_dev, &ov, &nread, FALSE)) {
                if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
                CloseHandle(ov.hEvent);
                return PL_ERR_IO;
            }
        } else {
            if (out_os_err) *out_os_err = static_cast<int64_t>(err);
            CloseHandle(ov.hEvent);
            return PL_ERR_IO;
        }
    }
    CloseHandle(ov.hEvent);
    if (nread == 0) return PL_ERR_TIMEOUT;
    *out_read = nread;
    return PL_OK;
#else
    (void)out_os_err;
    return PL_ERR_TIMEOUT;
#endif
}

int32_t usb_stream_drain(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) { return PL_OK; }
int32_t usb_stream_flush(PlTransportHandle h, int64_t*) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->bulk_in_buf.clear();
    return PL_OK;
}
int32_t usb_stream_avail(PlTransportHandle h, size_t* out_bytes) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_bytes) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    *out_bytes = inst->bulk_in_buf.size();
    return PL_OK;
}

/* Write-only sink path for OS Print Queue RAW jobs (Section 3.1 & 9.1) */
int32_t usb_sink_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                       uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    *out_written = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            (void)inst->pctx->hub->reference_printer->feed_bytes("parallel", std::span<const uint8_t>(data, len));
        }
        *out_written = len;
        return PL_OK;
    }
#if defined(_WIN32)
    if (inst->spool_printer) {
        DOC_INFO_1A di{};
        char doc_name[] = "PeripheralLink RAW Job";
        char data_type[] = "RAW";
        di.pDocName = doc_name;
        di.pDatatype = data_type;
        if (StartDocPrinterA(inst->spool_printer, 1, reinterpret_cast<LPBYTE>(&di)) == 0) {
            if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
            return PL_ERR_IO;
        }
        StartPagePrinter(inst->spool_printer);
        DWORD written = 0;
        BOOL ok = WritePrinter(inst->spool_printer, const_cast<uint8_t*>(data), static_cast<DWORD>(len), &written);
        EndPagePrinter(inst->spool_printer);
        EndDocPrinter(inst->spool_printer);
        if (!ok) { if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError()); return PL_ERR_IO; }
        *out_written = written;
        return PL_OK;
    }
#endif
    (void)out_os_err;
    return PL_ERR_UNSUPPORTED;
}

int32_t usb_sink_drain(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) { return PL_OK; }

/* USB Endpoint vtable: descriptors, class requests (GET_DEVICE_ID, GET_PORT_STATUS, SOFT_RESET), bulk, interrupt, clear_halt */
int32_t usb_get_descriptors(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);

    JsonValue j = JsonValue::object();
    j["bcdUSB"] = "0200";
    j["bMaxPacketSize0"] = 8; /* Section 3.1: 8-byte EP0 full-speed control endpoint */
    j["idVendor"] = static_cast<int64_t>(inst->vid);
    j["idProduct"] = static_cast<int64_t>(inst->pid);
    j["speed"] = "full_speed_12mbps";
    j["usb_class"] = inst->usb_class;

    JsonValue ifaces = JsonValue::array();
    auto add_iface = [&](int num, int cls, int sub, int proto, int ep_out, int ep_in) {
        JsonValue inf = JsonValue::object();
        inf["bInterfaceNumber"] = num;
        inf["bAlternateSetting"] = 0;
        inf["bInterfaceClass"] = cls;
        inf["bInterfaceSubClass"] = sub;
        inf["bInterfaceProtocol"] = proto;
        JsonValue eps = JsonValue::array();
        if (ep_out) { JsonValue e = JsonValue::object(); e["addr"] = ep_out; e["type"] = "bulk"; e["maxPacketSize"] = 64; eps.push_back(std::move(e)); }
        if (ep_in)  { JsonValue e = JsonValue::object(); e["addr"] = ep_in;  e["type"] = (cls == 3 ? "interrupt" : "bulk"); e["maxPacketSize"] = 64; eps.push_back(std::move(e)); }
        inf["endpoints"] = std::move(eps);
        ifaces.push_back(std::move(inf));
    };

    if (inst->usb_class == "printer") add_iface(0, 0x07, 0x01, 0x02, 0x01, 0x81);
    else if (inst->usb_class == "cdc_acm") { add_iface(0, 0x02, 0x02, 0x01, 0, 0x82); add_iface(1, 0x0A, 0x00, 0x00, 0x01, 0x81); }
    else if (inst->usb_class == "hid") add_iface(0, 0x03, 0x00, 0x00, 0x01, 0x81);
    else if (inst->usb_class == "vendor_bulk") add_iface(0, 0xFF, 0x00, 0x00, 0x01, 0x81);
    else if (inst->usb_class == "composite") {
        add_iface(0, 0x07, 0x01, 0x02, 0x01, 0x81);
        add_iface(1, 0x02, 0x02, 0x01, 0, 0x83);
        add_iface(2, 0x0A, 0x00, 0x00, 0x02, 0x82);
    } else if (inst->usb_class == "usbtmc") add_iface(0, 0xFE, 0x03, 0x01, 0x01, 0x81);
    else if (inst->usb_class == "msc_fixture") add_iface(0, 0x08, 0x06, 0x50, 0x01, 0x81);

    j["interfaces"] = std::move(ifaces);
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_claim_iface(PlTransportHandle h, uint8_t iface_num, uint8_t alt_setting) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    inst->claimed_iface = iface_num;
    inst->alt_setting = alt_setting;
    return PL_OK;
}

int32_t usb_release_iface(PlTransportHandle, uint8_t) { return PL_OK; }

int32_t usb_control_xfer(PlTransportHandle h, uint8_t bm_req_type, uint8_t b_req,
                         uint16_t /*w_value*/, uint16_t /*w_index*/,
                         uint8_t* data, uint16_t w_length, size_t* out_actual,
                         uint32_t, int64_t*) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_actual) return PL_ERR_INVALID_ARG;
    *out_actual = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;

    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        auto& printer = *inst->pctx->hub->reference_printer;
        bool is_printer = (inst->usb_class == "printer" || inst->usb_class == "composite");
        /* USB Printer Class 1.1: GET_DEVICE_ID (0xA1, 0x00) */
        if (is_printer && bm_req_type == 0xA1u && b_req == 0x00u) {
            auto id_bytes = printer.usb_get_device_id();
            if (!id_bytes) return PL_ERR_IO;
            size_t n = std::min<size_t>(w_length, id_bytes->size());
            if (n > 0 && data) std::memcpy(data, id_bytes->data(), n);
            *out_actual = n;
            return PL_OK;
        }
        /* USB Printer Class 1.1: GET_PORT_STATUS (0xA1, 0x01) */
        if (is_printer && bm_req_type == 0xA1u && b_req == 0x01u) {
            auto st = printer.usb_get_port_status();
            if (!st) return PL_ERR_IO;
            if (w_length >= 1 && data) { data[0] = *st; *out_actual = 1; }
            return PL_OK;
        }
        /* USB Printer Class 1.1: SOFT_RESET (0x21, 0x02) — may stall; caller handles stall cleanly */
        if (is_printer && bm_req_type == 0x21u && b_req == 0x02u) {
            auto sr = printer.usb_soft_reset();
            if (!sr) return static_cast<int32_t>(sr.error().code);
            return PL_OK;
        }
        /* HID GET_REPORT (0xA1, 0x01) / SET_REPORT (0x21, 0x09) (not shadowed by Printer class) */
        if (inst->usb_class == "hid" && bm_req_type == 0xA1u && b_req == 0x01u && data && w_length > 0) {
            size_t n = std::min<size_t>(w_length, inst->hid_feature_report.size());
            if (n > 0) std::memcpy(data, inst->hid_feature_report.data(), n);
            *out_actual = n;
            return PL_OK;
        }
        if (inst->usb_class == "hid" && bm_req_type == 0x21u && b_req == 0x09u && data && w_length > 0) {
            inst->hid_feature_report.assign(data, data + std::min<size_t>(w_length, 64u));
            *out_actual = inst->hid_feature_report.size();
            return PL_OK;
        }
    }
    return PL_ERR_UNSUPPORTED;
}

int32_t usb_bulk_xfer(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                      size_t* out_actual, uint32_t deadline_ms, int64_t* out_os_err) {
    if ((endpoint & 0x80u) != 0u) {
        return usb_stream_read(h, data, len, out_actual, deadline_ms, nullptr, nullptr, out_os_err);
    }
    return usb_stream_write(h, data, len, out_actual, deadline_ms, nullptr, nullptr, out_os_err);
}

int32_t usb_intr_xfer(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                      size_t* out_actual, uint32_t, int64_t*) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst || !out_actual) return PL_ERR_INVALID_ARG;
    *out_actual = 0;
    std::lock_guard lk(inst->mu);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if ((endpoint & 0x80u) != 0u) {
        if (inst->intr_in_buf.empty()) return PL_ERR_TIMEOUT;
        size_t n = std::min(len, inst->intr_in_buf.size());
        for (size_t i = 0; i < n; ++i) { data[i] = inst->intr_in_buf.front(); inst->intr_in_buf.pop_front(); }
        *out_actual = n;
        return PL_OK;
    }
    inst->intr_in_buf.insert(inst->intr_in_buf.end(), data, data + std::min<size_t>(len, 64u));
    *out_actual = std::min<size_t>(len, 64u);
    return PL_OK;
}

int32_t usb_clear_halt(PlTransportHandle h, uint8_t endpoint, int64_t*) {
    auto* inst = static_cast<UsbInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->mu);
    if ((endpoint & 0x80u) != 0u) inst->ep_in_stalled = false;
    else inst->ep_out_stalled = false;
    return PL_OK;
}

int32_t usb_discover(void* ctx, const char*, char* out_json, size_t* inout_len) {
    if (!out_json || !inout_len) return PL_ERR_INVALID_ARG;
    auto* pctx = static_cast<UsbProviderCtx*>(ctx);
    JsonValue arr = JsonValue::array();

    if (pctx && pctx->hub && pctx->hub->reference_printer) {
        auto& pr = *pctx->hub->reference_printer;
        /* Section 3.1: simulate one logical unit exposed under USBPRINT, WinUSB, and PrintQueue simultaneously -> deduplicated to ONE! */
        auto make_binding_entry = [&](std::string id, std::string scheme, std::string loc, std::string drv, int prio, bool write_only) {
            JsonValue d = JsonValue::object();
            d["logical_device_id"] = id;
            d["topology_key"] = "virtual:ref-lp1";
            d["transport_kind"] = "usb";
            d["display_name"] = "PL-REF-LP1 (USB Printer Class 0x07/0x01/0x02)";
            d["manufacturer"] = "PeripheralLink Reference Lab";
            d["model"] = "PL-REF-LP1";
            d["serial_number"] = pr.serial_number();
            d["usb_vid"] = 0x1209;
            d["usb_pid"] = 0x0001;
            d["ieee1284_id"] = pr.ieee1284_device_id();
            d["is_virtual"] = true;
            JsonValue bs = JsonValue::array();
            JsonValue b = JsonValue::object();
            b["scheme"] = scheme; b["locator"] = loc; b["driver_binding"] = drv;
            b["is_virtual"] = true; b["priority"] = prio;
            JsonValue caps = JsonValue::array();
            caps.push_back("device");
            if (write_only) { caps.push_back("write_only_sink"); }
            else { caps.push_back("stream"); caps.push_back("usb_endpoint"); }
            b["capabilities"] = std::move(caps);
            bs.push_back(std::move(b));
            d["bindings"] = std::move(bs);
            arr.push_back(std::move(d));
        };
        make_binding_entry("sim-usb-usbprint", "sim-usb", "usbprint:ref-lp1", "usbprint", 10, false);
        if (pr.traits().usb_multi_binding_sim) {
            make_binding_entry("sim-usb-winusb", "sim-usb", "winusb:ref-lp1", "winusb", 20, false);
            make_binding_entry("sim-usb-spool", "printqueue", "sim:PL-REF-LP1", "spooler-raw", 50, true);
        }
    }

    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t usb_shutdown(void* ctx) {
    delete static_cast<UsbProviderCtx*>(ctx);
    return PL_OK;
}

const char* const kUsbSchemes[] = {"usb", "sim-usb", "printqueue", nullptr};
const char* const kUsbCaps[]    = {"device", "stream", "write_only_sink", "usb_endpoint", nullptr};

const PlDeviceVTableV1       kUsbDevVt  = {&usb_open, &usb_close, &usb_reset, &usb_get_info, &usb_get_state};
const PlStreamVTableV1       kUsbStrVt  = {&usb_stream_write, &usb_stream_read, &usb_stream_drain, &usb_stream_flush, &usb_stream_avail};
const PlWriteOnlySinkVTableV1 kUsbSnkVt = {&usb_sink_write, &usb_sink_drain};
const PlUsbEndpointVTableV1  kUsbEpVt   = {&usb_get_descriptors, &usb_claim_iface, &usb_release_iface, &usb_control_xfer, &usb_bulk_xfer, &usb_intr_xfer, &usb_clear_halt};

} // namespace

PlProviderDescriptorV1 make_usb_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new UsbProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.usb";
    d.transport_kind = "usb";
    d.display_name = "USB (Printer Class, WinUSB, USBPRINT, PrintQueue, CDC, HID, Vendor, Composite)";
    d.version = "0.1.1";
    d.uri_schemes = kUsbSchemes;
    d.capabilities = kUsbCaps;
    d.config_schema_json = kUsbConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V3 | PL_FIDELITY_V4;
    d.provider_ctx = ctx;
    d.parse_uri = &usb_parse_uri;
    d.validate_config = &usb_validate_config;
    d.create_instance = &usb_create;
    d.destroy_instance = &usb_destroy;
    d.discover = &usb_discover;
    d.shutdown = &usb_shutdown;
    d.device_vtable = &kUsbDevVt;
    d.stream_vtable = &kUsbStrVt;
    d.sink_vtable = &kUsbSnkVt;
    d.usb_vtable = &kUsbEpVt;
    return d;
}

} // namespace pl
