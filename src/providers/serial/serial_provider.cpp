#include "../../core/io_locks.hpp"
#include "pl/providers.hpp"
#include "pl/win_compat.hpp"
#include "pl_contract/pl_contract_defs.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <sstream>
#include <thread>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <setupapi.h>
  #include <devguid.h>
  #include <winspool.h>
#else
  #include <errno.h>
  #include <fcntl.h>
  #include <poll.h>
  #include <termios.h>
  #include <unistd.h>
  #include <sys/ioctl.h>
#endif
#if defined(__APPLE__)
  #include <IOKit/serial/ioss.h>
#endif

namespace pl {

std::shared_ptr<SimulationHub> SimulationHub::create_default(uint64_t seed) {
    auto hub = std::make_shared<SimulationHub>();
    hub->engine = std::make_shared<SimulationEngine>(seed, SimTimeMode::Virtual);
    hub->reference_printer = std::make_shared<ReferenceLabelPrinter>("PLREF-000001");
    return hub;
}

JsonValue PortOwnershipDiagnosis::to_json() const {
    JsonValue j = JsonValue::object();
    j["port_name"] = port_name;
    j["held_by_other_process"] = held_by_other_process;
    j["owner_pid"] = static_cast<int64_t>(owner_pid);
    j["owner_process"] = owner_process;
    j["owner_service"] = owner_service;
    j["diagnostic_detail"] = diagnostic_detail;
    return j;
}

PortOwnershipDiagnosis diagnose_port_ownership(std::string_view port_name, int64_t os_error) {
    PortOwnershipDiagnosis d;
    d.port_name = std::string(port_name);
#if defined(_WIN32)
    if (os_error == ERROR_ACCESS_DENIED || os_error == ERROR_SHARING_VIOLATION) {
        d.held_by_other_process = true;
        d.diagnostic_detail = "Port open denied by OS (Win32 error " + std::to_string(os_error) +
                              "); likely held by another process, print spooler, or port monitor.";
        /* Read-only check whether any installed Windows printer queue binds this port */
        DWORD needed = 0, returned = 0;
        EnumPrintersA(PRINTER_ENUM_LOCAL, nullptr, 2, nullptr, 0, &needed, &returned);
        if (needed > 0 && needed < 2u * 1024u * 1024u) {
            std::vector<uint8_t> buf(needed);
            if (EnumPrintersA(PRINTER_ENUM_LOCAL, nullptr, 2, buf.data(), needed, &needed, &returned)) {
                const auto* infos = reinterpret_cast<const PRINTER_INFO_2A*>(buf.data());
                for (DWORD i = 0; i < returned; ++i) {
                    if (infos[i].pPortName && std::string_view(infos[i].pPortName).find(port_name) != std::string_view::npos) {
                        d.owner_process = "spoolsv.exe";
                        d.owner_service = "Spooler";
                        d.diagnostic_detail = "Port is bound to OS print queue '" +
                            std::string(infos[i].pPrinterName ? infos[i].pPrinterName : "") +
                            "' (Spooler port monitor). Use printqueue: transport or release queue.";
                        break;
                    }
                }
            }
        }
    } else {
        d.diagnostic_detail = "No active lock detected (read-only diagnostic).";
    }
#else
    if (os_error == EBUSY || os_error == EACCES) {
        d.held_by_other_process = true;
        d.diagnostic_detail = "Port access denied or busy (errno=" + std::to_string(os_error) +
                              "); check group permissions (dialout/uucp) or owning process via /proc/*/fd.";
    } else {
        d.diagnostic_detail = "No active lock detected (read-only diagnostic).";
    }
#endif
    return d;
}

namespace {

constexpr const char* kSerialConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["port"],
  "properties": {
    "port": { "type": "string", "minLength": 1, "maxLength": 256 },
    "baud_rate": { "type": "integer", "minimum": 50, "maximum": 12000000 },
    "data_bits": { "type": "integer", "minimum": 5, "maximum": 8 },
    "stop_bits": { "type": "integer", "enum": [1, 2, 15] },
    "parity": { "type": "string", "enum": ["N", "E", "O", "M", "S", "n", "e", "o", "m", "s"] },
    "flow_control": { "type": "string", "enum": ["none", "rtscts", "dtrdsr", "xonxoff"] },
    "rs485": { "type": "boolean" },
    "half_duplex": { "type": "boolean" },
    "rs485_address": { "type": "integer", "minimum": 0, "maximum": 255 },
    "virtual": { "type": "boolean" },
    "sim_mode": { "type": "string", "enum": ["none", "reference_printer", "echo", "send_only", "multidrop"] },
    "bt_serial": { "type": "boolean" }
  },
  "additionalProperties": true
})json";

struct SerialProviderCtx {
    std::shared_ptr<SimulationHub> hub;
};

struct SerialInstance {
    SerialProviderCtx* pctx{nullptr};
    std::string port;
    SerialSettings settings{};
    bool is_virtual{false};
    bool is_bt_serial{false};
    std::string sim_mode{"none"};
    uint8_t rs485_address{0};

    IoLocks io;
    std::atomic<bool> opened{false};
    bool faulted{false};
    std::deque<uint8_t> sim_rx_buf;
    uint32_t modem_lines{PL_MODEM_DTR | PL_MODEM_RTS | PL_MODEM_CTS | PL_MODEM_DSR};
    uint32_t line_errors{0};

#if defined(_WIN32)
    HANDLE win_handle{INVALID_HANDLE_VALUE};
#else
    int posix_fd{-1};
#endif
};

int32_t serial_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
    if (!uri_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view uri(uri_c);
    if (contains_control_chars(uri)) return PL_ERR_INVALID_ARG;

    /* Grammar: serial:<port>[@<baud>[,<8N1>[,<flow>]]]  OR  sim-serial:<name>[@...] */
    auto colon = uri.find(':');
    if (colon == std::string_view::npos) return PL_ERR_INVALID_ARG;
    std::string scheme(uri.substr(0, colon));
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::string_view rest = uri.substr(colon + 1);
    while (rest.starts_with("//")) rest.remove_prefix(2);
    if (rest.empty()) return PL_ERR_INVALID_ARG;

    JsonValue cfg = JsonValue::object();
    if (scheme == "sim-serial" || rest.starts_with("sim:")) {
        cfg["virtual"] = true;
        cfg["sim_mode"] = "reference_printer";
        if (rest.starts_with("sim:")) rest.remove_prefix(4);
    }

    auto at = rest.find('@');
    std::string port(at == std::string_view::npos ? rest : rest.substr(0, at));
    if (port.empty()) return PL_ERR_INVALID_ARG;
    cfg["port"] = port;

    if (port == "echo" || port == "sim-echo") { cfg["virtual"] = true; cfg["sim_mode"] = "echo"; }
    else if (port == "send-only" || port == "sim-send-only") { cfg["virtual"] = true; cfg["sim_mode"] = "send_only"; }
    else if (port == "multidrop" || port == "sim-multidrop") { cfg["virtual"] = true; cfg["sim_mode"] = "multidrop"; cfg["rs485"] = true; }
    else if (port.starts_with("ref") || port.starts_with("vcom")) { cfg["virtual"] = true; cfg["sim_mode"] = "reference_printer"; }

    if (at != std::string_view::npos) {
        std::string params(rest.substr(at + 1));
        std::istringstream iss(params);
        std::string tok;
        int idx = 0;
        while (std::getline(iss, tok, ',')) {
            if (idx == 0 && !tok.empty()) {
                char* end = nullptr;
                long baud = std::strtol(tok.c_str(), &end, 10);
                if (*end != '\0' || baud < 50 || baud > 12000000) return PL_ERR_INVALID_ARG;
                cfg["baud_rate"] = static_cast<int64_t>(baud);
            } else if (idx == 1 && !tok.empty()) {
                if (tok.size() < 3) return PL_ERR_INVALID_ARG;
                int db = tok[0] - '0';
                char par = static_cast<char>(std::toupper(static_cast<unsigned char>(tok[1])));
                const std::string stop = tok.substr(2);
                int sb = stop == "1" ? 1 : stop == "2" ? 2 : stop == "1.5" ? 15 : 0;
                if (db < 5 || db > 8 || sb == 0) return PL_ERR_INVALID_ARG;
                if (par != 'N' && par != 'E' && par != 'O' && par != 'M' && par != 'S') return PL_ERR_INVALID_ARG;
                cfg["data_bits"] = static_cast<int64_t>(db);
                cfg["parity"] = std::string(1, par);
                cfg["stop_bits"] = static_cast<int64_t>(sb);
            } else if (idx == 2 && !tok.empty()) {
                std::string fc = tok;
                std::transform(fc.begin(), fc.end(), fc.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (fc != "none" && fc != "rtscts" && fc != "dtrdsr" && fc != "xonxoff") return PL_ERR_INVALID_ARG;
                cfg["flow_control"] = fc;
            }
            ++idx;
        }
    }

    std::string dumped = cfg.dump();
    if (dumped.size() + 1 > *inout_len) {
        *inout_len = dumped.size() + 1;
        return PL_ERR_BUFFER_TOO_SMALL;
    }
    std::memcpy(out_json, dumped.data(), dumped.size() + 1);
    *inout_len = dumped.size();
    return PL_OK;
}

int32_t serial_validate_config(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid JSON");
        return PL_ERR_SCHEMA_INVALID;
    }
    auto* port = j->find("port");
    if (!port || !port->is_string() || port->as_string().empty() || contains_control_chars(port->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid or missing port");
        return PL_ERR_INVALID_ARG;
    }
    return PL_OK;
}

bool are_line_settings(const SerialSettings& s) {
    return s.baud_rate >= 50 && std::string_view("NEOMS").find(s.parity) != std::string_view::npos &&
           (s.flow_control == "none" || s.flow_control == "rtscts" || s.flow_control == "dtrdsr" || s.flow_control == "xonxoff");
}

int32_t serial_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    if (!ctx || !json_cfg || !out_handle) return PL_ERR_INVALID_ARG;
    auto j = parse_json(json_cfg);
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;
    auto settings = SerialSettings::from_json(*j);
    if (!settings || !are_line_settings(*settings)) return PL_ERR_INVALID_ARG;

    auto* inst = new SerialInstance();
    inst->pctx = static_cast<SerialProviderCtx*>(ctx);
    inst->port = j->find("port")->as_string();
    inst->settings = *settings;
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    if (auto* v = j->find("sim_mode"); v && v->is_string()) {
        inst->sim_mode = v->as_string();
        if (inst->sim_mode != "none") inst->is_virtual = true;
    }
    if (auto* v = j->find("bt_serial"); v && v->is_bool()) inst->is_bt_serial = v->as_bool();
    if (auto* v = j->find("rs485_address"); v && v->is_int()) inst->rs485_address = static_cast<uint8_t>(v->as_int());
    *out_handle = inst;
    return PL_OK;
}

void serial_destroy(void*, PlTransportHandle h) {
    delete static_cast<SerialInstance*>(h);
}

/* Whether a call that waits has to give up before its time is over. */
bool must_give_up(const SerialInstance* inst, PlCancelCheckFn cancel_fn, void* cancel_ctx) {
    return (cancel_fn && cancel_fn(cancel_ctx)) || inst->io.interrupted();
}

#if defined(_WIN32)
/* `lines` are the outputs that are to be on. What is no serial port has no settings, and is left as it is. */
int32_t apply_line_settings(HANDLE port, const SerialSettings& settings, uint32_t lines, int64_t* out_os_err) {
    DCB dcb{};
    dcb.DCBlength = sizeof(DCB);
    if (!GetCommState(port, &dcb)) return PL_ERR_UNSUPPORTED;
    dcb.BaudRate = settings.baud_rate;
    dcb.ByteSize = settings.data_bits;
    dcb.StopBits = (settings.stop_bits == 2) ? TWOSTOPBITS
                 : (settings.stop_bits == 15 ? ONE5STOPBITS : ONESTOPBIT);
    dcb.Parity = (settings.parity == 'E') ? EVENPARITY
               : (settings.parity == 'O') ? ODDPARITY
               : (settings.parity == 'M') ? MARKPARITY
               : (settings.parity == 'S') ? SPACEPARITY : NOPARITY;
    dcb.fOutxCtsFlow = (settings.flow_control == "rtscts") ? TRUE : FALSE;
    dcb.fRtsControl  = (settings.flow_control == "rtscts") ? RTS_CONTROL_HANDSHAKE
                     : (lines & PL_MODEM_RTS) != 0u ? RTS_CONTROL_ENABLE : RTS_CONTROL_DISABLE;
    dcb.fOutxDsrFlow = (settings.flow_control == "dtrdsr") ? TRUE : FALSE;
    dcb.fDtrControl  = (settings.flow_control == "dtrdsr") ? DTR_CONTROL_HANDSHAKE
                     : (lines & PL_MODEM_DTR) != 0u ? DTR_CONTROL_ENABLE : DTR_CONTROL_DISABLE;
    dcb.fOutX = dcb.fInX = (settings.flow_control == "xonxoff") ? TRUE : FALSE;
    /* A program that had the port before may have left it so that bytes are dropped or replaced. */
    dcb.fNull = FALSE;
    dcb.fErrorChar = FALSE;
    dcb.fAbortOnError = FALSE;
    dcb.fDsrSensitivity = FALSE;
    if (!SetCommState(port, &dcb)) {
        const DWORD err = GetLastError();
        if (out_os_err) *out_os_err = static_cast<int64_t>(err);
        return err == ERROR_INVALID_PARAMETER ? PL_ERR_UNSUPPORTED : PL_ERR_IO;
    }
    return PL_OK;
}

/*
 * Waits for a read or a write that has begun. A call that is given up can still have moved some bytes, which then count:
 * a read must not lose what has come.
 */
int32_t finish_overlapped(SerialInstance* inst, OVERLAPPED& ov, DWORD& moved, const IoWait& wait,
                          PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    while (WaitForSingleObject(ov.hEvent, static_cast<DWORD>(wait.slice_ms())) == WAIT_TIMEOUT) {
        const bool give_up = must_give_up(inst, cancel_fn, cancel_ctx);
        if (!give_up && !wait.over()) continue;
        win_compat::cancel_io_ex(inst->win_handle, &ov);
        moved = 0;
        (void)GetOverlappedResult(inst->win_handle, &ov, &moved, TRUE);
        if (moved > 0) return PL_OK;
        return give_up ? PL_ERR_CANCELLED : PL_ERR_TIMEOUT;
    }
    if (!GetOverlappedResult(inst->win_handle, &ov, &moved, FALSE)) {
        if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
        return PL_ERR_IO;
    }
    return PL_OK;
}

/* A read or a write that ends without a byte because of the port's own time limits is begun again. */
int32_t transfer(SerialInstance* inst, uint8_t* in, const uint8_t* out, size_t len, size_t* moved, uint32_t deadline_ms,
                 PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return PL_ERR_IO;
    const IoWait wait(deadline_ms);
    int32_t rc = PL_OK;
    DWORD done = 0;
    do {
        done = 0;
        (void)ResetEvent(ov.hEvent);
        const BOOL ok = in ? ReadFile(inst->win_handle, in, static_cast<DWORD>(len), &done, &ov)
                           : WriteFile(inst->win_handle, out, static_cast<DWORD>(len), &done, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                rc = finish_overlapped(inst, ov, done, wait, cancel_fn, cancel_ctx, out_os_err);
            } else {
                if (out_os_err) *out_os_err = static_cast<int64_t>(err);
                rc = PL_ERR_IO;
            }
        }
        if (rc == PL_OK && done == 0 && len > 0) {
            if (must_give_up(inst, cancel_fn, cancel_ctx)) rc = PL_ERR_CANCELLED;
            else if (wait.over()) rc = PL_ERR_TIMEOUT;
        }
    } while (rc == PL_OK && done == 0 && len > 0);
    CloseHandle(ov.hEvent);
    *moved = done;
    return rc;
}
#else
/* The system's name for a speed, or nothing if it has none. */
std::optional<speed_t> speed_code(uint32_t baud) {
    switch (baud) {
        case 50: return B50;
        case 75: return B75;
        case 110: return B110;
        case 134: return B134;
        case 150: return B150;
        case 200: return B200;
        case 300: return B300;
        case 600: return B600;
        case 1200: return B1200;
        case 1800: return B1800;
        case 2400: return B2400;
        case 4800: return B4800;
        case 9600: return B9600;
        case 19200: return B19200;
        case 38400: return B38400;
        case 57600: return B57600;
        case 115200: return B115200;
        case 230400: return B230400;
#if defined(__linux__)
        case 460800: return B460800;
        case 500000: return B500000;
        case 576000: return B576000;
        case 921600: return B921600;
        case 1000000: return B1000000;
        case 1152000: return B1152000;
        case 1500000: return B1500000;
        case 2000000: return B2000000;
        case 2500000: return B2500000;
        case 3000000: return B3000000;
        case 3500000: return B3500000;
        case 4000000: return B4000000;
#endif
        default: return std::nullopt;
    }
}

/* Any other speed. The C library has no call for it. */
bool set_other_speed(int fd, uint32_t baud) {
#if defined(__APPLE__)
    speed_t speed = baud;
    if (::ioctl(fd, IOSSIOSPEED, &speed) == 0) return true;
    struct termios tio{};
    return errno == ENOTTY && ::tcgetattr(fd, &tio) == 0 && ::cfsetspeed(&tio, speed) == 0 && ::tcsetattr(fd, TCSANOW, &tio) == 0;
#elif defined(__linux__) && (defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || defined(__arm__) || defined(__riscv))
    /* From the kernel's <asm/termbits.h>, which cannot be included beside <termios.h>. */
    struct KernelTermios2 {
        tcflag_t c_iflag, c_oflag, c_cflag, c_lflag;
        cc_t c_line;
        cc_t c_cc[19];
        speed_t c_ispeed, c_ospeed;
    } tio{};
    constexpr tcflag_t kSpeedMask = 0010017;
    constexpr tcflag_t kOtherSpeed = 0010000;
    if (::ioctl(fd, _IOR('T', 0x2A, KernelTermios2), &tio) != 0) return false;
    tio.c_cflag = (tio.c_cflag & ~(kSpeedMask | (kSpeedMask << 16))) | kOtherSpeed;
    tio.c_ispeed = tio.c_ospeed = baud;
    return ::ioctl(fd, _IOW('T', 0x2B, KernelTermios2), &tio) == 0;
#else
    (void)fd;
    (void)baud;
    return false;
#endif
}

/* What is no terminal has no settings, and is left as it is. */
int32_t apply_line_settings(int fd, const SerialSettings& settings, int64_t* out_os_err) {
    struct termios tio{};
    if (tcgetattr(fd, &tio) != 0) return PL_ERR_UNSUPPORTED;
    /* CSTOPB means one and a half stop bits with five data bits, and two with more. */
    if (settings.stop_bits != 1 && (settings.stop_bits == 15) != (settings.data_bits == 5)) return PL_ERR_UNSUPPORTED;
    cfmakeraw(&tio);
    const auto speed = speed_code(settings.baud_rate);
    cfsetispeed(&tio, speed.value_or(B9600));
    cfsetospeed(&tio, speed.value_or(B9600));
    tio.c_cflag &= ~static_cast<tcflag_t>(CSIZE);
    tio.c_cflag |= (settings.data_bits == 5) ? CS5 : (settings.data_bits == 6) ? CS6 : (settings.data_bits == 7) ? CS7 : CS8;
    if (settings.stop_bits == 1) tio.c_cflag &= ~static_cast<tcflag_t>(CSTOPB); else tio.c_cflag |= CSTOPB;
    tio.c_cflag &= ~static_cast<tcflag_t>(PARENB | PARODD);
#ifdef CMSPAR
    tio.c_cflag &= ~static_cast<tcflag_t>(CMSPAR);
    if (settings.parity == 'M') tio.c_cflag |= (PARENB | PARODD | CMSPAR);
    if (settings.parity == 'S') tio.c_cflag |= (PARENB | CMSPAR);
#else
    if (settings.parity == 'M' || settings.parity == 'S') return PL_ERR_UNSUPPORTED;
#endif
    if (settings.parity == 'E') tio.c_cflag |= PARENB;
    if (settings.parity == 'O') tio.c_cflag |= (PARENB | PARODD);
    if (settings.flow_control == "rtscts") tio.c_cflag |= CRTSCTS; else tio.c_cflag &= ~static_cast<tcflag_t>(CRTSCTS);
#if defined(CDTR_IFLOW) && defined(CDSR_OFLOW)
    tio.c_cflag &= ~static_cast<tcflag_t>(CDTR_IFLOW | CDSR_OFLOW);
    if (settings.flow_control == "dtrdsr") tio.c_cflag |= (CDTR_IFLOW | CDSR_OFLOW);
#else
    if (settings.flow_control == "dtrdsr") return PL_ERR_UNSUPPORTED;
#endif
    if (settings.flow_control == "xonxoff") tio.c_iflag |= (IXON | IXOFF); else tio.c_iflag &= ~static_cast<tcflag_t>(IXON | IXOFF);
    tio.c_cflag |= (CLOCAL | CREAD);
    if (tcsetattr(fd, TCSANOW, &tio) != 0 || (!speed && !set_other_speed(fd, settings.baud_rate))) {
        if (out_os_err) *out_os_err = errno;
        return errno == EIO ? PL_ERR_IO : PL_ERR_UNSUPPORTED;
    }
    return PL_OK;
}

/* Waits until the port can be read or written. */
int32_t wait_ready(SerialInstance* inst, short events, const IoWait& wait, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    while (true) {
        if (must_give_up(inst, cancel_fn, cancel_ctx)) return PL_ERR_CANCELLED;
        struct pollfd pfd{inst->posix_fd, events, 0};
        const int ready = ::poll(&pfd, 1, wait.slice_ms());
        if (ready > 0) return PL_OK;
        if (ready < 0 && errno != EINTR) {
            if (out_os_err) *out_os_err = errno;
            return PL_ERR_IO;
        }
        if (wait.over()) return PL_ERR_TIMEOUT;
    }
}

/* A terminal can look ready for a moment and then have nothing, or take nothing. */
bool was_not_ready() {
    if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return true;
}
#endif

int32_t serial_open(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    const IoLocks::All all(inst->io);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
            auto& fi = inst->pctx->hub->engine->faults();
            int64_t now = inst->pctx->hub->engine->now_ns();
            if (fi.check_and_fire(FaultKind::PortHeldByOtherProcess, inst->port, "serial", now, nullptr, "port busy")) {
                if (out_os_err) *out_os_err = 32; /* ERROR_SHARING_VIOLATION */
                return PL_ERR_BUSY;
            }
            if (fi.check_and_fire(FaultKind::PermissionDenied, inst->port, "serial", now, nullptr, "access denied")) {
                if (out_os_err) *out_os_err = 5;
                return PL_ERR_PERMISSION_DENIED;
            }
            if (fi.check_and_fire(FaultKind::DeviceAbsent, inst->port, "serial", now, nullptr, "absent")) {
                return PL_ERR_NOT_FOUND;
            }
        }
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto traits = inst->pctx->hub->reference_printer->traits();
            if (traits.serial_bt_slow_open_ms > 0) {
                uint32_t wait = std::min(traits.serial_bt_slow_open_ms, deadline_ms);
                if (traits.serial_bt_slow_open_ms > deadline_ms) return PL_ERR_TIMEOUT;
                std::this_thread::sleep_for(std::chrono::milliseconds(wait));
                inst->is_bt_serial = true;
            }
            if (traits.serial_floating_cts_deadlock) {
                inst->modem_lines &= ~PL_MODEM_CTS;
            } else {
                inst->modem_lines |= PL_MODEM_CTS;
            }
        }
        inst->sim_rx_buf.clear();
        inst->opened = true;
        inst->faulted = false;
        return PL_OK;
    }

#if defined(_WIN32)
    std::string win_path = inst->port.starts_with("\\\\.\\") ? inst->port : ("\\\\.\\" + inst->port);
    HANDLE fh = CreateFileA(win_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (fh == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (out_os_err) *out_os_err = static_cast<int64_t>(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) return PL_ERR_BUSY;
        if (err == ERROR_FILE_NOT_FOUND) return PL_ERR_NOT_FOUND;
        return PL_ERR_IO;
    }
    inst->modem_lines |= PL_MODEM_DTR | PL_MODEM_RTS;
    DCB found{};
    found.DCBlength = sizeof(DCB);
    if (GetCommState(fh, &found)) {
        if (const int32_t rc = apply_line_settings(fh, inst->settings, inst->modem_lines, out_os_err); rc != PL_OK) {
            CloseHandle(fh);
            return rc;
        }
    }
    /* A read ends as soon as anything has come. */
    COMMTIMEOUTS to{};
    to.ReadIntervalTimeout = MAXDWORD;
    to.ReadTotalTimeoutMultiplier = MAXDWORD;
    to.ReadTotalTimeoutConstant = std::clamp(deadline_ms, 1u, 500u);
    to.WriteTotalTimeoutConstant = std::min(deadline_ms, 2000u);
    SetCommTimeouts(fh, &to);
    inst->win_handle = fh;
    inst->opened = true;
    return PL_OK;
#else
    int fd = ::open(inst->port.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        if (out_os_err) *out_os_err = errno;
        if (errno == EACCES) return PL_ERR_PERMISSION_DENIED;
        if (errno == EBUSY) return PL_ERR_BUSY;
        if (errno == ENOENT) return PL_ERR_NOT_FOUND;
        return PL_ERR_IO;
    }
    if (struct termios tio{}; tcgetattr(fd, &tio) == 0) {
        if (const int32_t rc = apply_line_settings(fd, inst->settings, out_os_err); rc != PL_OK) {
            ::close(fd);
            return rc;
        }
    }
    inst->posix_fd = fd;
    inst->opened = true;
    return PL_OK;
#endif
}

int32_t serial_close(PlTransportHandle h) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    const IoLocks::All all(inst->io);
    if (!inst->opened) return PL_OK;
    if (!inst->is_virtual) {
#if defined(_WIN32)
        if (inst->win_handle != INVALID_HANDLE_VALUE) {
            win_compat::cancel_io_ex(inst->win_handle, nullptr);
            CloseHandle(inst->win_handle);
            inst->win_handle = INVALID_HANDLE_VALUE;
        }
#else
        if (inst->posix_fd >= 0) {
            ::close(inst->posix_fd);
            inst->posix_fd = -1;
        }
#endif
    }
    inst->opened = false;
    return PL_OK;
}

int32_t serial_reset(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    inst->sim_rx_buf.clear();
    inst->line_errors = 0;
    return PL_OK;
}

int32_t serial_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    JsonValue j = JsonValue::object();
    j["display_name"] = inst->port;
    j["topology_key"] = (inst->is_virtual ? "virtual:serial:" : "native:serial:") + inst->port;
    j["settings"] = inst->settings.format();
    j["is_bluetooth_serial"] = inst->is_bt_serial;
#if !defined(_WIN32)
    if (!inst->is_virtual && inst->opened && inst->posix_fd >= 0) {
        int m = 0;
        if (::ioctl(inst->posix_fd, TIOCMGET, &m) == 0) {
            uint32_t mask = 0;
            if (m & TIOCM_DTR) mask |= PL_MODEM_DTR;
            if (m & TIOCM_RTS) mask |= PL_MODEM_RTS;
            if (m & TIOCM_CTS) mask |= PL_MODEM_CTS;
            if (m & TIOCM_DSR) mask |= PL_MODEM_DSR;
            if (m & TIOCM_CAR) mask |= PL_MODEM_DCD;
            if (m & TIOCM_RNG) mask |= PL_MODEM_RI;
            inst->modem_lines = mask;
        }
    }
#else
    if (!inst->is_virtual && inst->opened && inst->win_handle != INVALID_HANDLE_VALUE) {
        DWORD ms = 0;
        if (GetCommModemStatus(inst->win_handle, &ms)) {
            uint32_t mask = inst->modem_lines & (PL_MODEM_DTR | PL_MODEM_RTS);
            if (ms & MS_CTS_ON)  mask |= PL_MODEM_CTS;
            if (ms & MS_DSR_ON)  mask |= PL_MODEM_DSR;
            if (ms & MS_RLSD_ON) mask |= PL_MODEM_DCD;
            if (ms & MS_RING_ON) mask |= PL_MODEM_RI;
            inst->modem_lines = mask;
        }
    }
#endif
    j["modem_lines"] = static_cast<int64_t>(inst->modem_lines);
    j["line_errors"] = static_cast<int64_t>(inst->line_errors);
    if (inst->is_virtual && inst->sim_mode == "reference_printer" && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        j["serial_number"] = inst->pctx->hub->reference_printer->serial_number();
        j["ieee1284_id"] = inst->pctx->hub->reference_printer->ieee1284_device_id();
    }
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t serial_get_state(PlTransportHandle h) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->io.state);
    if (inst->faulted) return 3;
    return inst->opened ? 1 : 0;
}

int32_t serial_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                     uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    if (len > 0 && !data) return PL_ERR_INVALID_ARG;
    *out_written = 0;

    std::lock_guard tx(inst->io.tx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        std::lock_guard state(inst->io.state);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        /* Section 3.2 trait: Floating CTS with RTS/CTS flow control -> bounded deadlock diagnosis */
        bool cts_deadlock = false;
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto traits = inst->pctx->hub->reference_printer->traits();
            if (traits.serial_floating_cts_deadlock && inst->settings.flow_control == "rtscts") {
                cts_deadlock = true;
            }
        }
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
            auto& fi = inst->pctx->hub->engine->faults();
            int64_t now = inst->pctx->hub->engine->now_ns();
            if (fi.check_and_fire(FaultKind::FloatingCtsDeadlock, inst->port, "serial", now, nullptr, "CTS floating")) {
                cts_deadlock = true;
            }
            if (fi.check_and_fire(FaultKind::SurpriseRemoval, inst->port, "serial", now, nullptr, "removed")) {
                inst->opened = false;
                inst->faulted = true;
                return PL_ERR_DEVICE_REMOVED;
            }
            if (fi.check_and_fire(FaultKind::Timeout, inst->port, "serial", now, nullptr, "write timeout")) {
                return PL_ERR_TIMEOUT;
            }
            FaultRule matched_delay;
            if (fi.check_and_fire(FaultKind::DelayedCompletion, inst->port, "serial", now, &matched_delay, "delayed completion")) {
                uint32_t d = matched_delay.delay_ms > 0 ? matched_delay.delay_ms : 60u;
                if (d > deadline_ms) return PL_ERR_TIMEOUT;
                std::this_thread::sleep_for(std::chrono::milliseconds(d));
            }
            FaultRule matched;
            if (fi.check_and_fire(FaultKind::PartialWrite, inst->port, "serial", now, &matched, "partial write")) {
                size_t cap = matched.limit_bytes > 0 ? std::min<size_t>(len, matched.limit_bytes) : std::max<size_t>(1, len / 2);
                len = cap;
            }
        }
        if (cts_deadlock) {
            inst->modem_lines &= ~PL_MODEM_CTS;
            return PL_ERR_FLOW_DEADLOCK;
        }

        if (inst->sim_mode == "echo") {
            inst->sim_rx_buf.insert(inst->sim_rx_buf.end(), data, data + len);
            *out_written = len;
            return PL_OK;
        }
        if (inst->sim_mode == "send_only") {
            *out_written = len;
            return PL_OK;
        }
        if (inst->sim_mode == "multidrop") {
            /* RS-485 addressed multidrop: frame starts with 0xAA <addr> <payload> */
            if (len >= 2 && data[0] == 0xAAu && data[1] == inst->rs485_address) {
                std::string ack = "ACK_ADDR_" + std::to_string(inst->rs485_address) + "\n";
                inst->sim_rx_buf.insert(inst->sim_rx_buf.end(), ack.begin(), ack.end());
            }
            *out_written = len;
            return PL_OK;
        }
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto traits = inst->pctx->hub->reference_printer->traits();
            /* Wrong line settings trait (Section 3.2): garble/drop until host sweeps to expected baud/framing */
            if (traits.serial_wrong_line_settings &&
                (inst->settings.baud_rate != traits.serial_expected_settings.baud_rate ||
                 inst->settings.data_bits != traits.serial_expected_settings.data_bits ||
                 inst->settings.parity != traits.serial_expected_settings.parity)) {
                inst->line_errors |= PL_SERERR_FRAMING;
                *out_written = len;
                return PL_OK; /* Garbled on wire -> no valid reply */
            }
            auto resp = inst->pctx->hub->reference_printer->feed_bytes("serial", std::span<const uint8_t>(data, len));
            if (!resp.bytes.empty() && inst->pctx->hub->engine) {
                auto& fi = inst->pctx->hub->engine->faults();
                int64_t now = inst->pctx->hub->engine->now_ns();
                if (fi.check_and_fire(FaultKind::AcceptNeverReply, inst->port, "serial", now, nullptr, "silent")) {
                    *out_written = len;
                    return PL_OK;
                }
                if (fi.check_and_fire(FaultKind::MalformedFrame, inst->port, "serial", now, nullptr, "malformed frame")) {
                    const std::string bad = "MALFORMED_FRAME:BAD_CRC\r\n";
                    resp.bytes.assign(bad.begin(), bad.end());
                } else {
                    FaultRule matched_rx;
                    if (fi.check_and_fire(FaultKind::TruncatedReply, inst->port, "serial", now, &matched_rx, "truncated reply")) {
                        size_t body_len = resp.bytes.size();
                        while (body_len > 0 && (resp.bytes[body_len - 1] == '\r' || resp.bytes[body_len - 1] == '\n')) {
                            --body_len;
                        }
                        size_t lim = matched_rx.limit_bytes > 0
                                         ? std::min<size_t>(matched_rx.limit_bytes, body_len)
                                         : std::max<size_t>(1u, body_len / 2u);
                        if (body_len > 1 && lim >= body_len) lim = body_len - 1;
                        resp.bytes.resize(lim);
                    }
                    if (fi.check_and_fire(FaultKind::ByteCorruption, inst->port, "serial", now, nullptr, "bit flip")) {
                        for (auto& b : resp.bytes) {
                            if (b != '\r' && b != '\n') {
                                b ^= 0x01u;
                                break;
                            }
                        }
                    }
                }
            }
            inst->sim_rx_buf.insert(inst->sim_rx_buf.end(), resp.bytes.begin(), resp.bytes.end());
        }
        *out_written = len;
        return PL_OK;
    }

#if defined(_WIN32)
    return transfer(inst, nullptr, data, len, out_written, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
#else
    for (const IoWait wait(deadline_ms);;) {
        if (const int32_t rc = wait_ready(inst, POLLOUT, wait, cancel_fn, cancel_ctx, out_os_err); rc != PL_OK) return rc;
        const ssize_t w = ::write(inst->posix_fd, data, len);
        if (w >= 0) {
            *out_written = static_cast<size_t>(w);
            return PL_OK;
        }
        if (was_not_ready()) {
            if (wait.over()) return PL_ERR_TIMEOUT;
            continue;
        }
        if (out_os_err) *out_os_err = errno;
        return PL_ERR_IO;
    }
#endif
}

int32_t serial_read(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
                    uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst || !out_read) return PL_ERR_INVALID_ARG;
    if (cap > 0 && !buf) return PL_ERR_INVALID_ARG;
    *out_read = 0;

    std::lock_guard rx(inst->io.rx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        std::unique_lock state(inst->io.state);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        if (inst->sim_rx_buf.empty()) {
            /* Pull unsolicited events from reference printer if enabled */
            if (inst->sim_mode == "reference_printer" && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
                auto traits = inst->pctx->hub->reference_printer->traits();
                if (traits.session_unsolicited_events) {
                    auto evs = inst->pctx->hub->reference_printer->drain_unsolicited();
                    std::string eol(line_ending_bytes(traits.session_line_ending));
                    for (const auto& ev : evs) {
                        std::string line = "!EVENT " + ev + eol;
                        inst->sim_rx_buf.insert(inst->sim_rx_buf.end(), line.begin(), line.end());
                    }
                }
            }
        }
        if (inst->sim_rx_buf.empty()) {
            state.unlock();
            if (deadline_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(deadline_ms, 5u)));
            return PL_ERR_TIMEOUT;
        }
        size_t n = std::min(cap, inst->sim_rx_buf.size());
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
            FaultRule matched;
            if (inst->pctx->hub->engine->faults().check_and_fire(FaultKind::PartialRead, inst->port, "serial",
                                                                 inst->pctx->hub->engine->now_ns(), &matched, "partial read")) {
                size_t lim = matched.limit_bytes > 0 ? matched.limit_bytes : 1u;
                n = std::min(n, lim);
            }
        }
        for (size_t i = 0; i < n; ++i) {
            buf[i] = inst->sim_rx_buf.front();
            inst->sim_rx_buf.pop_front();
        }
        *out_read = n;
        return PL_OK;
    }

#if defined(_WIN32)
    return transfer(inst, buf, nullptr, cap, out_read, deadline_ms, cancel_fn, cancel_ctx, out_os_err);
#else
    for (const IoWait wait(deadline_ms);;) {
        if (const int32_t rc = wait_ready(inst, POLLIN, wait, cancel_fn, cancel_ctx, out_os_err); rc != PL_OK) return rc;
        const ssize_t r = ::read(inst->posix_fd, buf, cap);
        if (r > 0) {
            *out_read = static_cast<size_t>(r);
            return PL_OK;
        }
        if (r == 0) return PL_ERR_DISCONNECTED;
        if (was_not_ready()) {
            if (wait.over()) return PL_ERR_TIMEOUT;
            continue;
        }
        if (out_os_err) *out_os_err = errno;
        return PL_ERR_IO;
    }
#endif
}

int32_t serial_drain(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    std::lock_guard tx(inst->io.tx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->is_virtual) {
        std::lock_guard state(inst->io.state);
        if ((inst->modem_lines & PL_MODEM_CTS) == 0 && inst->settings.flow_control == "rtscts") {
            return PL_ERR_FLOW_DEADLOCK;
        }
        return PL_OK;
    }
    /* The system's own call has no time limit. So it comes last, for what the port itself still holds. */
    for (const IoWait wait(deadline_ms);;) {
#if defined(_WIN32)
        COMSTAT status{};
        DWORD errors = 0;
        if (!ClearCommError(inst->win_handle, &errors, &status) || status.cbOutQue == 0) break;
#else
        int waiting = 0;
        if (::ioctl(inst->posix_fd, TIOCOUTQ, &waiting) != 0 || waiting == 0) break;
#endif
        if (must_give_up(inst, cancel_fn, cancel_ctx)) return PL_ERR_CANCELLED;
        if (wait.over()) return PL_ERR_TIMEOUT;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
#if defined(_WIN32)
    if (!FlushFileBuffers(inst->win_handle)) {
        if (out_os_err) *out_os_err = static_cast<int64_t>(GetLastError());
        return PL_ERR_IO;
    }
#else
    if (tcdrain(inst->posix_fd) != 0) {
        if (out_os_err) *out_os_err = errno;
        return PL_ERR_IO;
    }
#endif
    return PL_OK;
}

int32_t serial_flush(PlTransportHandle h, int64_t*) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    if (inst->is_virtual) { inst->sim_rx_buf.clear(); return PL_OK; }
#if defined(_WIN32)
    if (inst->win_handle != INVALID_HANDLE_VALUE) PurgeComm(inst->win_handle, PURGE_RXCLEAR | PURGE_TXCLEAR);
#else
    if (inst->posix_fd >= 0) tcflush(inst->posix_fd, TCIOFLUSH);
#endif
    return PL_OK;
}

int32_t serial_available(PlTransportHandle h, size_t* out_bytes) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst || !out_bytes) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    if (inst->is_virtual) { *out_bytes = inst->sim_rx_buf.size(); return PL_OK; }
#if !defined(_WIN32)
    if (inst->posix_fd >= 0) {
        int n = 0;
        if (::ioctl(inst->posix_fd, FIONREAD, &n) == 0 && n > 0) {
            *out_bytes = static_cast<size_t>(n);
            return PL_OK;
        }
    }
#else
    if (inst->win_handle != INVALID_HANDLE_VALUE) {
        DWORD errs = 0;
        COMSTAT cs{};
        if (ClearCommError(inst->win_handle, &errs, &cs)) {
            *out_bytes = static_cast<size_t>(cs.cbInQue);
            return PL_OK;
        }
    }
#endif
    *out_bytes = 0;
    return PL_OK;
}

int32_t serial_discover(void* ctx, const char*, char* out_json, size_t* inout_len) {
    auto* pctx = static_cast<SerialProviderCtx*>(ctx);
    JsonValue arr = JsonValue::array();

    /* Always expose the virtual reference printer serial endpoint when simulation hub is active */
    if (pctx && pctx->hub && pctx->hub->reference_printer) {
        JsonValue d = JsonValue::object();
        d["logical_device_id"] = "sim-ref-lp1";
        d["topology_key"] = "virtual:ref-lp1";
        d["transport_kind"] = "serial";
        d["display_name"] = "PL-REF-LP1 (Simulated Serial)";
        d["manufacturer"] = "PeripheralLink Reference Lab";
        d["model"] = "PL-REF-LP1";
        d["serial_number"] = pctx->hub->reference_printer->serial_number();
        d["is_virtual"] = true;
        JsonValue bs = JsonValue::array();
        JsonValue b = JsonValue::object();
        b["scheme"] = "sim-serial";
        b["locator"] = "ref-lp1@115200,8N1,none";
        b["driver_binding"] = "v1-simulator";
        b["is_virtual"] = true;
        b["priority"] = 50;
        JsonValue caps = JsonValue::array();
        caps.push_back("device"); caps.push_back("stream");
        b["capabilities"] = std::move(caps);
        bs.push_back(std::move(b));
        d["bindings"] = std::move(bs);
        arr.push_back(std::move(d));
    }

#if defined(_WIN32)
    /* Read-only Win32 COM port registry enumeration (never opens physical ports!) */
    HKEY hkey = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DEVICEMAP\\SERIALCOMM", 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        char val_name[256];
        char val_data[256];
        for (DWORD idx = 0;; ++idx) {
            DWORD name_len = sizeof(val_name), data_len = sizeof(val_data), type = 0;
            LONG rc = RegEnumValueA(hkey, idx, val_name, &name_len, nullptr, &type,
                                    reinterpret_cast<LPBYTE>(val_data), &data_len);
            if (rc != ERROR_SUCCESS) break;
            if (type == REG_SZ) {
                std::string dev_key(val_name);
                std::string com_name(val_data);
                bool is_bt = dev_key.find("BthModem") != std::string::npos || dev_key.find("BTHENUM") != std::string::npos;
                bool is_non_periph = dev_key.find("SerialOverLan") != std::string::npos ||
                                     dev_key.find("SOL") != std::string::npos ||
                                     dev_key.find("OutOfBand") != std::string::npos ||
                                     dev_key.find("PrintMonitor") != std::string::npos;
                JsonValue d = JsonValue::object();
                d["logical_device_id"] = "native-serial-" + com_name;
                d["topology_key"] = "native:serial:" + dev_key;
                d["transport_kind"] = "serial";
                d["display_name"] = com_name + " (" + dev_key + ")";
                d["is_virtual"] = false;
                d["is_bluetooth_serial"] = is_bt;
                d["is_non_peripheral_port"] = is_non_periph;
                JsonValue bs = JsonValue::array();
                JsonValue b = JsonValue::object();
                b["scheme"] = "serial";
                b["locator"] = com_name;
                b["driver_binding"] = is_bt ? "bt-spp-com" : "win32-serial";
                b["is_virtual"] = false;
                b["priority"] = is_non_periph ? 900 : (is_bt ? 300 : 100);
                bs.push_back(std::move(b));
                d["bindings"] = std::move(bs);
                arr.push_back(std::move(d));
            }
        }
        RegCloseKey(hkey);
    }
#endif

    std::string s = arr.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t serial_mgmt_query(PlTransportHandle h, const char* action_c, const char* args_c,
                          char* out_json, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<SerialInstance*>(h);
    if (!inst || !action_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::string_view act(action_c);
    std::unique_lock tx(inst->io.tx, std::defer_lock);
    if (act == "send_break" || act == "set_line_settings") tx.lock();
    std::unique_lock state(inst->io.state);
    if (!inst->opened) return PL_ERR_NOT_OPEN;

    auto read_lines = [&](uint32_t& out_mask) -> int32_t {
        if (inst->is_virtual) {
            out_mask = inst->modem_lines;
            return PL_OK;
        }
#if defined(_WIN32)
        DWORD ms = 0;
        if (!GetCommModemStatus(inst->win_handle, &ms)) return PL_ERR_IO;
        uint32_t mask = inst->modem_lines & (PL_MODEM_DTR | PL_MODEM_RTS);
        if (ms & MS_CTS_ON)  mask |= PL_MODEM_CTS;
        if (ms & MS_DSR_ON)  mask |= PL_MODEM_DSR;
        if (ms & MS_RLSD_ON) mask |= PL_MODEM_DCD;
        if (ms & MS_RING_ON) mask |= PL_MODEM_RI;
        inst->modem_lines = mask;
        out_mask = mask;
        return PL_OK;
#else
        int m = 0;
        if (::ioctl(inst->posix_fd, TIOCMGET, &m) != 0) {
            return (errno == ENOTTY || errno == EINVAL || errno == ENOTSUP) ? PL_ERR_UNSUPPORTED : PL_ERR_IO;
        }
        uint32_t mask = 0;
        if (m & TIOCM_DTR) mask |= PL_MODEM_DTR;
        if (m & TIOCM_RTS) mask |= PL_MODEM_RTS;
        if (m & TIOCM_CTS) mask |= PL_MODEM_CTS;
        if (m & TIOCM_DSR) mask |= PL_MODEM_DSR;
        if (m & TIOCM_CAR) mask |= PL_MODEM_DCD;
        if (m & TIOCM_RNG) mask |= PL_MODEM_RI;
        inst->modem_lines = mask;
        out_mask = mask;
        return PL_OK;
#endif
    };

    auto lines_to_json = [](uint32_t mask) {
        JsonValue j = JsonValue::object();
        j["lines_mask"] = static_cast<int64_t>(mask);
        j["dtr"] = (mask & PL_MODEM_DTR) != 0u;
        j["rts"] = (mask & PL_MODEM_RTS) != 0u;
        j["cts"] = (mask & PL_MODEM_CTS) != 0u;
        j["dsr"] = (mask & PL_MODEM_DSR) != 0u;
        j["dcd"] = (mask & PL_MODEM_DCD) != 0u;
        j["ri"]  = (mask & PL_MODEM_RI) != 0u;
        return j;
    };

    JsonValue out = JsonValue::object();
    if (act == "get_modem_lines") {
        uint32_t mask = 0;
        int32_t rc = read_lines(mask);
        if (rc != PL_OK) return rc;
        out = lines_to_json(mask);
    } else if (act == "set_modem_lines") {
        auto j = parse_json(args_c ? args_c : "{}");
        if (!j || !j->is_object()) return PL_ERR_INVALID_ARG;
        bool has_dtr = false, dtr_val = false;
        bool has_rts = false, rts_val = false;
        if (auto* v = j->find("dtr"); v && v->is_bool()) { has_dtr = true; dtr_val = v->as_bool(); }
        if (auto* v = j->find("rts"); v && v->is_bool()) { has_rts = true; rts_val = v->as_bool(); }
        if (inst->is_virtual) {
            if (has_dtr) { if (dtr_val) inst->modem_lines |= PL_MODEM_DTR; else inst->modem_lines &= ~PL_MODEM_DTR; }
            if (has_rts) { if (rts_val) inst->modem_lines |= PL_MODEM_RTS; else inst->modem_lines &= ~PL_MODEM_RTS; }
            out = lines_to_json(inst->modem_lines);
        } else {
#if defined(_WIN32)
            if (has_dtr) {
                if (!EscapeCommFunction(inst->win_handle, dtr_val ? SETDTR : CLRDTR)) return PL_ERR_IO;
                if (dtr_val) inst->modem_lines |= PL_MODEM_DTR; else inst->modem_lines &= ~PL_MODEM_DTR;
            }
            if (has_rts) {
                if (!EscapeCommFunction(inst->win_handle, rts_val ? SETRTS : CLRRTS)) return PL_ERR_IO;
                if (rts_val) inst->modem_lines |= PL_MODEM_RTS; else inst->modem_lines &= ~PL_MODEM_RTS;
            }
#else
            int m = 0;
            if (::ioctl(inst->posix_fd, TIOCMGET, &m) != 0) {
                return (errno == ENOTTY || errno == EINVAL || errno == ENOTSUP) ? PL_ERR_UNSUPPORTED : PL_ERR_IO;
            }
            if (has_dtr) { if (dtr_val) m |= TIOCM_DTR; else m &= ~TIOCM_DTR; }
            if (has_rts) { if (rts_val) m |= TIOCM_RTS; else m &= ~TIOCM_RTS; }
            if (::ioctl(inst->posix_fd, TIOCMSET, &m) != 0) {
                return (errno == ENOTTY || errno == EINVAL || errno == ENOTSUP) ? PL_ERR_UNSUPPORTED : PL_ERR_IO;
            }
#endif
            uint32_t mask = 0;
            int32_t rc = read_lines(mask);
            if (rc != PL_OK) return rc;
            out = lines_to_json(mask);
        }
    } else if (act == "send_break") {
        uint32_t dur_ms = 250;
        if (auto j = parse_json(args_c ? args_c : "{}"); j && j->is_object()) {
            if (auto* v = j->find("duration_ms"); v && v->is_int()) {
                int64_t dv = v->as_int();
                if (dv < 1 || dv > 5000) return PL_ERR_INVALID_ARG;
                dur_ms = static_cast<uint32_t>(dv);
            }
        }
        if (!inst->is_virtual) {
            state.unlock(); /* only a write has to wait for the end of the break */
#if defined(_WIN32)
            if (!SetCommBreak(inst->win_handle)) return PL_ERR_IO;
#else
            /* Not tcsendbreak: on Linux it sends a quarter of a second, whatever it is asked for. */
            if (::ioctl(inst->posix_fd, TIOCSBRK) != 0) {
                return (errno == ENOTTY || errno == EINVAL || errno == ENOTSUP) ? PL_ERR_UNSUPPORTED : PL_ERR_IO;
            }
#endif
            const IoWait wait(dur_ms);
            while (!wait.over() && !inst->io.interrupted()) wait.sleep();
            const bool held = wait.over();
#if defined(_WIN32)
            if (!ClearCommBreak(inst->win_handle)) return PL_ERR_IO;
#else
            if (::ioctl(inst->posix_fd, TIOCCBRK) != 0) return PL_ERR_IO;
#endif
            if (!held) return PL_ERR_CANCELLED;
        }
        out["break_sent"] = true;
        out["duration_ms"] = static_cast<int64_t>(dur_ms);
    } else if (act == "set_line_settings") {
        auto changes = parse_json(args_c ? args_c : "{}");
        if (!changes || !changes->is_object()) return PL_ERR_INVALID_ARG;
        JsonValue wanted = inst->settings.to_json();
        for (const auto& [key, value] : changes->as_object()) {
            const bool right_kind = key == "baud_rate" || key == "data_bits" ? value.is_int()
                                  : key == "stop_bits"                       ? value.is_int() || value.is_double()
                                  : key == "parity" || key == "flow_control" ? value.is_string()
                                                                             : false;
            if (!right_kind) return PL_ERR_INVALID_ARG;
            wanted[key] = value;
        }
        auto settings = SerialSettings::from_json(wanted);
        if (!settings || !are_line_settings(*settings)) return PL_ERR_INVALID_ARG;
        if (!inst->is_virtual) {
#if defined(_WIN32)
            const int32_t rc = apply_line_settings(inst->win_handle, *settings, inst->modem_lines, nullptr);
#else
            const int32_t rc = apply_line_settings(inst->posix_fd, *settings, nullptr);
            // The other settings were changed before the port refused the speed.
            if (rc != PL_OK) (void)apply_line_settings(inst->posix_fd, inst->settings, nullptr);
#endif
            if (rc != PL_OK) return rc;
        }
        inst->settings = *settings;
        out = settings->to_json();
    } else {
        return PL_ERR_UNSUPPORTED;
    }

    std::string s = out.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t serial_shutdown(void* ctx) {
    delete static_cast<SerialProviderCtx*>(ctx);
    return PL_OK;
}

const char* const kSerialSchemes[] = {"serial", "sim-serial", nullptr};
const char* const kSerialCaps[]    = {"device", "stream", "management", nullptr};

const PlDeviceVTableV1     kSerialDevVt  = {&serial_open, &serial_close, &serial_reset, &serial_get_info, &serial_get_state};
const PlStreamVTableV1     kSerialStrVt  = {&serial_write, &serial_read, &serial_drain, &serial_flush, &serial_available};
const PlManagementVTableV1 kSerialMgmtVt = {&serial_mgmt_query};

} // namespace

PlProviderDescriptorV1 make_serial_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new SerialProviderCtx{std::move(sim_hub)};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.serial";
    d.transport_kind = "serial";
    d.display_name = "Serial (RS-232/422/485, Virtual COM, PTY, Sim)";
    d.version = "0.16.0";
    d.uri_schemes = kSerialSchemes;
    d.capabilities = kSerialCaps;
    d.config_schema_json = kSerialConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V3;
    d.provider_ctx = ctx;
    d.parse_uri = &serial_parse_uri;
    d.validate_config = &serial_validate_config;
    d.create_instance = &serial_create;
    d.destroy_instance = &serial_destroy;
    d.discover = &serial_discover;
    d.shutdown = &serial_shutdown;
    d.device_vtable = &kSerialDevVt;
    d.stream_vtable = &kSerialStrVt;
    d.management_vtable = &kSerialMgmtVt;
    return d;
}

} // namespace pl
