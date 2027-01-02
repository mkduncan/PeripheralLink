#include "../../core/io_locks.hpp"
#include "pl/providers.hpp"
#include "pl/win_compat.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <iphlpapi.h>
  using PlSocket = SOCKET;
  constexpr PlSocket kInvalidSocket = INVALID_SOCKET;
  static int64_t last_sock_err() { return static_cast<int64_t>(WSAGetLastError()); }
  static void close_sock(PlSocket s) { if (s != INVALID_SOCKET) closesocket(s); }
  static int sock_send_nosigpipe(PlSocket s, const uint8_t* data, size_t len) {
      return ::send(s, reinterpret_cast<const char*>(data), static_cast<int>(len), 0);
  }
  static int sock_sendto_nosigpipe(PlSocket s, const uint8_t* data, size_t len, const sockaddr* addr, int addrlen) {
      return ::sendto(s, reinterpret_cast<const char*>(data), static_cast<int>(len), 0, addr, addrlen);
  }
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <sys/ioctl.h>
  #include <sys/socket.h>
  #include <unistd.h>
  #if defined(__linux__)
    #include <net/if.h>
  #endif
  using PlSocket = int;
  constexpr PlSocket kInvalidSocket = -1;
  static int64_t last_sock_err() { return static_cast<int64_t>(errno); }
  static void close_sock(PlSocket s) { if (s >= 0) ::close(s); }
  static ssize_t sock_send_nosigpipe(PlSocket s, const uint8_t* data, size_t len) {
  #if defined(MSG_NOSIGNAL)
      return ::send(s, reinterpret_cast<const char*>(data), len, MSG_NOSIGNAL);
  #else
      return ::send(s, reinterpret_cast<const char*>(data), len, 0);
  #endif
  }
  static ssize_t sock_sendto_nosigpipe(PlSocket s, const uint8_t* data, size_t len, const sockaddr* addr, socklen_t addrlen) {
  #if defined(MSG_NOSIGNAL)
      return ::sendto(s, reinterpret_cast<const char*>(data), len, MSG_NOSIGNAL, addr, addrlen);
  #else
      return ::sendto(s, reinterpret_cast<const char*>(data), len, 0, addr, addrlen);
  #endif
  }
#endif

namespace pl {
namespace {

void ensure_sockets_init() {
#if defined(_WIN32)
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
#endif
}

constexpr const char* kEthernetConfigSchema = R"json({
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["host"],
  "properties": {
    "host": { "type": "string", "minLength": 1, "maxLength": 256 },
    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
    "protocol": { "type": "string", "enum": ["tcp", "udp"] },
    "local_bind": { "type": "string" },
    "local_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
    "bind_interface": { "type": "string", "minLength": 1, "maxLength": 64 },
    "accept_any_peer": { "type": "boolean" },
    "keepalive": { "type": "boolean" },
    "virtual": { "type": "boolean" },
    "sim_mode": { "type": "string", "enum": ["none", "reference_printer", "echo"] }
  },
  "additionalProperties": true
})json";

struct EthernetProviderCtx {
    std::shared_ptr<SimulationHub> hub;
    std::mutex single_conn_mu;
    int active_ref_connections{0};
};

struct EthernetInstance {
    EthernetProviderCtx* pctx{nullptr};
    std::string host;
    uint16_t port{9100};
    std::string protocol{"tcp"};
    std::string local_bind;
    uint16_t local_port{0};
    std::string bind_interface;
    bool accept_any_peer{false};
    bool keepalive{true};
    bool is_virtual{false};
    std::string sim_mode{"none"};

    IoLocks io;
    std::atomic<bool> opened{false};
    bool holds_ref_slot{false};
    bool udp_connected{false};
    PlSocket sock{kInvalidSocket};
    sockaddr_storage udp_peer{};
    socklen_t udp_peer_len{0};
    std::string last_error;
    std::deque<uint8_t> sim_rx;
};

static bool sockaddr_equal(const sockaddr* a, const sockaddr* b) {
    if (!a || !b || a->sa_family != b->sa_family) return false;
    if (a->sa_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(a);
        const auto* sb = reinterpret_cast<const sockaddr_in*>(b);
        return sa->sin_port == sb->sin_port && sa->sin_addr.s_addr == sb->sin_addr.s_addr;
    }
    if (a->sa_family == AF_INET6) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(a);
        const auto* sb = reinterpret_cast<const sockaddr_in6*>(b);
        return sa->sin6_port == sb->sin6_port &&
               sa->sin6_scope_id == sb->sin6_scope_id &&
               std::memcmp(&sa->sin6_addr, &sb->sin6_addr, sizeof(sa->sin6_addr)) == 0;
    }
    return false;
}

static bool parse_peer_host_port(std::string_view p, std::string& host, std::string& port) {
    if (p.empty()) return false;
    if (p.front() == '[') {
        auto close_b = p.find(']');
        if (close_b == std::string_view::npos || close_b == 1) return false;
        auto after = p.substr(close_b + 1);
        if (!after.starts_with(":") || after.size() < 2) return false;
        host = std::string(p.substr(1, close_b - 1));
        port = std::string(after.substr(1));
        return !host.empty() && !port.empty();
    }
    auto c = p.rfind(':');
    if (c == std::string_view::npos || c == 0 || c + 1 >= p.size()) return false;
    host = std::string(p.substr(0, c));
    port = std::string(p.substr(c + 1));
    return true;
}

int32_t eth_parse_uri(void*, const char* uri_c, char* out_json, size_t* inout_len) {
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
    if (scheme == "udp" || scheme == "sim-udp") cfg["protocol"] = "udp";
    else cfg["protocol"] = "tcp";

    if (scheme == "sim-tcp" || scheme == "sim-udp") {
        cfg["virtual"] = true;
        cfg["sim_mode"] = "reference_printer";
    }

    auto qpos = rest.find('?');
    if (qpos != std::string_view::npos) {
        std::string_view query = rest.substr(qpos + 1);
        rest = rest.substr(0, qpos);
        if (rest.empty() || query.empty()) return PL_ERR_INVALID_ARG;
        while (!query.empty()) {
            auto amp = query.find('&');
            std::string_view pair = (amp == std::string_view::npos) ? query : query.substr(0, amp);
            if (amp == std::string_view::npos) query = {};
            else query.remove_prefix(amp + 1);
            auto eq = pair.find('=');
            if (eq == std::string_view::npos || eq == 0 || eq + 1 >= pair.size()) return PL_ERR_INVALID_ARG;
            std::string_view key = pair.substr(0, eq);
            std::string_view val = pair.substr(eq + 1);
            if (contains_control_chars(val)) return PL_ERR_INVALID_ARG;
            if (key == "local_bind") {
                cfg["local_bind"] = std::string(val);
            } else if (key == "local_port") {
                if (val.empty()) return PL_ERR_INVALID_ARG;
                for (char c : val) {
                    if (c < '0' || c > '9') return PL_ERR_INVALID_ARG;
                }
                long lp = std::strtol(std::string(val).c_str(), nullptr, 10);
                if (lp < 1 || lp > 65535) return PL_ERR_INVALID_ARG;
                cfg["local_port"] = static_cast<int64_t>(lp);
            } else if (key == "bind_interface") {
                if (val.size() > 64) return PL_ERR_INVALID_ARG;
                cfg["bind_interface"] = std::string(val);
            } else if (key == "accept_any_peer") {
                if (val == "1" || val == "true") {
                    cfg["accept_any_peer"] = true;
                } else if (val == "0" || val == "false") {
                    cfg["accept_any_peer"] = false;
                } else {
                    return PL_ERR_INVALID_ARG;
                }
            } else {
                return PL_ERR_INVALID_ARG;
            }
        }
    }

    std::string host;
    uint16_t port = 9100;
    if (rest.front() == '[') {
        /* Bracketed IPv6 literal: [2001:db8::10]:9100 */
        auto close_b = rest.find(']');
        if (close_b == std::string_view::npos || close_b == 1) return PL_ERR_INVALID_ARG;
        host = std::string(rest.substr(1, close_b - 1));
        auto after = rest.substr(close_b + 1);
        if (after.starts_with(":")) {
            long p = std::strtol(std::string(after.substr(1)).c_str(), nullptr, 10);
            if (p < 1 || p > 65535) return PL_ERR_INVALID_ARG;
            port = static_cast<uint16_t>(p);
        }
    } else {
        auto pcol = rest.rfind(':');
        if (pcol != std::string_view::npos) {
            host = std::string(rest.substr(0, pcol));
            long p = std::strtol(std::string(rest.substr(pcol + 1)).c_str(), nullptr, 10);
            if (p < 1 || p > 65535) return PL_ERR_INVALID_ARG;
            port = static_cast<uint16_t>(p);
        } else {
            host = std::string(rest);
        }
    }
    if (host.empty()) return PL_ERR_INVALID_ARG;
    cfg["host"] = host;
    cfg["port"] = static_cast<int64_t>(port);

    std::string s = cfg.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t eth_validate_config(void*, const char* json_cfg, char* err_buf, size_t err_cap) {
    auto j = parse_json(json_cfg ? json_cfg : "");
    if (!j || !j->is_object()) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid JSON");
        return PL_ERR_SCHEMA_INVALID;
    }
    auto* h = j->find("host");
    if (!h || !h->is_string() || h->as_string().empty() || contains_control_chars(h->as_string())) {
        if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid host");
        return PL_ERR_INVALID_ARG;
    }
    if (auto* bi = j->find("bind_interface")) {
        if (!bi->is_string() || bi->as_string().empty() || bi->as_string().size() > 64 ||
            contains_control_chars(bi->as_string())) {
            if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid bind_interface");
            return PL_ERR_INVALID_ARG;
        }
#if !defined(__linux__)
        auto* virt = j->find("virtual");
        const bool is_virt = (virt && virt->is_bool() && virt->as_bool());
        if (!is_virt) {
            if (err_buf && err_cap) {
                std::snprintf(err_buf, err_cap, "bind_interface is only supported on Linux (SO_BINDTODEVICE)");
            }
            return PL_ERR_UNSUPPORTED;
        }
#endif
    }
    if (auto* aap = j->find("accept_any_peer")) {
        if (!aap->is_bool()) {
            if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid accept_any_peer");
            return PL_ERR_INVALID_ARG;
        }
    }
    if (auto* lp = j->find("local_port")) {
        if (!lp->is_int() || lp->as_int() < 1 || lp->as_int() > 65535) {
            if (err_buf && err_cap) std::snprintf(err_buf, err_cap, "Invalid local_port");
            return PL_ERR_INVALID_ARG;
        }
    }
    return PL_OK;
}

int32_t eth_create(void* ctx, const char* json_cfg, PlTransportHandle* out_handle) {
    ensure_sockets_init();
    if (!ctx || !json_cfg || !out_handle) return PL_ERR_INVALID_ARG;
    auto j = parse_json(json_cfg);
    if (!j || !j->is_object()) return PL_ERR_SCHEMA_INVALID;

    auto* inst = new EthernetInstance();
    inst->pctx = static_cast<EthernetProviderCtx*>(ctx);
    inst->host = j->find("host")->as_string();
    if (auto* v = j->find("port"); v && v->is_int()) inst->port = static_cast<uint16_t>(v->as_int());
    if (auto* v = j->find("protocol"); v && v->is_string()) inst->protocol = v->as_string();
    if (auto* v = j->find("local_bind"); v && v->is_string()) inst->local_bind = v->as_string();
    if (auto* v = j->find("local_port"); v && v->is_int()) inst->local_port = static_cast<uint16_t>(v->as_int());
    if (auto* v = j->find("bind_interface"); v && v->is_string()) inst->bind_interface = v->as_string();
    if (auto* v = j->find("accept_any_peer"); v && v->is_bool()) inst->accept_any_peer = v->as_bool();
    if (auto* v = j->find("keepalive"); v && v->is_bool()) inst->keepalive = v->as_bool();
    if (auto* v = j->find("virtual"); v && v->is_bool()) inst->is_virtual = v->as_bool();
    if (auto* v = j->find("sim_mode"); v && v->is_string()) {
        inst->sim_mode = v->as_string();
        if (inst->sim_mode != "none") inst->is_virtual = true;
    }
    *out_handle = inst;
    return PL_OK;
}

void eth_destroy(void*, PlTransportHandle h) {
    delete static_cast<EthernetInstance*>(h);
}

static bool apply_socket_binds(PlSocket s, int family, int socktype,
                               const std::string& bind_interface,
                               const std::string& local_bind,
                               uint16_t local_port,
                               int64_t& out_err) {
    if (!bind_interface.empty()) {
#if defined(__linux__)
        if (bind_interface.size() >= IFNAMSIZ) {
            out_err = EINVAL;
            return false;
        }
        if (::setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, bind_interface.c_str(),
                         static_cast<socklen_t>(bind_interface.size() + 1)) != 0) {
            out_err = last_sock_err();
            return false;
        }
#else
        (void)s; (void)family; (void)socktype; (void)local_bind; (void)local_port;
        out_err = 0;
        return false;
#endif
    }
    if (!local_bind.empty()) {
        struct addrinfo bhints{};
        bhints.ai_family = family;
        bhints.ai_socktype = socktype;
        struct addrinfo* bres = nullptr;
        std::string lport_str = std::to_string(local_port);
        int grc = getaddrinfo(local_bind.c_str(), lport_str.c_str(), &bhints, &bres);
        if (grc != 0 || !bres) {
            out_err = last_sock_err();
            return false;
        }
        int brc = ::bind(s, bres->ai_addr, static_cast<int>(bres->ai_addrlen));
        int64_t berr = (brc != 0) ? last_sock_err() : 0;
        freeaddrinfo(bres);
        if (brc != 0) {
            out_err = berr;
            return false;
        }
    } else if (local_port != 0) {
        int brc = 0;
        if (family == AF_INET) {
            sockaddr_in any{};
            any.sin_family = AF_INET;
            any.sin_addr.s_addr = htonl(INADDR_ANY);
            any.sin_port = htons(local_port);
            brc = ::bind(s, reinterpret_cast<const sockaddr*>(&any), static_cast<socklen_t>(sizeof(any)));
        } else if (family == AF_INET6) {
            sockaddr_in6 any6{};
            any6.sin6_family = AF_INET6;
            any6.sin6_addr = in6addr_any;
            any6.sin6_port = htons(local_port);
            brc = ::bind(s, reinterpret_cast<const sockaddr*>(&any6), static_cast<socklen_t>(sizeof(any6)));
        }
        if (brc != 0) {
            out_err = last_sock_err();
            return false;
        }
    }
    return true;
}

/* Whether a call that waits has to give up before its time is over. */
static bool must_give_up(const EthernetInstance* inst, PlCancelCheckFn cancel_fn, void* cancel_ctx) {
    return (cancel_fn && cancel_fn(cancel_ctx)) || inst->io.interrupted();
}

int32_t eth_open(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    const IoLocks::All all(inst->io);
    if (inst->opened) return PL_ERR_ALREADY_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
            auto& fi = inst->pctx->hub->engine->faults();
            int64_t now = inst->pctx->hub->engine->now_ns();
            if (fi.check_and_fire(FaultKind::DeviceAbsent, inst->host, "tcp", now, nullptr, "absent")) {
                return PL_ERR_NOT_FOUND;
            }
            if (fi.check_and_fire(FaultKind::PermissionDenied, inst->host, "tcp", now, nullptr, "access denied")) {
                return PL_ERR_PERMISSION_DENIED;
            }
            if (fi.check_and_fire(FaultKind::ConnectionRefused, inst->host, "tcp", now, nullptr, "ECONNREFUSED")) {
                return PL_ERR_DISCONNECTED;
            }
            if (fi.check_and_fire(FaultKind::SingleConnectionBusy, inst->host, "tcp", now, nullptr, "single-conn busy")) {
                return PL_ERR_BUSY;
            }
        }
        /* Section 3.4 single-connection device trait */
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto traits = inst->pctx->hub->reference_printer->traits();
            if (traits.tcp_single_connection_only) {
                std::lock_guard slk(inst->pctx->single_conn_mu);
                if (inst->pctx->active_ref_connections >= 1) {
                    return PL_ERR_BUSY;
                }
                inst->pctx->active_ref_connections++;
                inst->holds_ref_slot = true;
            }
        }
        inst->sim_rx.clear();
        inst->opened = true;
        return PL_OK;
    }

#if !defined(__linux__)
    if (!inst->bind_interface.empty()) {
        return PL_ERR_UNSUPPORTED;
    }
#endif

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = (inst->protocol == "udp") ? SOCK_DGRAM : SOCK_STREAM;
    std::string port_str = std::to_string(inst->port);
    struct addrinfo* res = nullptr;
    if (getaddrinfo(inst->host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        if (out_os_err) *out_os_err = last_sock_err();
        return PL_ERR_NOT_FOUND;
    }

    if (inst->protocol == "udp") {
        PlSocket s = kInvalidSocket;
        int64_t last_err = 0;
        for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
            s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (s == kInvalidSocket) { last_err = last_sock_err(); continue; }
            int rcvbuf = 2 * 1024 * 1024;
            (void)::setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcvbuf), sizeof(rcvbuf));
            if (!apply_socket_binds(s, rp->ai_family, rp->ai_socktype, inst->bind_interface, inst->local_bind, inst->local_port, last_err)) {
                close_sock(s);
                s = kInvalidSocket;
                continue;
            }
            if (!inst->accept_any_peer) {
                if (::connect(s, rp->ai_addr, static_cast<int>(rp->ai_addrlen)) != 0) {
                    last_err = last_sock_err();
                    close_sock(s);
                    s = kInvalidSocket;
                    continue;
                }
                std::memset(&inst->udp_peer, 0, sizeof(inst->udp_peer));
                std::memcpy(&inst->udp_peer, rp->ai_addr, rp->ai_addrlen);
                inst->udp_peer_len = static_cast<socklen_t>(rp->ai_addrlen);
                inst->udp_connected = true;
                break;
            }
            if (inst->local_bind.empty() && inst->local_port == 0) {
                int brc = 0;
                if (rp->ai_family == AF_INET) {
                    sockaddr_in any{};
                    any.sin_family = AF_INET;
                    any.sin_addr.s_addr = htonl(INADDR_ANY);
                    any.sin_port = 0;
                    brc = ::bind(s, reinterpret_cast<const sockaddr*>(&any), static_cast<socklen_t>(sizeof(any)));
                } else if (rp->ai_family == AF_INET6) {
                    sockaddr_in6 any6{};
                    any6.sin6_family = AF_INET6;
                    any6.sin6_addr = in6addr_any;
                    any6.sin6_port = 0;
                    brc = ::bind(s, reinterpret_cast<const sockaddr*>(&any6), static_cast<socklen_t>(sizeof(any6)));
                }
                if (brc != 0) {
                    last_err = last_sock_err();
                    close_sock(s);
                    s = kInvalidSocket;
                    continue;
                }
            }
            std::memset(&inst->udp_peer, 0, sizeof(inst->udp_peer));
            std::memcpy(&inst->udp_peer, rp->ai_addr, rp->ai_addrlen);
            inst->udp_peer_len = static_cast<socklen_t>(rp->ai_addrlen);
            inst->udp_connected = false;
            break;
        }
        freeaddrinfo(res);
        if (s == kInvalidSocket) {
            if (out_os_err) *out_os_err = last_err;
            return PL_ERR_IO;
        }
        inst->sock = s;
        inst->opened = true;
        return PL_OK;
    }

    /* Non-blocking TCP connect iterating all getaddrinfo entries with strict deadline */
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms == 0 ? 3000u : deadline_ms);
    PlSocket s = kInvalidSocket;
    int32_t last_rc = PL_ERR_DISCONNECTED;
    for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        if (cancel_fn && cancel_fn(cancel_ctx)) { freeaddrinfo(res); return PL_ERR_CANCELLED; }
        if (std::chrono::steady_clock::now() >= end) { freeaddrinfo(res); return PL_ERR_TIMEOUT; }

        PlSocket cand = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (cand == kInvalidSocket) { if (out_os_err) *out_os_err = last_sock_err(); last_rc = PL_ERR_IO; continue; }

        int64_t bind_err = 0;
        if (!apply_socket_binds(cand, rp->ai_family, rp->ai_socktype, inst->bind_interface, inst->local_bind, inst->local_port, bind_err)) {
            if (out_os_err) *out_os_err = bind_err;
            close_sock(cand);
            last_rc = PL_ERR_IO;
            continue;
        }

#if defined(_WIN32)
        u_long nb = 1;
        ioctlsocket(cand, FIONBIO, &nb);
#else
        int fl = fcntl(cand, F_GETFL, 0);
        fcntl(cand, F_SETFL, fl | O_NONBLOCK);
#endif
        int crc = ::connect(cand, rp->ai_addr, static_cast<int>(rp->ai_addrlen));
        if (crc == 0) { s = cand; break; }

        int64_t err = last_sock_err();
#if defined(_WIN32)
        bool in_prog = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
        bool in_prog = (err == EINPROGRESS || err == EWOULDBLOCK);
#endif
        if (!in_prog) {
            if (out_os_err) *out_os_err = err;
            close_sock(cand);
            last_rc = PL_ERR_DISCONNECTED;
            continue;
        }
        bool connected_this = false;
        while (true) {
            if (cancel_fn && cancel_fn(cancel_ctx)) { close_sock(cand); freeaddrinfo(res); return PL_ERR_CANCELLED; }
            auto now = std::chrono::steady_clock::now();
            if (now >= end) { close_sock(cand); freeaddrinfo(res); return PL_ERR_TIMEOUT; }
            int slice = static_cast<int>(std::min<int64_t>(50, std::chrono::duration_cast<std::chrono::milliseconds>(end - now).count()));
            if (slice <= 0) slice = 1;
#if defined(_WIN32)
            int pr = win_compat::poll_socket_connect(cand, slice);
#else
            struct pollfd pfd{cand, POLLOUT, 0};
            int pr = ::poll(&pfd, 1, slice);
#endif
            if (pr > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
                if (so_err == 0) { connected_this = true; }
                else { if (out_os_err) *out_os_err = so_err; last_rc = PL_ERR_DISCONNECTED; }
                break;
            }
            if (pr < 0) {
                if (out_os_err) *out_os_err = last_sock_err();
                last_rc = PL_ERR_IO;
                break;
            }
        }
        if (connected_this) { s = cand; break; }
        close_sock(cand);
    }
    freeaddrinfo(res);
    if (s == kInvalidSocket) return last_rc;

    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
    if (inst->keepalive) {
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&one), sizeof(one));
    }
#if !defined(_WIN32) && defined(SO_NOSIGPIPE)
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    inst->sock = s;
    inst->opened = true;
    return PL_OK;
}

int32_t eth_close(PlTransportHandle h) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    const IoLocks::All all(inst->io);
    if (!inst->opened) return PL_OK;
    if (inst->holds_ref_slot && inst->pctx) {
        std::lock_guard slk(inst->pctx->single_conn_mu);
        if (inst->pctx->active_ref_connections > 0) inst->pctx->active_ref_connections--;
        inst->holds_ref_slot = false;
    }
    if (inst->sock != kInvalidSocket) {
        close_sock(inst->sock);
        inst->sock = kInvalidSocket;
    }
    std::memset(&inst->udp_peer, 0, sizeof(inst->udp_peer));
    inst->udp_peer_len = 0;
    inst->udp_connected = false;
    inst->opened = false;
    return PL_OK;
}

int32_t eth_reset(PlTransportHandle h, uint32_t, int64_t*) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    inst->sim_rx.clear();
    return PL_OK;
}

int32_t eth_get_info(PlTransportHandle h, char* out_json, size_t* inout_len) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    JsonValue j = JsonValue::object();
    j["display_name"] = inst->host + ":" + std::to_string(inst->port);
    j["topology_key"] = (inst->is_virtual ? "virtual:" : "native:") + inst->protocol + ":" + inst->host + ":" + std::to_string(inst->port);
    JsonValue caps = JsonValue::array();
    caps.push_back("device");
    caps.push_back(inst->protocol == "udp" ? "datagram" : "stream");
    if (inst->protocol != "udp" && !inst->is_virtual) caps.push_back("management");
    j["capabilities"] = std::move(caps);
    if (inst->is_virtual && inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
        j["serial_number"] = inst->pctx->hub->reference_printer->serial_number();
    }
    if (!inst->last_error.empty()) {
        j["last_error"] = inst->last_error;
    }
    std::string s = j.dump();
    if (s.size() + 1 > *inout_len) { *inout_len = s.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    std::memcpy(out_json, s.data(), s.size() + 1);
    *inout_len = s.size();
    return PL_OK;
}

int32_t eth_get_state(PlTransportHandle h) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst) return 0;
    std::lock_guard lk(inst->io.state);
    return inst->opened ? 1 : 0;
}

int32_t eth_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                  uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    if (len > 0 && !data) return PL_ERR_INVALID_ARG;
    *out_written = 0;

    std::lock_guard tx(inst->io.tx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        std::lock_guard state(inst->io.state);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        /* Packet loss beneath TCP manifests as retransmit delay, NOT missing app bytes */
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
            auto& fi = inst->pctx->hub->engine->faults();
            int64_t now = inst->pctx->hub->engine->now_ns();
            FaultRule matched;
            if (fi.check_and_fire(FaultKind::PacketLoss, inst->host, "tcp", now, &matched, "TCP retransmit delay")) {
                uint32_t rto = matched.delay_ms > 0 ? matched.delay_ms : 20u;
                if (rto > deadline_ms) return PL_ERR_TIMEOUT;
                std::this_thread::sleep_for(std::chrono::milliseconds(rto));
            }
            if (fi.check_and_fire(FaultKind::AddressChanged, inst->host, "tcp", now, nullptr, "device IP changed")) {
                /* Release single-connection slot when fault closes virtual connection */
                if (inst->holds_ref_slot && inst->pctx) {
                    std::lock_guard slk(inst->pctx->single_conn_mu);
                    if (inst->pctx->active_ref_connections > 0) --inst->pctx->active_ref_connections;
                    inst->holds_ref_slot = false;
                }
                inst->opened = false;
                return PL_ERR_DISCONNECTED;
            }
            if (fi.check_and_fire(FaultKind::SurpriseRemoval, inst->host, "tcp", now, nullptr, "removed")) {
                if (inst->holds_ref_slot && inst->pctx) {
                    std::lock_guard slk(inst->pctx->single_conn_mu);
                    if (inst->pctx->active_ref_connections > 0) --inst->pctx->active_ref_connections;
                    inst->holds_ref_slot = false;
                }
                inst->opened = false;
                return PL_ERR_DEVICE_REMOVED;
            }
            if (fi.check_and_fire(FaultKind::Timeout, inst->host, "tcp", now, nullptr, "write timeout")) {
                return PL_ERR_TIMEOUT;
            }
            if (fi.check_and_fire(FaultKind::DelayedCompletion, inst->host, "tcp", now, &matched, "delayed completion")) {
                uint32_t d = matched.delay_ms > 0 ? matched.delay_ms : 60u;
                if (d > deadline_ms) return PL_ERR_TIMEOUT;
                std::this_thread::sleep_for(std::chrono::milliseconds(d));
            }
            if (fi.check_and_fire(FaultKind::PartialWrite, inst->host, "tcp", now, &matched, "partial write")) {
                size_t cap = matched.limit_bytes > 0 ? std::min<size_t>(len, matched.limit_bytes) : std::max<size_t>(1u, len / 2u);
                len = cap;
            }
        }
        if (inst->sim_mode == "echo") {
            inst->sim_rx.insert(inst->sim_rx.end(), data, data + len);
        } else if (inst->pctx && inst->pctx->hub && inst->pctx->hub->reference_printer) {
            auto resp = inst->pctx->hub->reference_printer->feed_bytes("tcp", std::span<const uint8_t>(data, len));
            if (!resp.bytes.empty() && inst->pctx->hub->engine) {
                auto& fi = inst->pctx->hub->engine->faults();
                int64_t now = inst->pctx->hub->engine->now_ns();
                if (fi.check_and_fire(FaultKind::AcceptNeverReply, inst->host, "tcp", now, nullptr, "silent")) {
                    *out_written = len;
                    return PL_OK;
                }
                if (fi.check_and_fire(FaultKind::MalformedFrame, inst->host, "tcp", now, nullptr, "malformed frame")) {
                    const std::string bad = "MALFORMED_FRAME:BAD_CRC\r\n";
                    resp.bytes.assign(bad.begin(), bad.end());
                } else {
                    FaultRule matched_rx;
                    if (fi.check_and_fire(FaultKind::TruncatedReply, inst->host, "tcp", now, &matched_rx, "truncated reply")) {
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
                    if (fi.check_and_fire(FaultKind::ByteCorruption, inst->host, "tcp", now, nullptr, "bit flip")) {
                        for (auto& b : resp.bytes) {
                            if (b != '\r' && b != '\n') {
                                b ^= 0x01u;
                                break;
                            }
                        }
                    }
                }
            }
            inst->sim_rx.insert(inst->sim_rx.end(), resp.bytes.begin(), resp.bytes.end());
        }
        *out_written = len;
        return PL_OK;
    }

    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms == 0 ? 2000u : deadline_ms);
    while (true) {
        if (must_give_up(inst, cancel_fn, cancel_ctx)) return PL_ERR_CANCELLED;
        auto now = std::chrono::steady_clock::now();
        if (now >= end) return PL_ERR_TIMEOUT;
        int slice = static_cast<int>(std::min<int64_t>(50, std::chrono::duration_cast<std::chrono::milliseconds>(end - now).count()));
        if (slice <= 0) slice = 1;
#if defined(_WIN32)
        int pr = win_compat::poll_socket_write(inst->sock, slice);
#else
        struct pollfd pfd{inst->sock, POLLOUT, 0};
        int pr = ::poll(&pfd, 1, slice);
        if (pr < 0 && errno == EINTR) continue; /* a signal is no failure of the connection */
#endif
        if (pr == 0) continue;
        if (pr < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
        auto sent = sock_send_nosigpipe(inst->sock, data, len);
        if (sent < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_DISCONNECTED; }
        *out_written = static_cast<size_t>(sent);
        return PL_OK;
    }
}

int32_t eth_read(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
                 uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || !out_read) return PL_ERR_INVALID_ARG;
    if (cap > 0 && !buf) return PL_ERR_INVALID_ARG;
    *out_read = 0;

    std::lock_guard rx(inst->io.rx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;

    if (inst->is_virtual) {
        std::unique_lock state(inst->io.state);
        if (!inst->opened) return PL_ERR_NOT_OPEN;
        if (inst->sim_rx.empty()) {
            state.unlock();
            if (deadline_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(deadline_ms, 5u)));
            return PL_ERR_TIMEOUT;
        }
        size_t n = std::min(cap, inst->sim_rx.size());
        if (inst->pctx && inst->pctx->hub && inst->pctx->hub->engine) {
            FaultRule matched;
            if (inst->pctx->hub->engine->faults().check_and_fire(FaultKind::PartialRead, inst->host, "tcp",
                                                                 inst->pctx->hub->engine->now_ns(), &matched, "partial read")) {
                size_t lim = matched.limit_bytes > 0 ? matched.limit_bytes : 1u;
                n = std::min(n, lim);
            }
        }
        for (size_t i = 0; i < n; ++i) { buf[i] = inst->sim_rx.front(); inst->sim_rx.pop_front(); }
        *out_read = n;
        return PL_OK;
    }

    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms == 0 ? 500u : deadline_ms);
    while (true) {
        if (must_give_up(inst, cancel_fn, cancel_ctx)) return PL_ERR_CANCELLED;
        auto now = std::chrono::steady_clock::now();
        if (now >= end) return PL_ERR_TIMEOUT;
        int slice = static_cast<int>(std::min<int64_t>(25, std::chrono::duration_cast<std::chrono::milliseconds>(end - now).count()));
        if (slice <= 0) slice = 1;
#if defined(_WIN32)
        int pr = win_compat::poll_socket_read(inst->sock, slice);
#else
        struct pollfd pfd{inst->sock, POLLIN, 0};
        int pr = ::poll(&pfd, 1, slice);
        if (pr < 0 && errno == EINTR) continue; /* a signal is no failure of the connection */
#endif
        if (pr == 0) continue;
        if (pr < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
        auto got = ::recv(inst->sock, reinterpret_cast<char*>(buf), static_cast<int>(cap), 0);
        if (got == 0) return PL_ERR_DISCONNECTED;
        if (got < 0) {
            int64_t err = last_sock_err();
#if defined(_WIN32)
            if (err == WSAEWOULDBLOCK) continue;
#else
            if (err == EAGAIN || err == EWOULDBLOCK) continue;
#endif
            if (out_os_err) *out_os_err = err;
            return PL_ERR_DISCONNECTED;
        }
        *out_read = static_cast<size_t>(got);
        return PL_OK;
    }
}

int32_t eth_drain(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) { return PL_OK; }
int32_t eth_flush(PlTransportHandle h, int64_t*) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    inst->sim_rx.clear();
    return PL_OK;
}
int32_t eth_available(PlTransportHandle h, size_t* out_bytes) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || !out_bytes) return PL_ERR_INVALID_ARG;
    std::lock_guard lk(inst->io.state);
    *out_bytes = inst->is_virtual ? inst->sim_rx.size() : 0u;
    if (inst->is_virtual || !inst->opened) return PL_OK;
#if defined(_WIN32)
    u_long n = 0;
    if (ioctlsocket(inst->sock, FIONREAD, &n) == 0) *out_bytes = n;
#else
    int n = 0;
    if (::ioctl(inst->sock, FIONREAD, &n) == 0 && n > 0) *out_bytes = static_cast<size_t>(n);
#endif
    return PL_OK;
}

int32_t eth_send_to(PlTransportHandle h, const uint8_t* data, size_t len, const char* peer, uint32_t, int64_t* out_os_err) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || (len > 0 && !data)) return PL_ERR_INVALID_ARG;
    std::lock_guard tx(inst->io.tx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    {
        std::lock_guard state(inst->io.state);
        inst->last_error.clear();
    }
    if (inst->is_virtual) {
        std::lock_guard state(inst->io.state);
        inst->sim_rx.insert(inst->sim_rx.end(), data, data + len);
        return PL_OK;
    }
    if (inst->udp_connected) {
        if (peer && peer[0] != '\0') {
            std::string hst, prt;
            if (!parse_peer_host_port(peer, hst, prt)) {
                return PL_ERR_INVALID_ARG;
            }
            struct addrinfo hints{}, *res = nullptr;
            hints.ai_family = (inst->udp_peer_len > 0) ? inst->udp_peer.ss_family : AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            if (getaddrinfo(hst.c_str(), prt.c_str(), &hints, &res) != 0 || !res) {
                if (out_os_err) *out_os_err = last_sock_err();
                return PL_ERR_INVALID_ARG;
            }
            bool matched = false;
            for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
                if (sockaddr_equal(rp->ai_addr, reinterpret_cast<const sockaddr*>(&inst->udp_peer))) {
                    matched = true;
                    break;
                }
            }
            freeaddrinfo(res);
            if (!matched) {
                const std::string connected_peer =
                    (inst->host.find(':') != std::string::npos ? ("[" + inst->host + "]") : inst->host) +
                    ":" + std::to_string(inst->port);
                std::lock_guard state(inst->io.state);
                inst->last_error =
                    "Refused UDP send_to non-peer address '" + std::string(peer) +
                    "' on connected UDP socket (connected peer is '" + connected_peer +
                    "'; set ?accept_any_peer=1 or \"accept_any_peer\": true to allow sending to other addresses)";
                return PL_ERR_INVALID_ARG;
            }
        }
        auto rc = sock_send_nosigpipe(inst->sock, data, len);
        if (rc < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
        return PL_OK;
    }
    if (peer && peer[0] != '\0') {
        std::string hst, prt;
        if (parse_peer_host_port(peer, hst, prt)) {
            struct addrinfo hints{}, *res = nullptr;
            hints.ai_family = (inst->udp_peer_len > 0) ? inst->udp_peer.ss_family : AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            if (getaddrinfo(hst.c_str(), prt.c_str(), &hints, &res) == 0 && res) {
#if defined(_WIN32)
                auto rc = sock_sendto_nosigpipe(inst->sock, data, len, res->ai_addr, static_cast<int>(res->ai_addrlen));
#else
                auto rc = sock_sendto_nosigpipe(inst->sock, data, len, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen));
#endif
                freeaddrinfo(res);
                if (rc < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
                return PL_OK;
            }
        }
    }
    if (inst->udp_peer_len > 0) {
#if defined(_WIN32)
        auto rc = sock_sendto_nosigpipe(inst->sock, data, len,
                                        reinterpret_cast<const sockaddr*>(&inst->udp_peer),
                                        static_cast<int>(inst->udp_peer_len));
#else
        auto rc = sock_sendto_nosigpipe(inst->sock, data, len,
                                        reinterpret_cast<const sockaddr*>(&inst->udp_peer),
                                        inst->udp_peer_len);
#endif
        if (rc < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
        return PL_OK;
    }
    auto rc = sock_send_nosigpipe(inst->sock, data, len);
    if (rc < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
    return PL_OK;
}

int32_t eth_recv_from(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_len,
                      char* out_peer, size_t peer_cap, uint32_t deadline_ms, int64_t* out_os_err) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || !out_len || (cap > 0 && !buf)) return PL_ERR_INVALID_ARG;
    std::lock_guard rx(inst->io.rx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (inst->is_virtual) {
        std::lock_guard state(inst->io.state);
        if (inst->sim_rx.empty()) return PL_ERR_TIMEOUT;
        size_t n = std::min(cap, inst->sim_rx.size());
        for (size_t i = 0; i < n; ++i) { buf[i] = inst->sim_rx.front(); inst->sim_rx.pop_front(); }
        *out_len = n;
        if (out_peer && peer_cap) std::snprintf(out_peer, peer_cap, "%s:%u", inst->host.c_str(), inst->port);
        return PL_OK;
    }
    int pr = 0;
    for (const IoWait wait(deadline_ms);;) {
        if (inst->io.interrupted()) return PL_ERR_CANCELLED;
        const int slice = wait.slice_ms();
#if defined(_WIN32)
        pr = win_compat::poll_socket_read(inst->sock, slice);
#else
        struct pollfd pfd{inst->sock, POLLIN, 0};
        pr = ::poll(&pfd, 1, slice);
        if (pr < 0 && errno == EINTR) continue;
#endif
        if (pr != 0 || wait.over()) break;
    }
    if (pr == 0) return PL_ERR_TIMEOUT;
    if (pr < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    auto got = ::recvfrom(inst->sock, reinterpret_cast<char*>(buf), static_cast<int>(cap), 0,
                          reinterpret_cast<sockaddr*>(&ss), &slen);
    if (got < 0) { if (out_os_err) *out_os_err = last_sock_err(); return PL_ERR_IO; }
    *out_len = static_cast<size_t>(got);
    if (out_peer && peer_cap) {
        const sockaddr* src = nullptr;
        socklen_t src_len = 0;
        if (slen > 0) {
            src = reinterpret_cast<const sockaddr*>(&ss);
            src_len = slen;
        } else if (inst->udp_peer_len > 0) {
            src = reinterpret_cast<const sockaddr*>(&inst->udp_peer);
            src_len = inst->udp_peer_len;
        }
        if (src) {
            char hostbuf[128] = {}, servbuf[16] = {};
            if (getnameinfo(src, src_len, hostbuf, sizeof(hostbuf), servbuf, sizeof(servbuf),
                            NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
                std::snprintf(out_peer, peer_cap, "%s:%s", hostbuf, servbuf);
            }
        }
    }
    return PL_OK;
}

size_t eth_max_dgram(PlTransportHandle) { return 1472u; }

int32_t eth_discover(void* ctx, const char*, char* out_json, size_t* inout_len) {
    if (!out_json || !inout_len) return PL_ERR_INVALID_ARG;
    auto* pctx = static_cast<EthernetProviderCtx*>(ctx);
    JsonValue arr = JsonValue::array();
    if (pctx && pctx->hub && pctx->hub->reference_printer) {
        JsonValue d = JsonValue::object();
        d["logical_device_id"] = "sim-ref-lp1";
        d["topology_key"] = "virtual:ref-lp1";
        d["transport_kind"] = "ethernet";
        d["display_name"] = "PL-REF-LP1 (Simulated Raw TCP 9100)";
        d["manufacturer"] = "PeripheralLink Reference Lab";
        d["model"] = "PL-REF-LP1";
        d["serial_number"] = pctx->hub->reference_printer->serial_number();
        d["mac_address"] = "00:00:5E:00:53:01";
        d["is_virtual"] = true;
        JsonValue bs = JsonValue::array();
        JsonValue b = JsonValue::object();
        b["scheme"] = "sim-tcp";
        b["locator"] = "192.0.2.10:9100";
        b["driver_binding"] = "v1-simulator";
        b["is_virtual"] = true;
        b["priority"] = 40;
        JsonValue caps = JsonValue::array();
        caps.push_back("device"); caps.push_back("stream"); caps.push_back("datagram");
        b["capabilities"] = std::move(caps);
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

/* "finish_sending": nothing more will be written. The other side reads to the end of what was sent, and can still answer. */
int32_t eth_mgmt_query(PlTransportHandle h, const char* action_c, const char*, char* out_json, size_t* inout_len, uint32_t) {
    auto* inst = static_cast<EthernetInstance*>(h);
    if (!inst || !action_c || !out_json || !inout_len) return PL_ERR_INVALID_ARG;
    std::lock_guard tx(inst->io.tx);
    if (!inst->opened) return PL_ERR_NOT_OPEN;
    if (std::string_view(action_c) != "finish_sending" || inst->protocol == "udp" || inst->is_virtual) return PL_ERR_UNSUPPORTED;
    constexpr std::string_view kDone = "{}";
    if (*inout_len <= kDone.size()) { *inout_len = kDone.size() + 1; return PL_ERR_BUFFER_TOO_SMALL; }
#if defined(_WIN32)
    if (::shutdown(inst->sock, SD_SEND) != 0) return PL_ERR_IO;
#else
    if (::shutdown(inst->sock, SHUT_WR) != 0) return PL_ERR_IO;
#endif
    std::memcpy(out_json, kDone.data(), kDone.size() + 1);
    *inout_len = kDone.size();
    return PL_OK;
}

int32_t eth_shutdown(void* ctx) {
    delete static_cast<EthernetProviderCtx*>(ctx);
    return PL_OK;
}

const char* const kEthSchemes[] = {"tcp", "udp", "sim-tcp", "sim-udp", nullptr};
const char* const kEthCaps[]    = {"device", "stream", "datagram", "management", nullptr};

const PlDeviceVTableV1   kEthDevVt = {&eth_open, &eth_close, &eth_reset, &eth_get_info, &eth_get_state};
const PlStreamVTableV1   kEthStrVt = {&eth_write, &eth_read, &eth_drain, &eth_flush, &eth_available};
const PlDatagramVTableV1 kEthDgVt  = {&eth_send_to, &eth_recv_from, &eth_max_dgram};
const PlManagementVTableV1 kEthMgmtVt = {&eth_mgmt_query};

} // namespace

PlProviderDescriptorV1 make_ethernet_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub) {
    auto* ctx = new EthernetProviderCtx{std::move(sim_hub), {}, 0};
    PlProviderDescriptorV1 d{};
    d.struct_size = sizeof(PlProviderDescriptorV1);
    d.abi_version = PL_EXTENSION_ABI_VERSION;
    d.provider_id = "io.github.mkduncan.peripherallink.ethernet";
    d.transport_kind = "ethernet";
    d.display_name = "Ethernet & IP (TCP/UDP IPv4+IPv6, Sim)";
    d.version = "0.16.0";
    d.uri_schemes = kEthSchemes;
    d.capabilities = kEthCaps;
    d.config_schema_json = kEthernetConfigSchema;
    d.supported_fidelity_mask = PL_FIDELITY_V1 | PL_FIDELITY_V2 | PL_FIDELITY_V3;
    d.provider_ctx = ctx;
    d.parse_uri = &eth_parse_uri;
    d.validate_config = &eth_validate_config;
    d.create_instance = &eth_create;
    d.destroy_instance = &eth_destroy;
    d.discover = &eth_discover;
    d.shutdown = &eth_shutdown;
    d.device_vtable = &kEthDevVt;
    d.stream_vtable = &kEthStrVt;
    d.datagram_vtable = &kEthDgVt;
    d.management_vtable = &kEthMgmtVt;
    return d;
}

} // namespace pl
