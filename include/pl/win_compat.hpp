#pragma once

/*
 * PeripheralLink Windows Legacy & Modern Compatibility Helpers.
 *
 * Eliminates static DLL import dependencies on Vista/Windows 7+ symbols so that
 * binaries built with modern or legacy toolsets (Windows XP SP3 / Vista / 7 SP1 /
 * Server Core / 8.1 / 10 / 11) never fail loader startup with STATUS_DLL_NOT_FOUND
 * or STATUS_ENTRYPOINT_NOT_FOUND:
 *   - Dynamic CancelIoEx -> fallback to CancelIo on pre-Vista (XP / Server 2003)
 *   - Winsock select() wrappers instead of Vista-only WSAPoll
 *   - Portable IPv4 dotted-quad parse/format instead of Vista-only inet_pton/inet_ntop
 */

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <windows.h>
#endif

namespace pl::win_compat {

inline bool parse_ipv4(std::string_view ip, uint32_t* out_net_order) noexcept {
    if (!out_net_order || ip.empty()) return false;
    uint32_t octets[4] = {};
    int idx = 0;
    size_t i = 0;
    while (idx < 4 && i < ip.size()) {
        if (ip[i] < '0' || ip[i] > '9') return false;
        uint32_t val = 0;
        int digits = 0;
        while (i < ip.size() && ip[i] >= '0' && ip[i] <= '9') {
            val = val * 10u + static_cast<uint32_t>(ip[i] - '0');
            if (val > 255u) return false;
            ++digits;
            ++i;
        }
        if (digits == 0) return false;
        octets[idx++] = val;
        if (idx < 4) {
            if (i >= ip.size() || ip[i] != '.') return false;
            ++i;
        }
    }
    if (idx != 4 || i != ip.size()) return false;
    uint8_t bytes[4] = {
        static_cast<uint8_t>(octets[0]),
        static_cast<uint8_t>(octets[1]),
        static_cast<uint8_t>(octets[2]),
        static_cast<uint8_t>(octets[3])
    };
    uint32_t net = 0;
    std::memcpy(&net, bytes, 4);
    *out_net_order = net;
    return true;
}

inline std::string format_ipv4(uint32_t net_order) {
    uint8_t b[4] = {};
    std::memcpy(b, &net_order, 4);
    char buf[24] = {};
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return std::string(buf);
}

#if defined(_WIN32)

inline BOOL cancel_io_ex(HANDLE h, LPOVERLAPPED ov) noexcept {
    using CancelIoExFn = BOOL(WINAPI*)(HANDLE, LPOVERLAPPED);
    static CancelIoExFn fn = []() -> CancelIoExFn {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (!k32) return nullptr;
        return reinterpret_cast<CancelIoExFn>(GetProcAddress(k32, "CancelIoEx"));
    }();
    if (fn) return fn(h, ov);
    return CancelIo(h);
}

inline int poll_socket_read(SOCKET s, int timeout_ms) noexcept {
    fd_set rfds{};
    rfds.fd_count = 1;
    rfds.fd_array[0] = s;
    struct timeval tv{};
    int clamped = timeout_ms < 0 ? 0 : timeout_ms;
    tv.tv_sec = clamped / 1000;
    tv.tv_usec = (clamped % 1000) * 1000;
    return ::select(0, &rfds, nullptr, nullptr, &tv);
}

inline int poll_socket_write(SOCKET s, int timeout_ms) noexcept {
    fd_set wfds{};
    wfds.fd_count = 1;
    wfds.fd_array[0] = s;
    struct timeval tv{};
    int clamped = timeout_ms < 0 ? 0 : timeout_ms;
    tv.tv_sec = clamped / 1000;
    tv.tv_usec = (clamped % 1000) * 1000;
    return ::select(0, nullptr, &wfds, nullptr, &tv);
}

inline int poll_socket_connect(SOCKET s, int timeout_ms) noexcept {
    fd_set wfds{};
    fd_set efds{};
    wfds.fd_count = 1;
    wfds.fd_array[0] = s;
    efds.fd_count = 1;
    efds.fd_array[0] = s;
    struct timeval tv{};
    int clamped = timeout_ms < 0 ? 0 : timeout_ms;
    tv.tv_sec = clamped / 1000;
    tv.tv_usec = (clamped % 1000) * 1000;
    return ::select(0, nullptr, &wfds, &efds, &tv);
}

#endif /* _WIN32 */

} // namespace pl::win_compat
