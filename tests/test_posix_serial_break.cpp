/* How long send_break holds the line. A pseudo-terminal has no line to hold, so this program puts its own
 * ioctl in front of the system's and writes down when the break was switched on and off. */
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"

#include <chrono>
#include <cstdarg>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

namespace {
using Clock = std::chrono::steady_clock;

struct BreakCall {
    bool on;
    int fd;
    Clock::time_point at;
};
std::vector<BreakCall> g_calls;
int g_fail = 0;

void check(bool ok, const std::string& what) {
    if (ok) return;
    std::cerr << "FAIL: " << what << "\n";
    ++g_fail;
}
} // namespace

#if defined(__linux__)
  #define PL_NOTHROW noexcept
#else
  #define PL_NOTHROW
#endif

extern "C" int ioctl(int fd, unsigned long request, ...) PL_NOTHROW {
    if (request == TIOCSBRK || request == TIOCCBRK) {
        g_calls.push_back({request == TIOCSBRK, fd, Clock::now()});
        return 0;
    }
    using Ioctl = int (*)(int, unsigned long, ...);
    static const auto system_ioctl = reinterpret_cast<Ioctl>(dlsym(RTLD_NEXT, "ioctl"));
    va_list args;
    va_start(args, request);
    void* argument = va_arg(args, void*);
    va_end(args);
    return system_ioctl(fd, request, argument);
}

int main() {
    const int device_end = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (device_end < 0 || ::grantpt(device_end) != 0 || ::unlockpt(device_end) != 0) {
        std::cerr << "FAIL: no pseudo-terminal\n";
        return 1;
    }
    const std::string path = ::ptsname(device_end);

    pl::DiagnosticsBus diag;
    pl::ProviderRegistry registry(diag);
    check(registry.register_provider(pl::make_serial_provider_descriptor(pl::SimulationHub::create_default())).has_value(), "register the serial provider");
    auto device = registry.create_from_uri("serial:" + path + "@9600,8N1,none");
    if (!device || !(*device)->open(pl::Deadline::from_ms(2000))) {
        std::cerr << "FAIL: cannot open " << path << "\n";
        return 1;
    }
    auto* management = (*device)->as_management();
    const auto send_break = [&](int64_t ms) {
        g_calls.clear();
        pl::JsonValue args = pl::JsonValue::object();
        args["duration_ms"] = ms;
        return management->query("send_break", args, pl::Deadline::from_ms(10000));
    };

    for (const int64_t asked : {20, 700}) {
        const auto answer = send_break(asked);
        check(answer.has_value() && answer->find("duration_ms")->as_int() == asked, "send_break reports " + std::to_string(asked) + " ms");
        check(g_calls.size() == 2 && g_calls[0].on && !g_calls[1].on && g_calls[0].fd == g_calls[1].fd, "the break is switched on and off again");
        if (g_calls.size() != 2) continue;
        const auto held = std::chrono::duration_cast<std::chrono::milliseconds>(g_calls[1].at - g_calls[0].at).count();
        std::cout << "SERIAL_BREAK asked_ms=" << asked << " held_ms=" << held << "\n";
        check(held >= asked && held < asked + 2000, "the break is held for the time asked for");
    }
    for (const int64_t wrong : {0, -1, 5001}) {
        const auto answer = send_break(wrong);
        check(!answer && answer.error().code == pl::ErrorCode::InvalidArg && g_calls.empty(), std::to_string(wrong) + " ms is refused");
    }
    (void)(*device)->close();
    ::close(device_end);
    if (g_fail > 0) return 1;
    std::cout << "SERIAL_BREAK_OK\n";
    return 0;
}
