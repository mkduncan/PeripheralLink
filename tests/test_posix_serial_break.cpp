/* How long send_break holds the line, and what a port that refuses a speed is left with. A pseudo-terminal has no line
 * to hold and takes every speed, so this program puts its own ioctl in front of the system's: it writes down when the
 * break was switched on and off, and refuses a speed that the system has no name for. */
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"

#include <cerrno>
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
#if defined(__APPLE__)
  #include <IOKit/serial/ioss.h>
#endif

namespace {
using Clock = std::chrono::steady_clock;

struct BreakCall {
    bool on;
    int fd;
    Clock::time_point at;
};
std::vector<BreakCall> g_calls;
bool g_refuse_next_speed = false;
int g_fail = 0;

void check(bool ok, const std::string& what) {
    if (ok) return;
    std::cerr << "FAIL: " << what << "\n";
    ++g_fail;
}
} // namespace

#if defined(__linux__)
  #define PL_NOTHROW noexcept
constexpr unsigned long kSetSpeed = 0x402C542B; // TCSETS2
#else
  #define PL_NOTHROW
constexpr unsigned long kSetSpeed = IOSSIOSPEED;
#endif

extern "C" int ioctl(int fd, unsigned long request, ...) PL_NOTHROW {
    if (request == TIOCSBRK || request == TIOCCBRK) {
        g_calls.push_back({request == TIOCSBRK, fd, Clock::now()});
        return 0;
    }
    if (request == kSetSpeed && g_refuse_next_speed) {
        g_refuse_next_speed = false;
        errno = EINVAL;
        return -1;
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

    const auto set = [&](const char* json) { return management->query("set_line_settings", *pl::parse_json(json), pl::Deadline::from_ms(2000)); };
    check(set(R"({"baud_rate":115200})").has_value(), "115200 is set");
    g_refuse_next_speed = true;
    const auto refused = set(R"({"baud_rate":12345,"stop_bits":2,"flow_control":"xonxoff"})");
    check(!g_refuse_next_speed && !refused && refused.error().code == pl::ErrorCode::Unsupported, "the port refuses 12345");
    struct termios now{};
    check(::tcgetattr(device_end, &now) == 0 && ::cfgetospeed(&now) == B115200 && (now.c_cflag & CSTOPB) == 0 && (now.c_iflag & IXON) == 0,
          "a port that refuses a speed keeps its settings");
    const auto kept = set("{}");
    check(kept && kept->find("baud_rate")->as_int() == 115200 && kept->find("stop_bits")->as_int() == 1, "and says so");
    check(set(R"({"baud_rate":12345,"stop_bits":2})").has_value(), "12345 is set");
    for (const char* no_such : {R"({"stop_bits":1.5})", R"({"data_bits":7,"stop_bits":1.5})", R"({"data_bits":5,"stop_bits":2})"}) {
        const auto answer = set(no_such);
        check(!answer && answer.error().code == pl::ErrorCode::Unsupported, std::string(no_such) + " is refused");
    }
    check(set(R"({"data_bits":5,"stop_bits":1.5})").has_value(), "five data bits and one and a half stop bits are set");

    (void)(*device)->close();
    ::close(device_end);
    if (g_fail > 0) return 1;
    std::cout << "SERIAL_BREAK_OK\n";
    return 0;
}
