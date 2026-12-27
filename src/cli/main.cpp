#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "pl/win_compat.hpp"
#include <windows.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>
#include "pl/win_compat.hpp"
#endif

#include "pl/c_api.h"
#include "pl/conformance_kit.hpp"
#include "pl/connection_policy.hpp"
#include "pl/diagnostics.hpp"
#include "pl/json.hpp"
#include "pl/profile.hpp"
#include "pl/protocols.hpp"
#include "pl/providers.hpp"
#include "pl/recorder.hpp"
#include "pl/reference_printer.hpp"
#include "pl/registry.hpp"
#include "pl/scenario_runner.hpp"
#include "pl/session.hpp"
#include "pl/simulator.hpp"
#include "pl/tcp_server.hpp"

#include "net.hpp"
#include "proxy.hpp"

/*
 * PeripheralLink CLI (`pl-cli`).
 * Exit codes:
 *   0 = OK
 *   1 = General / runtime / I/O error (including command and UDP reply timeouts)
 *   2 = Usage / argument / schema error (including UDP send_to non-peer refusal without accept_any_peer)
 *   3 = Verification / conformance failure
 *   4 = Unsupported / blocked on host
 */

namespace {

struct CliOptions {
    bool json_output{false};
    std::string profile_id{"pl-ref-lp1"};
    std::string profile_file;
    std::string plugin_path;
    std::string commands_file;
    std::string peer;
    std::string fault_state_path;
    std::string virtual_state_path;
    std::string fault_file_path;
    std::vector<std::string> serve_faults;
    std::string target_device{"*"};
    std::string target_transport{"*"};
    std::string rule_id;
    bool has_target_device{false};
    bool has_target_transport{false};
    uint32_t probability_ppm{1000000};
    bool has_probability_ppm{false};
    uint32_t delay_ms{0};
    bool has_delay_ms{false};
    uint32_t limit_bytes{0};
    bool has_limit_bytes{false};
    uint32_t max_activations{0};
    bool has_max_activations{false};
    std::string uri_opt;
    std::string command_opt;
    std::string action_opt;
    std::string action_arg_opt;
    std::string name_opt;
    std::string serial_opt;
    std::string firmware_opt;
    std::vector<std::pair<std::string, std::string>> set_vars;
    bool paper_out_opt{false};
    bool cover_open_opt{false};
    std::string device_opt;
    uint32_t count_opt{1};
    bool has_count{false};
    uint32_t idle_timeout_ms{0};
    bool has_idle_timeout_ms{false};
    std::string out_jsonl_path;
    std::string batch_hex_path;
    bool no_reply{false};
    uint32_t pace_us{0};
    uint32_t timeout_ms{2000};
    bool has_timeout{false};
    std::string serve_tcp_addr;
    std::string serve_udp_addr;
    bool serve_pty{false};
    bool loop{false};
    bool until_stdin_ends{false};
    bool proxy{false};
    bool keep_credentials{false};
    bool has_probe{false};
    std::string probe_cidr;
    uint16_t probe_port{9100};
    uint32_t probe_max_hosts{32};
    uint32_t probe_timeout_ms{50};
    bool parse_error{false};
    std::string parse_error_msg;
    std::vector<std::string> positional;
};

static bool has_ctrl_chars(std::string_view s) {
    for (unsigned char c : s) {
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    return false;
}

static std::string get_env_var(const char* name) {
    if (!name || !*name) return {};
#if defined(_WIN32)
    char* buf = nullptr;
    size_t len = 0;
    if (_dupenv_s(&buf, &len, name) != 0 || !buf) return {};
    std::string out(buf);
    std::free(buf);
    return out;
#else
    const char* val = std::getenv(name);
    return val ? std::string(val) : std::string{};
#endif
}

static bool parse_u32_strict(const char* s, uint32_t& out) {
    if (!s || !*s) return false;
    char* endp = nullptr;
    unsigned long long val = std::strtoull(s, &endp, 10);
    if (!endp || *endp != '\0' || val > 0xFFFFFFFFull) return false;
    out = static_cast<uint32_t>(val);
    return true;
}

CliOptions parse_args(int argc, char** argv) {
    CliOptions opt;
    for (int i = 1; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "--json") { opt.json_output = true; }
        else if (a == "--profile") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --profile"; break; }
            opt.profile_id = argv[++i];
        } else if (a == "--profile-file") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --profile-file"; break; }
            opt.profile_file = argv[++i];
        } else if (a == "--plugin") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --plugin"; break; }
            opt.plugin_path = argv[++i];
        } else if (a == "--commands") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --commands"; break; }
            opt.commands_file = argv[++i];
        } else if (a == "--peer") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --peer"; break; }
            opt.peer = argv[++i];
        } else if (a == "--fault-state") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --fault-state"; break; }
            opt.fault_state_path = argv[++i];
        } else if (a == "--virtual-state") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --virtual-state"; break; }
            opt.virtual_state_path = argv[++i];
        } else if (a == "--fault") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --fault"; break; }
            opt.serve_faults.emplace_back(argv[++i]);
        } else if (a == "--fault-file") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --fault-file"; break; }
            opt.fault_file_path = argv[++i];
        } else if (a == "--target-device") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --target-device"; break; }
            opt.target_device = argv[++i];
            opt.has_target_device = true;
        } else if (a == "--target-transport") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --target-transport"; break; }
            opt.target_transport = argv[++i];
            opt.has_target_transport = true;
        } else if (a == "--rule-id") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --rule-id"; break; }
            opt.rule_id = argv[++i];
        } else if (a == "--probability-ppm") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.probability_ppm) || opt.probability_ppm > 1000000u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --probability-ppm (expected 0..1000000)"; break;
            }
            opt.has_probability_ppm = true;
        } else if (a == "--delay-ms") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.delay_ms) || opt.delay_ms > 30000u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --delay-ms (expected 0..30000)"; break;
            }
            opt.has_delay_ms = true;
        } else if (a == "--limit-bytes") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.limit_bytes) || opt.limit_bytes > 65536u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --limit-bytes (expected 0..65536)"; break;
            }
            opt.has_limit_bytes = true;
        } else if (a == "--max-activations") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.max_activations) || opt.max_activations > 1000000u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --max-activations (expected 0..1000000)"; break;
            }
            opt.has_max_activations = true;
        } else if (a == "--uri") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --uri"; break; }
            opt.uri_opt = argv[++i];
        } else if (a == "--command") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --command"; break; }
            opt.command_opt = argv[++i];
        } else if (a == "--action") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --action"; break; }
            opt.action_opt = argv[++i];
        } else if (a == "--action-arg") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --action-arg"; break; }
            opt.action_arg_opt = argv[++i];
        } else if (a == "--name") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --name"; break; }
            opt.name_opt = argv[++i];
        } else if (a == "--serial") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --serial"; break; }
            opt.serial_opt = argv[++i];
            if (opt.serial_opt.empty() || opt.serial_opt.size() > 64 || has_ctrl_chars(opt.serial_opt)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --serial (expected 1..64 printable chars)"; break;
            }
        } else if (a == "--firmware") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --firmware"; break; }
            opt.firmware_opt = argv[++i];
            if (opt.firmware_opt.empty() || opt.firmware_opt.size() > 64 || has_ctrl_chars(opt.firmware_opt)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --firmware (expected 1..64 printable chars)"; break;
            }
        } else if (a == "--set") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --set (expected key=value)"; break; }
            std::string_view kv(argv[++i]);
            auto eq = kv.find('=');
            if (eq == std::string_view::npos || eq == 0 || eq > 64 || (kv.size() - eq - 1) > 256 || has_ctrl_chars(kv)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --set (expected key=value, key<=64, value<=256)"; break;
            }
            opt.set_vars.emplace_back(std::string(kv.substr(0, eq)), std::string(kv.substr(eq + 1)));
        } else if (a == "--paper-out") {
            opt.paper_out_opt = true;
        } else if (a == "--cover-open") {
            opt.cover_open_opt = true;
        } else if (a == "--device") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --device"; break; }
            opt.device_opt = argv[++i];
            if (opt.device_opt.empty()) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid empty argument for --device"; break;
            }
        } else if (a == "--count") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.count_opt) || opt.count_opt == 0 || opt.count_opt > 100000u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --count (expected 1..100000)"; break;
            }
            opt.has_count = true;
        } else if (a == "--idle-timeout-ms") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.idle_timeout_ms) || opt.idle_timeout_ms == 0 || opt.idle_timeout_ms > 600000u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --idle-timeout-ms (expected 1..600000)"; break;
            }
            opt.has_idle_timeout_ms = true;
        } else if (a == "--out-jsonl") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --out-jsonl"; break; }
            opt.out_jsonl_path = argv[++i];
        } else if (a == "--batch-hex") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --batch-hex"; break; }
            opt.batch_hex_path = argv[++i];
        } else if (a == "--no-reply") {
            opt.no_reply = true;
        } else if (a == "--pace-us") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.pace_us) || opt.pace_us > 1000000u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --pace-us (expected 0..1000000)"; break;
            }
        } else if (a == "--timeout") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.timeout_ms)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --timeout"; break;
            }
            opt.has_timeout = true;
        } else if (a == "--tcp") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing host:port argument for --tcp"; break; }
            opt.serve_tcp_addr = argv[++i];
        } else if (a == "--udp") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing host:port argument for --udp"; break; }
            opt.serve_udp_addr = argv[++i];
        } else if (a == "--pty") {
            opt.serve_pty = true;
        } else if (a == "--loop") {
            opt.loop = true;
        } else if (a == "--until-stdin-ends") {
            opt.until_stdin_ends = true;
        } else if (a == "--proxy") {
            opt.proxy = true;
        } else if (a == "--keep-credentials") {
            opt.keep_credentials = true;
        } else if (a == "--probe") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing CIDR argument for --probe"; break; }
            opt.has_probe = true;
            opt.probe_cidr = argv[++i];
        } else if (a == "--probe-port") {
            uint32_t p = 0;
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], p) || p == 0 || p > 65535u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid argument for --probe-port (expected 1..65535)"; break;
            }
            opt.probe_port = static_cast<uint16_t>(p);
        } else if (a == "--probe-max-hosts") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.probe_max_hosts)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --probe-max-hosts"; break;
            }
        } else if (a == "--probe-timeout") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.probe_timeout_ms)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --probe-timeout"; break;
            }
        } else { opt.positional.emplace_back(a); }
    }
    return opt;
}

void print_result(const pl::JsonValue& j, bool json_mode, std::string_view human_summary) {
    if (json_mode) {
        std::cout << j.dump(2) << "\n";
    } else {
        std::cout << human_summary << "\n";
    }
}

void print_usage() {
    std::cout << "PeripheralLink CLI v" << pl_sdk_version() << "\n"
              << "Usage: pl-cli [--json] [--profile <id>] [--profile-file <path>] [--plugin <lib>] [--timeout <ms>] <command> [args...]\n\n"
              << "Commands:\n"
              << "  list                         List registered transport providers & schemas\n"
              << "  discover [--probe <cidr>]    Discover physical & virtual devices (optional bounded active TCP probe: loopback/RFC5737/RFC1918, /24../32, <=254 hosts)\n"
              << "    [--probe-port <p>] [--probe-max-hosts <n>] [--probe-timeout <ms>]\n"
              << "  inspect <uri|name|provider>  Inspect provider schema, named virtual device, or device descriptor\n"
              << "  connect <uri|name>           Connect to target URI or named virtual device and report capabilities\n"
              << "  send <uri|name> <command>    Send a PLDL/line command or UDP datagram ([--peer <host:port>] [--no-reply] [--batch-hex <file> --pace-us <us>])\n"
              << "                               and wait for the reply. If none comes within --timeout (2000 ms), the exit code is 1.\n"
              << "                               --no-reply ends after 0.2 s: use it for a command that the device does not answer\n"
              << "  receive <uri|name>           Read pending bytes from target stream or datagrams ([--count <n>] [--idle-timeout-ms <ms>] [--out-jsonl <file>])\n"
              << "  monitor <uri|name> [ms]      Monitor unsolicited status lines\n"
              << "  download <uri|name> <file>   Paced 1 KB chunked binary download\n"
              << "  provision <uri|name> <act>   BLE/Wi-Fi provisioning (status|scan|set|forget|associate <ssid>|disassociate|wifi-status)\n"
              << "  simulate [port] [ms] [ip]    Run Reference Label Printer loopback/test-subnet TCP server\n"
              << "  virtual <list|create|remove> Manage named virtual devices ([--name <n>] [--serial <sn>] [--firmware <v>] [--set <k=v>] [--paper-out] [--cover-open] [--virtual-state <path>])\n"
              << "  fault <list|schema|inject|clear> Inject, list, inspect schema, or clear deterministic faults ([--device <name>] [--fault-state <path>])\n"
              << "  scenario run                 Execute multi-interface reference scenario\n"
              << "  record <file> [uri|name]     Record a session (--commands <file> for user commands) with SHA-256 footer\n"
              << "        <file> <uri|name> --proxy (--tcp <host:port> | --udp <host:port> | --pty)\n"
              << "                               Record another program's traffic with the device: the program opens this port in its\n"
              << "                               place. Ends when one side closes, on Ctrl+C, or after [--idle-timeout-ms <ms>];\n"
              << "                               credentials are redacted unless [--keep-credentials]. After the program has left, it\n"
              << "                               ends when the device has been silent for --timeout (2000 ms); Ctrl+C ends it sooner and\n"
              << "                               keeps what came until then. After the device has left, the program has that time to\n"
              << "                               take the rest. A device that is not a tcp: one, such as a serial or USB device, ends it\n"
              << "                               with an error when it takes nothing for --timeout; give a longer one if it can pause.\n"
              << "                               What the device says before the program is there waits in the system's buffers (a few\n"
              << "                               KB on a serial port).\n"
              << "                               The device is not told that the program has only finished sending (a TCP half-close)\n"
              << "                               --pty opens a raw terminal without echo. macOS resets it whenever a program opens it,\n"
              << "                               and pl-cli makes it raw again within milliseconds if the program sets no mode;\n"
              << "                               what such a program sends before that has CR LF in place of LF\n"
              << "  replay <file> [uri|name]     Verify SHA-256 footer and replay a recorded session byte for byte\n"
              << "  serve <file> --tcp|--udp <h:p>|--pty  Serve a verified recording over loopback/RFC5737 TCP/UDP or POSIX PTY (NDJSON lines under --json)\n"
              << "                               The PTY is raw as with record --proxy\n"
              << "        [--loop [--count <n>]] Answer one client after another, each from the start of the recording,\n"
              << "                               until Ctrl+C or for <n> clients; --timeout then limits each wait for more of a\n"
              << "                               request, or for the client to take more of a reply, not the whole session.\n"
              << "                               What the system has buffered counts as taken: if a client reads a large\n"
              << "                               reply slowly, --timeout has to be longer than the reading takes\n"
              << "        [--until-stdin-ends]   With --loop: also end when the standard input does, so that a test which holds\n"
              << "                               the other end of a pipe leaves no device behind, even if it is killed\n"
              << "        [--fault <name>]...    Show the client faults in the replies: accept_never_reply, byte_corruption,\n"
              << "                               delayed_completion, malformed_frame, truncated_reply; over TCP and PTY also\n"
              << "                               partial_read and surprise_removal, over UDP packet_loss (tune them with\n"
              << "                               --delay-ms, --limit-bytes, --max-activations, --probability-ppm)\n"
              << "  benchmark [iters]            Run reproducible request/response latency benchmark\n"
              << "  verify [uri] [bad_uri]       Run Provider Conformance Kit across registered & plugin providers\n"
              << "  doctor                       Check host capabilities, profiles, and diagnostics\n\n"
              << "Exit codes:\n"
              << "  0  OK\n"
              << "  1  General / runtime / I/O error (including command and UDP reply timeouts)\n"
              << "  2  Usage / argument / schema error (including UDP send_to non-peer refusal without accept_any_peer)\n"
              << "  3  Verification / conformance failure\n"
              << "  4  Unsupported / blocked on host\n";
}

void register_all_builtin_providers(pl::ProviderRegistry& reg,
                                    const std::shared_ptr<pl::SimulationHub>& hub) {
#ifdef PL_ENABLE_SERIAL
    (void)reg.register_provider(pl::make_serial_provider_descriptor(hub));
#endif
#ifdef PL_ENABLE_ETHERNET
    (void)reg.register_provider(pl::make_ethernet_provider_descriptor(hub));
#endif
#ifdef PL_ENABLE_USB
    (void)reg.register_provider(pl::make_usb_provider_descriptor(hub));
#endif
#ifdef PL_ENABLE_PARALLEL
    (void)reg.register_provider(pl::make_parallel_provider_descriptor(hub));
#endif
#ifdef PL_ENABLE_BLUETOOTH
    (void)reg.register_provider(pl::make_bluetooth_provider_descriptor(hub));
#endif
#ifdef PL_ENABLE_WIFI
    (void)reg.register_provider(pl::make_wifi_provider_descriptor(hub));
#endif
}

std::string bytes_to_hex_cli(const std::vector<uint8_t>& b) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t x : b) {
        out.push_back(kHex[x >> 4]);
        out.push_back(kHex[x & 0x0Fu]);
    }
    return out;
}

static bool hex_to_bytes_cli(std::string_view hex, std::vector<uint8_t>& out) {
    out.clear();
    if ((hex.size() % 2u) != 0u) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    out.reserve(hex.size() / 2u);
    for (size_t i = 0; i < hex.size(); i += 2u) {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1u]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

static void append_u32_be(std::vector<uint8_t>& dst, uint32_t v) {
    dst.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    dst.push_back(static_cast<uint8_t>(v & 0xFFu));
}

/* Tells without waiting whether the device has sent more. A provider that cannot tell says no. */
static bool more_has_come(const pl::IStream* stream) {
    const auto waiting = stream ? stream->available_bytes() : pl::Result<size_t>{0};
    return waiting && *waiting > 0;
}

/*
 * Reads until the device is silent, after a line end for half as long: a reply can have several lines. A known
 * reply is read to its end as long as what comes is its beginning; the time then counts from the last bytes, because a
 * long reply over a slow line takes longer than that. Where the next reply can be early, `beyond` holds what has come of
 * it: it is read first, and what goes beyond the known reply is kept there.
 */
std::vector<uint8_t> read_reply_bytes(pl::IStream* stream, uint32_t timeout_ms, const std::vector<uint8_t>* known = nullptr,
                                      std::vector<uint8_t>* beyond = nullptr) {
    std::vector<uint8_t> out;
    if (beyond) out.swap(*beyond);
    const auto limit = std::chrono::milliseconds(timeout_ms == 0 ? 1000u : timeout_ms);
    auto end = std::chrono::steady_clock::now() + limit;
    bool as_known = known != nullptr;
    size_t compared = 0;
    const auto known_is_complete = [&]() {
        const size_t common = std::min(out.size(), known->size());
        as_known = as_known && (beyond || out.size() <= known->size()) &&
                   std::equal(out.begin() + static_cast<ptrdiff_t>(compared), out.begin() + static_cast<ptrdiff_t>(common),
                              known->begin() + static_cast<ptrdiff_t>(compared));
        compared = common;
        if (!as_known || out.size() < known->size()) return false;
        if (beyond) beyond->assign(out.begin() + static_cast<ptrdiff_t>(common), out.end());
        out.resize(common);
        return true;
    };
    if (!out.empty() && known_is_complete()) return out;
    uint8_t chunk[512];
    uint32_t pause_ms = 100;
    while (std::chrono::steady_clock::now() < end) {
        std::span<std::byte> rx_span(reinterpret_cast<std::byte*>(chunk), sizeof(chunk));
        auto rr = stream->read(rx_span, pl::Deadline::from_ms(pause_ms));
        if (!rr) {
            if (rr.error().code == pl::ErrorCode::Timeout && (out.empty() || (as_known && out.size() < known->size()))) continue;
            break;
        }
        if (*rr == 0) continue;
        out.insert(out.end(), chunk, chunk + *rr);
        if (as_known && known_is_complete()) break;
        if (as_known) {
            end = std::chrono::steady_clock::now() + limit;
            continue;
        }
        pause_ms = out.back() == static_cast<uint8_t>('\n') ? 50 : 100;
    }
    return out;
}

/*
 * Prints lines from a thread of its own. A test that starts `serve --loop` and does not read what it prints fills
 * the pipe between them after a few clients; the device must go on answering all the same.
 */
class LinePrinter {
public:
    ~LinePrinter() {
        {
            std::lock_guard lk(mu_);
            done_ = true;
        }
        changed_.notify_all();
        if (thread_.joinable()) thread_.join();
    }

    /* Waits until all is printed. False if nobody has read for two seconds: the thread then hangs in its write. */
    [[nodiscard]] bool finish() {
        std::unique_lock lk(mu_);
        while (printed_ < accepted_) {
            const size_t before = printed_;
            if (!changed_.wait_for(lk, std::chrono::seconds(2), [&] { return printed_ != before; })) return false;
        }
        return true;
    }

    /* While nobody reads, the results of clients are kept up to a limit; after that they are only counted. */
    void print(std::string line, bool may_drop) {
        {
            std::lock_guard lk(mu_);
            if (may_drop && waiting_bytes_ + line.size() > kMaxWaitingBytes) {
                ++dropped_;
                return;
            }
            waiting_bytes_ += line.size();
            lines_.push_back(std::move(line));
            ++accepted_;
        }
        changed_.notify_all();
        if (!thread_.joinable()) thread_ = std::thread([this] { run(); });
    }

    [[nodiscard]] size_t dropped() {
        std::lock_guard lk(mu_);
        return dropped_;
    }

private:
    static constexpr size_t kMaxWaitingBytes = 1024u * 1024u;

    void run() {
        std::unique_lock lk(mu_);
        while (true) {
            changed_.wait(lk, [this] { return done_ || !lines_.empty(); });
            if (lines_.empty()) return;
            const std::string line = std::move(lines_.front());
            lines_.pop_front();
            lk.unlock();
            std::cout << line << "\n" << std::flush;
            lk.lock();
            waiting_bytes_ -= line.size();
            ++printed_;
            changed_.notify_all();
        }
    }

    std::mutex mu_;
    std::condition_variable changed_;
    std::deque<std::string> lines_;
    size_t waiting_bytes_{0};
    size_t dropped_{0};
    size_t accepted_{0};
    size_t printed_{0};
    bool done_{false};
    std::thread thread_;
};

/* A request and all that the device sent before the next one. */
struct RecordedExchange {
    std::vector<uint8_t> request; // empty if the device spoke first
    std::vector<std::vector<uint8_t>> replies; // one for each datagram; a stream has one at most
    uint64_t last_seq{0}; // of its last entry
    bool several_requests{false}; // over a stream: the request has several entries, or several lines
};

static bool has_several_lines(const std::vector<uint8_t>& data) {
    const auto ends_line = [](uint8_t b) { return b == '\r' || b == '\n'; };
    const auto end = std::find_if(data.begin(), data.end(), ends_line);
    return std::find_if_not(end, data.end(), ends_line) != data.end();
}

/* Over a stream, pieces that follow each other in the same direction belong together. */
static bool group_exchanges(const std::vector<pl::RecordedEntry>& entries, bool datagrams, std::vector<RecordedExchange>& out, std::string& error) {
    for (const auto& e : entries) {
        const bool request = e.direction == pl::RecordDirection::Tx;
        if (!request && e.direction != pl::RecordDirection::Rx) {
            error = "Recording holds an entry that is neither a request nor a reply (seq " + std::to_string(e.seq) + ")";
            return false;
        }
        if (out.empty() || (request && (datagrams || !out.back().replies.empty()))) {
            if (!request && datagrams) {
                error = "The recording begins with data from the device; over UDP the client has to speak first";
                return false;
            }
            out.emplace_back();
        }
        RecordedExchange& ex = out.back();
        ex.last_seq = e.seq;
        if (request) {
            ex.several_requests = !datagrams && (!ex.request.empty() || has_several_lines(e.payload));
            ex.request.insert(ex.request.end(), e.payload.begin(), e.payload.end());
        } else if (datagrams || ex.replies.empty()) {
            ex.replies.push_back(e.payload);
        } else {
            ex.replies.front().insert(ex.replies.front().end(), e.payload.begin(), e.payload.end());
        }
    }
    if (out.empty()) error = "Recording is empty";
    return !out.empty();
}

/* Where `serve` and `record --proxy` wait for a client: a loopback or RFC 5737 address only. */
struct BindAddress {
    std::string host;
    uint32_t net_ip{0};
    uint16_t port{0};
};

static bool parse_bind_address(const std::string& flag, const std::string& text, BindAddress& out, std::string& error) {
    const auto colon = text.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= text.size()) {
        error = "Invalid " + flag + " address (expected IPv4 <host:port>)";
        return false;
    }
    out.host = text.substr(0, colon);
    uint32_t port = 0;
    if (!parse_u32_strict(text.substr(colon + 1).c_str(), port) || port > 65535u) {
        error = "Invalid " + flag + " port (expected 0..65535)";
        return false;
    }
    out.port = static_cast<uint16_t>(port);
    if (!pl::win_compat::parse_ipv4(out.host, &out.net_ip)) {
        error = "Invalid " + flag + " IPv4 host (expected dotted-quad loopback or RFC 5737)";
        return false;
    }
    uint8_t ip[4] = {};
    std::memcpy(ip, &out.net_ip, 4);
    const bool loopback = ip[0] == 127u;
    const bool rfc5737 = (ip[0] == 192u && ip[1] == 0u && ip[2] == 2u) ||
                         (ip[0] == 198u && ip[1] == 51u && ip[2] == 100u) ||
                         (ip[0] == 203u && ip[1] == 0u && ip[2] == 113u);
    if (!loopback && !rfc5737) {
        error = "Refusing to bind non-loopback, non-RFC5737 address: " + out.host;
        return false;
    }
    return true;
}

struct ScenarioSpec {
    const char* name;
    pl::FaultKind kind;
    const char* category;
    const char* default_transport;
    const char* default_uri;
    const char* effect_type;
    const char* expected_error_code;
    const char* description;
};

static const ScenarioSpec kScenarios[] = {
    {"device_absent",              pl::FaultKind::DeviceAbsent,           "lifecycle",       "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "NOT_FOUND",         "Device fails open with NOT_FOUND."},
    {"surprise_removal",           pl::FaultKind::SurpriseRemoval,        "lifecycle",       "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "DEVICE_REMOVED",    "Device disconnects mid-write with DEVICE_REMOVED."},
    {"port_held_by_other_process", pl::FaultKind::PortHeldByOtherProcess, "lifecycle",       "serial",    "sim-serial:COM1",             "error",          "BUSY",              "Serial port open fails with BUSY."},
    {"permission_denied",          pl::FaultKind::PermissionDenied,       "lifecycle",       "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "PERMISSION_DENIED", "Device open fails with PERMISSION_DENIED."},
    {"partial_read",               pl::FaultKind::PartialRead,            "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "chunked_io",     "",                  "Caps each virtual stream read to limit_bytes."},
    {"partial_write",              pl::FaultKind::PartialWrite,           "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "chunked_io",     "",                  "Caps each virtual stream write to limit_bytes."},
    {"timeout",                    pl::FaultKind::Timeout,                "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "TIMEOUT",           "Write fails immediately with TIMEOUT."},
    {"delayed_completion",         pl::FaultKind::DelayedCompletion,      "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "delayed_reply",  "",                  "Delays write completion by delay_ms."},
    {"usb_stall",                  pl::FaultKind::UsbStall,               "transfer",        "usb",       "sim-usb:usbprint:ref-lp1",    "error",          "STALLED",           "Stalls virtual USB bulk OUT endpoint."},
    {"byte_corruption",            pl::FaultKind::ByteCorruption,         "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "modified_reply", "",                  "Flips bit 0 of the first non-EOL reply byte."},
    {"truncated_reply",            pl::FaultKind::TruncatedReply,         "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "modified_reply", "",                  "Truncates reply body to limit_bytes."},
    {"accept_never_reply",         pl::FaultKind::AcceptNeverReply,       "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "no_reply",       "",                  "Accepts command write but suppresses reply."},
    {"malformed_frame",            pl::FaultKind::MalformedFrame,         "transfer",        "tcp",       "sim-tcp:192.0.2.10:9100",     "modified_reply", "",                  "Replaces reply with MALFORMED_FRAME:BAD_CRC."},
    {"floating_cts_deadlock",      pl::FaultKind::FloatingCtsDeadlock,    "serial_parallel", "serial",    "sim-serial:COM1",             "error",          "FLOW_DEADLOCK",     "Deasserts CTS and fails with FLOW_DEADLOCK."},
    {"parallel_stuck_busy",        pl::FaultKind::ParallelStuckBusy,      "serial_parallel", "parallel",  "sim-parallel:LPT1",           "error",          "BUSY",              "Forward-only parallel sink fails with BUSY."},
    {"packet_loss",                pl::FaultKind::PacketLoss,             "network",         "tcp",       "sim-tcp:192.0.2.10:9100",     "delayed_reply",  "",                  "TCP retransmit delay without losing bytes."},
    {"connection_refused",         pl::FaultKind::ConnectionRefused,      "network",         "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "DISCONNECTED",      "Virtual TCP open fails with DISCONNECTED."},
    {"single_connection_busy",     pl::FaultKind::SingleConnectionBusy,   "network",         "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "BUSY",              "Virtual TCP open fails with BUSY."},
    {"address_changed",            pl::FaultKind::AddressChanged,         "network",         "tcp",       "sim-tcp:192.0.2.10:9100",     "error",          "DISCONNECTED",      "Closes virtual TCP connection with DISCONNECTED."},
    {"pairing_rejected",           pl::FaultKind::PairingRejected,        "bluetooth_wifi",  "bluetooth", "sim-ble:02:50:4C:00:00:01",   "error",          "SECURITY",          "Bluetooth open fails with SECURITY."},
    {"stale_bond",                 pl::FaultKind::StaleBond,              "bluetooth_wifi",  "bluetooth", "sim-ble:02:50:4C:00:00:01",   "error",          "SECURITY",          "Bluetooth operations fail with SECURITY (stale bond)."},
    {"wifi_assoc_failed",          pl::FaultKind::WifiAssocFailed,        "bluetooth_wifi",  "wifi",      "sim-wifi:wlan0",              "error",          "SECURITY",          "Wi-Fi associate fails with SECURITY."},
    {"provisioning_timeout",       pl::FaultKind::ProvisioningTimeout,    "bluetooth_wifi",  "bluetooth", "sim-ble:02:50:4C:00:00:01",   "error",          "TIMEOUT",           "BLE provisioning query fails with TIMEOUT."}
};

static const ScenarioSpec* find_scenario_by_name(std::string_view name) {
    for (const auto& s : kScenarios) {
        if (name == s.name) return &s;
    }
    return nullptr;
}

static const ScenarioSpec* find_scenario_by_kind(pl::FaultKind kind) {
    for (const auto& s : kScenarios) {
        if (s.kind == kind) return &s;
    }
    return nullptr;
}

static bool is_allowed_fault_transport(std::string_view t) {
    return t == "*" || t == "tcp" || t == "serial" || t == "usb" ||
           t == "parallel" || t == "bluetooth" || t == "wifi";
}

static bool is_virtual_uri(std::string_view uri) {
    std::string lower;
    lower.reserve(std::min<size_t>(uri.size(), 24));
    for (size_t i = 0; i < uri.size() && i < 24; ++i) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(uri[i]))));
    }
    static const char* const kPrefixes[] = {
        "sim-tcp:", "sim-udp:", "sim-serial:", "sim-usb:",
        "sim-parallel:", "sim-ble:", "sim-bt:", "sim-wifi:",
        "printqueue:sim:"
    };
    for (const char* p : kPrefixes) {
        if (lower.starts_with(p)) return true;
    }
    return false;
}

static const char* termination_name(pl::ReplyTermination t) {
    switch (t) {
        case pl::ReplyTermination::IdleGap: return "idle_gap";
        case pl::ReplyTermination::HardCap: return "hard_cap";
        case pl::ReplyTermination::NoReply: return "no_reply";
    }
    return "unknown";
}

/*
 * Sends a command as DeviceSession does, and does not wait for a reply.
 * What the device says in the next 200 ms is read and dropped: a TCP connection that is closed with unread data in it, or
 * while the other side is still sending, is reset, and the command can be lost with it. A server for serial ports, for
 * example, is then still answering the settings of the port.
 */
static pl::Result<size_t> send_without_reply(pl::IStream& stream, std::string_view command, pl::LineEnding ending, pl::Deadline deadline) {
    if (auto valid = pl::DeviceSession::validate_interpolated_field(command); !valid) return std::unexpected(valid.error());
    std::string framed(command);
    framed += pl::line_ending_bytes(ending);
    const auto bytes = std::as_bytes(std::span(framed));
    size_t sent = 0;
    while (sent < bytes.size()) {
        auto w = stream.write(bytes.subspan(sent), deadline);
        if (w && *w > 0) {
            sent += *w;
            continue;
        }
        auto error = w ? pl::Error::make(pl::ErrorCode::Timeout, "Zero bytes written before deadline", "cli", "send") : w.error();
        if (sent > 0) error.code = pl::ErrorCode::DeliveryIndeterminate;
        return std::unexpected(std::move(error));
    }
    std::array<std::byte, 4096> dropped{};
    const auto leave = pl::Deadline::after(std::chrono::milliseconds(std::min(200u, deadline.remaining_ms())));
    while (!leave.expired()) {
        if (auto r = stream.read(dropped, leave); !r && r.error().code != pl::ErrorCode::Timeout) break;
    }
    return sent;
}

static constexpr std::string_view kGlobalFaultRulePrefix = "__pl_global__:";

static std::string strip_global_fault_prefix(std::string_view rule_id) {
    if (!rule_id.starts_with(kGlobalFaultRulePrefix)) return std::string(rule_id);
    std::string_view rest = rule_id.substr(kGlobalFaultRulePrefix.size());
    size_t colon = rest.find(':');
    if (colon == std::string_view::npos || colon == 0) return std::string(rule_id);
    for (size_t i = 0; i < colon; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(rest[i]))) return std::string(rule_id);
    }
    return std::string(rest.substr(colon + 1));
}

static pl::JsonValue activations_to_json(const pl::FaultInjector& fi) {
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& a : fi.activations()) {
        pl::JsonValue j = a.to_json();
        j["rule_id"] = strip_global_fault_prefix(a.rule_id);
        arr.push_back(std::move(j));
    }
    return arr;
}

/* What `serve --fault <name>` shows the client. Every fault acts on the reply to a request of the recording. */
struct ServeFaults {
    enum class Answer { Send, NoReply, Disconnect };
    struct Delivery {
        uint32_t delay_ms{0};
        size_t piece_bytes{0}; /* 0: the reply in one piece */
    };

    pl::FaultInjector injector;
    bool silent{false};

    /* The next client meets a device that answers again. Limits on the number of faults go on counting. */
    void begin_client() {
        silent = false;
        injector.clear_activations();
    }

    static bool supports(std::string_view transport, pl::FaultKind kind) {
        switch (kind) {
            case pl::FaultKind::AcceptNeverReply:
            case pl::FaultKind::ByteCorruption:
            case pl::FaultKind::DelayedCompletion:
            case pl::FaultKind::MalformedFrame:
            case pl::FaultKind::TruncatedReply:
                return true;
            case pl::FaultKind::PacketLoss:
                return transport == "udp";
            case pl::FaultKind::PartialRead:
            case pl::FaultKind::SurpriseRemoval:
                return transport != "udp";
            default:
                return false;
        }
    }

    [[nodiscard]] bool active() const { return !injector.rules().empty(); }
    [[nodiscard]] bool shown() const { return !injector.activations().empty(); }

    /* Turns the recorded reply into what the client gets. */
    Answer answer(std::string_view transport, std::vector<uint8_t>& reply, Delivery& delivery) {
        pl::FaultRule rule;
        const auto fires = [&](pl::FaultKind kind) {
            return injector.check_and_fire(kind, "*", transport, 0, &rule, "serve");
        };
        if (silent) return Answer::NoReply;
        if (fires(pl::FaultKind::SurpriseRemoval)) return Answer::Disconnect;
        if (fires(pl::FaultKind::AcceptNeverReply)) {
            silent = true;
            return Answer::NoReply;
        }
        if (fires(pl::FaultKind::PacketLoss)) return Answer::NoReply;
        if (fires(pl::FaultKind::DelayedCompletion)) delivery.delay_ms = rule.delay_ms > 0 ? rule.delay_ms : 100u;
        if (fires(pl::FaultKind::MalformedFrame)) {
            static constexpr std::string_view kBadFrame = "MALFORMED_FRAME:BAD_CRC\r\n";
            reply.assign(kBadFrame.begin(), kBadFrame.end());
        }
        if (!reply.empty() && fires(pl::FaultKind::ByteCorruption)) {
            const auto text = std::find_if(reply.begin(), reply.end(), [](uint8_t b) { return b != '\r' && b != '\n'; });
            *(text != reply.end() ? text : reply.begin()) ^= 0x01u;
        }
        if (!reply.empty() && fires(pl::FaultKind::TruncatedReply)) {
            const size_t keep = rule.limit_bytes > 0 ? rule.limit_bytes : reply.size() / 2u;
            reply.resize(std::min(keep, reply.size() - 1u));
        }
        if (fires(pl::FaultKind::PartialRead)) {
            delivery.piece_bytes = rule.limit_bytes > 0 ? rule.limit_bytes : std::max<size_t>(1u, reply.size() / 16u);
        }
        return Answer::Send;
    }
};

static bool read_text_file(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream oss;
    oss << f.rdbuf();
    out = oss.str();
    return true;
}

static std::atomic<uint64_t> g_tmp_seq{0};

static bool write_text_file(const std::string& path, const std::string& content) {
#ifdef _WIN32
    const unsigned long pid = static_cast<unsigned long>(GetCurrentProcessId());
#else
    const unsigned long pid = static_cast<unsigned long>(getpid());
#endif
    const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    const std::string tmp_path = path + ".tmp." + std::to_string(pid) + "." + std::to_string(seq);
    {
        std::ofstream f(tmp_path, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
        f.flush();
        if (!f) {
            f.close();
            std::remove(tmp_path.c_str());
            return false;
        }
        f.close();
        if (f.fail()) {
            std::remove(tmp_path.c_str());
            return false;
        }
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp_path.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::remove(tmp_path.c_str());
        return false;
    }
#else
    if (std::rename(tmp_path.c_str(), path.c_str()) != 0) {
        std::remove(tmp_path.c_str());
        return false;
    }
#endif
    return true;
}

class ScopedFileLock {
public:
    explicit ScopedFileLock(const std::string& target_path) : lock_path_(target_path + ".lock") {
#ifdef _WIN32
        handle_ = CreateFileA(lock_path_.c_str(),
                              GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr,
                              OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
        if (handle_ != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov{};
            locked_ = LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov) != 0;
        }
#else
        fd_ = ::open(lock_path_.c_str(), O_CREAT | O_RDWR, 0600);
        if (fd_ >= 0) {
            locked_ = (::flock(fd_, LOCK_EX) == 0);
        }
#endif
    }

    ~ScopedFileLock() {
#ifdef _WIN32
        if (handle_ != INVALID_HANDLE_VALUE) {
            if (locked_) {
                OVERLAPPED ov{};
                UnlockFileEx(handle_, 0, 1, 0, &ov);
            }
            CloseHandle(handle_);
        }
#else
        if (fd_ >= 0) {
            if (locked_) (void)::flock(fd_, LOCK_UN);
            ::close(fd_);
        }
#endif
    }

    ScopedFileLock(const ScopedFileLock&) = delete;
    ScopedFileLock& operator=(const ScopedFileLock&) = delete;

    [[nodiscard]] bool is_locked() const noexcept { return locked_; }

private:
    std::string lock_path_;
    bool locked_{false};
#ifdef _WIN32
    HANDLE handle_{INVALID_HANDLE_VALUE};
#else
    int fd_{-1};
#endif
};

static bool load_fault_state_file(const std::string& path, pl::FaultInjector& fi, std::string& err_msg) {
    std::string raw;
    if (!read_text_file(path, raw)) return true; /* Missing file means empty initial state */
    auto j = pl::parse_json(raw);
    if (!j || !j->is_object()) {
        err_msg = "Invalid JSON in fault state file: " + path;
        return false;
    }
    fi.restore(*j);
    return true;
}

static bool save_fault_state_file(const std::string& path, const pl::FaultInjector& fi) {
    if (path.empty()) return true;
    return write_text_file(path, fi.snapshot().dump(2) + "\n");
}

static std::string dirname_of(std::string_view p) {
    auto pos = p.find_last_of("/\\");
    if (pos == std::string_view::npos) return ".";
    if (pos == 0) return std::string(p.substr(0, 1));
    return std::string(p.substr(0, pos));
}

static bool load_fault_schema_json(const char* argv0, pl::JsonValue& out, std::string& err_msg) {
    std::vector<std::string> candidates = {
        "schemas/fault-scenario.schema.json",
        "../schemas/fault-scenario.schema.json"
    };
    if (argv0 && *argv0) {
        std::string exe_dir = dirname_of(argv0);
        candidates.push_back(exe_dir + "/schemas/fault-scenario.schema.json");
        candidates.push_back(exe_dir + "/../schemas/fault-scenario.schema.json");
        candidates.push_back(exe_dir + "/../../schemas/fault-scenario.schema.json");
    }
    for (const auto& path : candidates) {
        std::string raw;
        if (read_text_file(path, raw)) {
            auto parsed = pl::parse_json(raw);
            if (!parsed || !parsed->is_object()) {
                err_msg = "Failed to parse fault schema JSON: " + path;
                return false;
            }
            out = std::move(*parsed);
            return true;
        }
    }
    err_msg = "Unable to locate schemas/fault-scenario.schema.json";
    return false;
}

static pl::JsonValue scenario_spec_to_json(const ScenarioSpec& s) {
    pl::JsonValue j = pl::JsonValue::object();
    j["scenario"] = s.name;
    j["kind"] = static_cast<int64_t>(s.kind);
    j["category"] = s.category;
    j["default_transport"] = s.default_transport;
    j["default_uri"] = s.default_uri;
    j["effect_type"] = s.effect_type;
    j["expected_error_code"] = s.expected_error_code;
    j["description"] = s.description;
    return j;
}

static bool load_virtual_state_file(const std::string& path, pl::JsonValue& out_arr, std::string& err_msg) {
    out_arr = pl::JsonValue::array();
    std::string raw;
    if (!read_text_file(path, raw)) return true;
    auto j = pl::parse_json(raw);
    if (!j) {
        err_msg = "Invalid JSON in virtual state file: " + path;
        return false;
    }
    if (j->is_array()) {
        out_arr = *j;
        return true;
    }
    if (j->is_object()) {
        if (auto* d = j->find("devices"); d && d->is_array()) {
            out_arr = *d;
            return true;
        }
    }
    err_msg = "Virtual state file must contain a JSON array or {\"devices\": [...]}: " + path;
    return false;
}

static bool save_virtual_state_file(const std::string& path, const pl::JsonValue& arr) {
    pl::JsonValue root = pl::JsonValue::object();
    root["devices"] = arr;
    return write_text_file(path, root.dump(2) + "\n");
}

static bool looks_like_uri(std::string_view s) {
    return s.find(':') != std::string_view::npos;
}

static bool is_valid_virtual_name(std::string_view name) {
    if (name.empty() || name.size() > 64) return false;
    for (unsigned char c : name) {
        if (c < 0x20u || c == 0x7Fu || c == ':' || std::isspace(c)) return false;
    }
    return true;
}

static std::string resolve_virtual_state_path(const CliOptions& opt) {
    if (!opt.virtual_state_path.empty()) return opt.virtual_state_path;
    std::string env_path = get_env_var("PL_VIRTUAL_STATE");
    if (!env_path.empty()) return env_path;
    return ".pl-virtual-devices.json";
}

struct ResolvedVirtualDevice {
    bool is_named{false};
    std::string name;
    std::string uri;
    std::string state_path;
    bool has_merged_global_faults{false};
    pl::JsonValue global_fault_snapshot{pl::JsonValue::object()};
    struct MergedGlobalRule {
        std::string merged_id;
        std::string orig_id;
        uint64_t prior_count{0};
    };
    std::vector<MergedGlobalRule> merged_global_rules;
};

static int resolve_target_or_virtual(const std::string& target,
                                     const CliOptions& opt,
                                     const std::shared_ptr<pl::SimulationHub>& hub,
                                     ResolvedVirtualDevice& out,
                                     std::string& err_msg,
                                     std::string& err_code,
                                     bool preserve_existing_fault_rules = true) {
    out = ResolvedVirtualDevice{};
    if (looks_like_uri(target)) {
        out.is_named = false;
        out.uri = target;
        return 0;
    }
    const std::string vpath = resolve_virtual_state_path(opt);
    pl::JsonValue arr = pl::JsonValue::array();
    std::string verr;
    {
        ScopedFileLock lock(vpath);
        if (!load_virtual_state_file(vpath, arr, verr)) {
            err_msg = verr;
            err_code = "SCHEMA_INVALID";
            return 2;
        }
    }
    const auto& items = arr.as_array();
    size_t found_idx = items.size();
    for (size_t i = 0; i < items.size(); ++i) {
        const auto& item = items[i];
        if (!item.is_object()) continue;
        auto* nm = item.find("name");
        auto* id = item.find("id");
        if ((nm && nm->is_string() && nm->as_string() == target) ||
            (id && id->is_string() && id->as_string() == target)) {
            found_idx = i;
            break;
        }
    }
    if (found_idx >= items.size()) {
        err_msg = "Virtual device not found: " + target;
        err_code = "NOT_FOUND";
        return 1;
    }
    const auto& entry = items[found_idx];
    auto* u = entry.find("uri");
    if (!u || !u->is_string() || !is_virtual_uri(u->as_string())) {
        err_msg = "Invalid or non-virtual URI stored for virtual device: " + target;
        err_code = "SCHEMA_INVALID";
        return 2;
    }
    out.is_named = true;
    if (auto* nm = entry.find("name"); nm && nm->is_string() && !nm->as_string().empty()) {
        out.name = nm->as_string();
    } else {
        out.name = target;
    }
    out.uri = u->as_string();
    out.state_path = vpath;

    if (hub && hub->reference_printer) {
        if (auto* ps = entry.find("printer_state"); ps && ps->is_object()) {
            hub->reference_printer->restore(*ps);
        }
    }
    if (hub && hub->engine) {
        const bool merge_global = preserve_existing_fault_rules && !opt.fault_state_path.empty();
        if (merge_global) {
            out.global_fault_snapshot = hub->engine->faults().snapshot();
            out.has_merged_global_faults = true;
        }
        if (auto* fs = entry.find("faults"); fs && fs->is_object()) {
            hub->engine->faults().restore(*fs);
        } else if (merge_global) {
            hub->engine->faults().clear_rules();
            hub->engine->faults().clear_activations();
        }
        if (merge_global) {
            const auto* rules_arr = out.global_fault_snapshot.find("rules");
            const auto* counts_obj = out.global_fault_snapshot.find("counts");
            if (rules_arr && rules_arr->is_array()) {
                size_t idx = 0;
                for (const auto& rj : rules_arr->as_array()) {
                    auto parsed = pl::FaultRule::from_json(rj);
                    ++idx;
                    if (!parsed) continue;
                    const std::string orig_id = parsed->rule_id;
                    uint64_t prior_cnt = 0;
                    if (counts_obj && counts_obj->is_object()) {
                        if (auto* cv = counts_obj->find(orig_id); cv && cv->is_int() && cv->as_int() > 0) {
                            prior_cnt = static_cast<uint64_t>(cv->as_int());
                        }
                    }
                    std::string merged_id = std::string(kGlobalFaultRulePrefix) + std::to_string(idx - 1) + ":" + orig_id;
                    out.merged_global_rules.push_back({merged_id, orig_id, prior_cnt});
                    if (parsed->max_activations > 0) {
                        if (prior_cnt >= parsed->max_activations) continue;
                        parsed->max_activations -= prior_cnt;
                    }
                    parsed->rule_id = merged_id;
                    hub->engine->faults().add_rule(*parsed);
                }
            }
        }
    }
    return 0;
}

static bool persist_resolved_virtual(const ResolvedVirtualDevice& rv,
                                     const std::shared_ptr<pl::SimulationHub>& hub,
                                     bool save_faults = true,
                                     const pl::JsonValue* override_fault_snap = nullptr) {
    if (!rv.is_named || rv.state_path.empty()) return true;
    ScopedFileLock lock(rv.state_path);
    pl::JsonValue fresh_arr = pl::JsonValue::array();
    std::string verr;
    if (!load_virtual_state_file(rv.state_path, fresh_arr, verr)) return false;
    auto& items = fresh_arr.as_array_mut();
    size_t match_idx = items.size();
    for (size_t i = 0; i < items.size(); ++i) {
        if (!items[i].is_object()) continue;
        auto* nm = items[i].find("name");
        auto* id = items[i].find("id");
        if ((nm && nm->is_string() && nm->as_string() == rv.name) ||
            (id && id->is_string() && id->as_string() == rv.name)) {
            match_idx = i;
            break;
        }
    }
    if (match_idx >= items.size()) {
        /* Concurrently removed; do not resurrect */
        return true;
    }
    if (hub && hub->reference_printer) {
        items[match_idx]["printer_state"] = hub->reference_printer->snapshot();
    }
    if (save_faults && hub && hub->engine) {
        items[match_idx]["faults"] = override_fault_snap ? *override_fault_snap : hub->engine->faults().snapshot();
    }
    return save_virtual_state_file(rv.state_path, fresh_arr);
}

static bool split_and_save_fault_states(const ResolvedVirtualDevice& rv,
                                        const CliOptions& opt,
                                        const std::shared_ptr<pl::SimulationHub>& hub,
                                        bool save_named_faults = true,
                                        bool save_global_faults = true) {
    if (!hub || !hub->engine) return true;
    const pl::JsonValue cur = hub->engine->faults().snapshot();
    bool ok = true;

    if (rv.is_named) {
        pl::JsonValue named_snap = pl::JsonValue::object();
        if (auto* rng = cur.find("rng")) named_snap["rng"] = *rng;
        if (auto* ns = cur.find("next_seq")) named_snap["next_seq"] = *ns;
        pl::JsonValue n_rules = pl::JsonValue::array();
        if (auto* ra = cur.find("rules"); ra && ra->is_array()) {
            for (const auto& rj : ra->as_array()) {
                auto* rid = rj.find("rule_id");
                if (rid && rid->is_string() && rid->as_string().starts_with(kGlobalFaultRulePrefix)) continue;
                n_rules.push_back(rj);
            }
        }
        named_snap["rules"] = std::move(n_rules);
        pl::JsonValue n_counts = pl::JsonValue::object();
        if (auto* co = cur.find("counts"); co && co->is_object()) {
            for (const auto& [k, v] : co->as_object()) {
                if (std::string_view(k).starts_with(kGlobalFaultRulePrefix)) continue;
                n_counts[k] = v;
            }
        }
        named_snap["counts"] = std::move(n_counts);
        pl::JsonValue n_acts = pl::JsonValue::array();
        if (auto* aa = cur.find("activations"); aa && aa->is_array()) {
            for (const auto& aj : aa->as_array()) {
                auto* rid = aj.find("rule_id");
                if (rid && rid->is_string() && rid->as_string().starts_with(kGlobalFaultRulePrefix)) continue;
                n_acts.push_back(aj);
            }
        }
        named_snap["activations"] = std::move(n_acts);
        if (!persist_resolved_virtual(rv, hub, save_named_faults, &named_snap)) ok = false;
    }

    if (save_global_faults && !opt.fault_state_path.empty()) {
        if (!rv.is_named || !rv.has_merged_global_faults) {
            if (!save_fault_state_file(opt.fault_state_path, hub->engine->faults())) ok = false;
        } else {
            pl::JsonValue global_snap = rv.global_fault_snapshot;
            if (!global_snap.is_object()) global_snap = pl::JsonValue::object();
            if (!global_snap.find("counts") || !global_snap.find("counts")->is_object()) {
                global_snap["counts"] = pl::JsonValue::object();
            }
            if (!global_snap.find("activations") || !global_snap.find("activations")->is_array()) {
                global_snap["activations"] = pl::JsonValue::array();
            }
            int64_t next_seq = 1;
            if (auto* ns = global_snap.find("next_seq"); ns && ns->is_int() && ns->as_int() >= 1) {
                next_seq = ns->as_int();
            }
            const auto* cur_counts = cur.find("counts");
            const auto* cur_acts = cur.find("activations");
            for (const auto& m : rv.merged_global_rules) {
                if (cur_counts && cur_counts->is_object()) {
                    if (auto* cv = cur_counts->find(m.merged_id); cv && cv->is_int() && cv->as_int() > 0) {
                        const int64_t delta = cv->as_int();
                        int64_t prev = 0;
                        if (auto* gv = global_snap["counts"].find(m.orig_id); gv && gv->is_int() && gv->as_int() > 0) {
                            prev = gv->as_int();
                        }
                        global_snap["counts"][m.orig_id] = prev + delta;
                    }
                }
            }
            if (cur_acts && cur_acts->is_array()) {
                for (const auto& aj : cur_acts->as_array()) {
                    auto* rid = aj.find("rule_id");
                    if (!rid || !rid->is_string() || !rid->as_string().starts_with(kGlobalFaultRulePrefix)) continue;
                    std::string orig_id = strip_global_fault_prefix(rid->as_string());
                    for (const auto& m : rv.merged_global_rules) {
                        if (m.merged_id == rid->as_string()) { orig_id = m.orig_id; break; }
                    }
                    pl::JsonValue a_copy = aj;
                    a_copy["rule_id"] = orig_id;
                    a_copy["seq"] = next_seq++;
                    global_snap["activations"].push_back(std::move(a_copy));
                }
            }
            global_snap["next_seq"] = next_seq;
            if (!write_text_file(opt.fault_state_path, global_snap.dump(2) + "\n")) ok = false;
        }
    }
    return ok;
}

static bool parse_fault_rule_from_json_obj(const pl::JsonValue& obj,
                                           pl::FaultRule& out_rule,
                                           const ScenarioSpec*& out_spec,
                                           std::string& err_msg) {
    if (!obj.is_object()) {
        err_msg = "Fault rule JSON must be an object";
        return false;
    }
    static const char* const kAllowedKeys[] = {
        "$schema", "rule_id", "scenario", "kind", "target_device", "target_transport",
        "probability_ppm", "delay_ms", "limit_bytes", "max_activations", "enabled"
    };
    for (const auto& [k, _] : obj.as_object()) {
        bool ok = false;
        for (const char* ak : kAllowedKeys) {
            if (k == ak) { ok = true; break; }
        }
        if (!ok) {
            err_msg = "Unknown property in fault rule: " + k;
            return false;
        }
    }
    const ScenarioSpec* spec_by_name = nullptr;
    const ScenarioSpec* spec_by_kind = nullptr;
    if (auto* sc = obj.find("scenario")) {
        if (!sc->is_string()) { err_msg = "'scenario' must be a string"; return false; }
        spec_by_name = find_scenario_by_name(sc->as_string());
        if (!spec_by_name) { err_msg = "Unknown fault scenario: " + sc->as_string(); return false; }
    }
    if (auto* kd = obj.find("kind")) {
        if (!kd->is_int()) { err_msg = "'kind' must be an integer"; return false; }
        spec_by_kind = find_scenario_by_kind(static_cast<pl::FaultKind>(kd->as_int()));
        if (!spec_by_kind) { err_msg = "Unsupported fault kind code: " + std::to_string(kd->as_int()); return false; }
    }
    if (!spec_by_name && !spec_by_kind) {
        err_msg = "Fault rule requires 'scenario' or 'kind'";
        return false;
    }
    if (spec_by_name && spec_by_kind && spec_by_name->kind != spec_by_kind->kind) {
        err_msg = "'scenario' and 'kind' refer to different faults";
        return false;
    }
    const ScenarioSpec* spec = spec_by_name ? spec_by_name : spec_by_kind;
    out_spec = spec;
    out_rule = pl::FaultRule{};
    out_rule.kind = spec->kind;
    out_rule.target_device = "*";
    out_rule.target_transport = "*";
    out_rule.probability_ppm = 1000000u;
    if (auto* v = obj.find("rule_id")) {
        if (!v->is_string() || v->as_string().empty() || v->as_string().size() > 64) {
            err_msg = "'rule_id' must be a non-empty string (max 64 chars)"; return false;
        }
        out_rule.rule_id = v->as_string();
    }
    if (auto* v = obj.find("target_device")) {
        if (!v->is_string() || v->as_string().empty() || v->as_string().size() > 128) {
            err_msg = "'target_device' must be a non-empty string (max 128 chars)"; return false;
        }
        out_rule.target_device = v->as_string();
    }
    if (auto* v = obj.find("target_transport")) {
        if (!v->is_string() || !is_allowed_fault_transport(v->as_string())) {
            err_msg = "Invalid 'target_transport'"; return false;
        }
        out_rule.target_transport = v->as_string();
    }
    if (auto* v = obj.find("probability_ppm")) {
        if (!v->is_int() || v->as_int() < 0 || v->as_int() > 1000000) {
            err_msg = "'probability_ppm' must be an integer in 0..1000000"; return false;
        }
        out_rule.probability_ppm = static_cast<uint32_t>(v->as_int());
    }
    if (auto* v = obj.find("delay_ms")) {
        if (!v->is_int() || v->as_int() < 0 || v->as_int() > 30000) {
            err_msg = "'delay_ms' must be an integer in 0..30000"; return false;
        }
        out_rule.delay_ms = static_cast<uint32_t>(v->as_int());
    }
    if (auto* v = obj.find("limit_bytes")) {
        if (!v->is_int() || v->as_int() < 0 || v->as_int() > 65536) {
            err_msg = "'limit_bytes' must be an integer in 0..65536"; return false;
        }
        out_rule.limit_bytes = static_cast<uint32_t>(v->as_int());
    }
    if (auto* v = obj.find("max_activations")) {
        if (!v->is_int() || v->as_int() < 0 || v->as_int() > 1000000) {
            err_msg = "'max_activations' must be an integer in 0..1000000"; return false;
        }
        out_rule.max_activations = static_cast<uint64_t>(v->as_int());
    }
    if (auto* v = obj.find("enabled")) {
        if (!v->is_bool()) { err_msg = "'enabled' must be a boolean"; return false; }
        out_rule.enabled = v->as_bool();
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    using namespace pl::cli;
    CliOptions opt = parse_args(argc, argv);
    if (opt.parse_error) {
        pl::JsonValue err = pl::JsonValue::object();
        err["ok"] = false;
        err["error"] = opt.parse_error_msg;
        print_result(err, opt.json_output, "ERROR: " + opt.parse_error_msg);
        return 2;
    }
    if (opt.positional.empty() || opt.positional[0] == "--help" || opt.positional[0] == "-h" || opt.positional[0] == "help") {
        print_usage();
        return 0;
    }

    pl::DiagnosticsBus diag(4096);
    auto sim_hub = pl::SimulationHub::create_default();
    if (!opt.fault_state_path.empty()) {
        std::string ferr;
        if (!load_fault_state_file(opt.fault_state_path, sim_hub->engine->faults(), ferr)) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["error"] = ferr;
            print_result(err, opt.json_output, "ERROR: " + ferr);
            return 2;
        }
    }
    pl::ProviderRegistry registry(diag);
    pl::ProfileStore profiles;
    profiles.register_builtin_profiles();

    register_all_builtin_providers(registry, sim_hub);

    if (!opt.plugin_path.empty()) {
        auto lr = registry.load_plugin(opt.plugin_path);
        if (!lr) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["error"] = lr.error().message;
            print_result(err, opt.json_output, "ERROR: " + lr.error().message);
            return 1;
        }
    }
    if (!opt.profile_file.empty()) {
        auto pr = profiles.load_profile_file(opt.profile_file);
        if (!pr) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["error"] = pr.error().message;
            print_result(err, opt.json_output, "ERROR: " + pr.error().message);
            return 2;
        }
        opt.profile_id = *pr;
    }

    const std::string& cmd = opt.positional[0];

    if (cmd == "list") {
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        pl::JsonValue arr = pl::JsonValue::array();
        std::ostringstream human;
        for (const auto& p : registry.list_providers()) {
            arr.push_back(p.to_json());
            human << p.transport_kind << " (" << p.provider_id << " v" << p.version << ") schemes=[";
            for (size_t i = 0; i < p.uri_schemes.size(); ++i) human << (i ? "," : "") << p.uri_schemes[i];
            human << "]\n";
        }
        out["providers"] = std::move(arr);
        print_result(out, opt.json_output, human.str());
        return 0;
    }

    if (cmd == "discover") {
        auto devs = registry.discover_all();
        if (!devs) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = devs.error().message;
            print_result(err, opt.json_output, "ERROR: " + devs.error().message);
            return 1;
        }
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        pl::JsonValue arr = pl::JsonValue::array();
        std::ostringstream human;
        for (const auto& d : *devs) {
            arr.push_back(d.to_json());
            human << (d.is_virtual ? "[VIRTUAL] " : "[PHYSICAL] ") << d.display_name
                  << " kind=" << d.transport_kind << " topo=" << d.topology_key << "\n";
        }
        if (opt.has_probe) {
            pl::proto::DiscoveryOptions dopts;
            dopts.read_neighbor_cache = true;
            dopts.opt_in_active_probe = true;
            dopts.subnet_cidr = opt.probe_cidr;
            dopts.max_hosts = opt.probe_max_hosts;
            dopts.probe_port = opt.probe_port;
            dopts.probe_timeout_ms = opt.probe_timeout_ms;
            auto probed = pl::proto::discover_network_devices(dopts, nullptr);
            if (!probed) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                err["error"] = probed.error().message;
                print_result(err, opt.json_output, "ERROR: " + probed.error().message);
                return 2;
            }
            for (const auto& d : *probed) {
                arr.push_back(d.to_json());
                human << "[PROBED] " << d.display_name
                      << " kind=" << d.transport_kind << " topo=" << d.topology_key << "\n";
            }
            out["active_probe_cidr"] = opt.probe_cidr;
            out["active_probe_port"] = static_cast<int64_t>(opt.probe_port);
            out["probed_count"] = static_cast<int64_t>(probed->size());
        }
        out["devices"] = std::move(arr);
        print_result(out, opt.json_output, human.str());
        return 0;
    }

    if (cmd == "inspect") {
        if (opt.positional.size() < 2) { print_usage(); return 2; }
        const std::string& target = opt.positional[1];
        if (auto p = registry.find_by_kind(target); p) {
            pl::JsonValue out = p->to_json();
            print_result(out, opt.json_output, out.dump(2));
            return 0;
        }
        ResolvedVirtualDevice rv;
        std::string rerr;
        std::string rcode;
        int rrc = resolve_target_or_virtual(target, opt, sim_hub, rv, rerr, rcode, false);
        if (rrc != 0) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["error"] = rerr;
            err["error_code"] = rcode;
            print_result(err, opt.json_output, "ERROR: " + rerr);
            return rrc;
        }
        auto dev = registry.create_from_uri(rv.uri);
        if (!dev) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = dev.error().message;
            print_result(err, opt.json_output, "ERROR: " + dev.error().message);
            return 1;
        }
        if (rv.is_named) {
            pl::JsonValue rules_arr = pl::JsonValue::array();
            for (const auto& r : sim_hub->engine->faults().rules()) rules_arr.push_back(r.to_json());
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["device"] = rv.name;
            out["uri"] = rv.uri;
            out["printer_state"] = sim_hub->reference_printer->snapshot();
            out["active_faults"] = std::move(rules_arr);
            out["identity"] = (*dev)->identity().to_json();
            print_result(out, opt.json_output, out.dump(2));
            return 0;
        }
        pl::JsonValue out = (*dev)->identity().to_json();
        print_result(out, opt.json_output, out.dump(2));
        return 0;
    }

    if (cmd == "connect" || cmd == "send" || cmd == "receive" || cmd == "monitor") {
        if (opt.positional.size() < 2) { print_usage(); return 2; }
        const std::string& target = opt.positional[1];
        ResolvedVirtualDevice rv;
        std::string rerr;
        std::string rcode;
        int rrc = resolve_target_or_virtual(target, opt, sim_hub, rv, rerr, rcode);
        if (rrc != 0) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["error"] = rerr;
            err["error_code"] = rcode;
            print_result(err, opt.json_output, "ERROR: " + rerr);
            return rrc;
        }
        const std::string& uri = rv.uri;
        auto dev = registry.create_from_uri(uri);
        if (!dev) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = dev.error().message;
            if (rv.is_named) err["device"] = rv.name;
            print_result(err, opt.json_output, "ERROR: " + dev.error().message);
            return 1;
        }
        auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms));
        if (!op) {
            (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["error"] = op.error().message;
            err["error_code"] = std::string(pl::error_code_name(op.error().code));
            if (rv.is_named) err["device"] = rv.name;
            err["fault_activations"] = activations_to_json(sim_hub->engine->faults());
            print_result(err, opt.json_output, "ERROR: " + op.error().message);
            return 1;
        }
        auto prof = profiles.get(opt.profile_id);
        pl::ProfileSessionConfig scfg = prof ? prof->session : pl::ProfileSessionConfig{};
        const uint32_t limit_ms = pl::Deadline::from_ms(opt.timeout_ms).duration_ms;
        if (cmd == "send") {
            /* --timeout is the only limit: on its own the session waits 200 ms for a first byte, and no longer than the profile says for the whole reply. */
            scfg.first_byte_timeout_ms = limit_ms;
            scfg.reply_hard_cap_ms = limit_ms;
        }
        pl::DeviceSession session(**dev, scfg, &diag);

        if (cmd == "connect") {
            (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            if (rv.is_named) out["device"] = rv.name;
            out["uri"] = uri;
            out["state"] = std::string(pl::connection_state_name((*dev)->state()));
            out["identity"] = (*dev)->identity().to_json();
            out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
            std::string label = rv.is_named ? (rv.name + " (" + uri + ")") : uri;
            print_result(out, opt.json_output, "Connected to " + label + " (" + std::string(pl::connection_state_name((*dev)->state())) + ")");
            (void)(*dev)->close();
            return 0;
        }
        if (cmd == "send") {
            if (auto* dg = (*dev)->as_datagram(); dg && !(*dev)->as_stream()) {
                if (!opt.batch_hex_path.empty()) {
                    std::ifstream bf(opt.batch_hex_path, std::ios::binary);
                    if (!bf) {
                        (void)(*dev)->close();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false;
                        err["error"] = "Cannot open batch hex file: " + opt.batch_hex_path;
                        print_result(err, opt.json_output, "ERROR: cannot open batch hex file: " + opt.batch_hex_path);
                        return 2;
                    }
                    std::vector<std::vector<uint8_t>> packets;
                    std::string line;
                    size_t line_no = 0;
                    while (std::getline(bf, line)) {
                        ++line_no;
                        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
                        size_t start = 0;
                        while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) ++start;
                        if (start >= line.size()) continue;
                        std::vector<uint8_t> pkt;
                        if (!hex_to_bytes_cli(std::string_view(line).substr(start), pkt)) {
                            (void)(*dev)->close();
                            pl::JsonValue err = pl::JsonValue::object();
                            err["ok"] = false;
                            err["error"] = "Invalid hex payload on line " + std::to_string(line_no);
                            print_result(err, opt.json_output, "ERROR: invalid hex payload on line " + std::to_string(line_no));
                            return 2;
                        }
                        packets.push_back(std::move(pkt));
                    }
                    if (packets.empty()) {
                        (void)(*dev)->close();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false;
                        err["error"] = "Batch hex file contains no payloads: " + opt.batch_hex_path;
                        print_result(err, opt.json_output, "ERROR: batch hex file is empty");
                        return 2;
                    }
                    auto wall_start = std::chrono::steady_clock::now();
                    std::vector<uint8_t> raw_concat;
                    std::vector<uint8_t> framed_concat;
                    size_t total_bytes = 0;
                    size_t sent_count = 0;
                    for (const auto& pkt : packets) {
                        std::span<const std::byte> tx(reinterpret_cast<const std::byte*>(pkt.data()), pkt.size());
                        auto sr = dg->send_to(tx, opt.peer, pl::Deadline::from_ms(opt.timeout_ms));
                        if (!sr) {
                            const auto code = sr.error().code;
                            const std::string msg = sr.error().message;
                            (void)(*dev)->close();
                            pl::JsonValue err = pl::JsonValue::object();
                            err["ok"] = false;
                            err["sent_count"] = static_cast<int64_t>(sent_count);
                            err["error"] = msg;
                            err["error_code"] = std::string(pl::error_code_name(code));
                            print_result(err, opt.json_output, "ERROR: " + msg);
                            if (code == pl::ErrorCode::InvalidArg || code == pl::ErrorCode::SchemaInvalid) return 2;
                            if (code == pl::ErrorCode::Unsupported) return 4;
                            return 1;
                        }
                        ++sent_count;
                        total_bytes += pkt.size();
                        raw_concat.insert(raw_concat.end(), pkt.begin(), pkt.end());
                        append_u32_be(framed_concat, static_cast<uint32_t>(pkt.size()));
                        framed_concat.insert(framed_concat.end(), pkt.begin(), pkt.end());
                        if (opt.pace_us > 0) {
                            std::this_thread::sleep_for(std::chrono::microseconds(opt.pace_us));
                        }
                    }
                    auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - wall_start).count();
                    (void)(*dev)->close();
                    pl::JsonValue out = pl::JsonValue::object();
                    out["ok"] = true;
                    out["sent_count"] = static_cast<int64_t>(sent_count);
                    out["total_bytes"] = static_cast<int64_t>(total_bytes);
                    out["sha256"] = pl::TrafficRecorder::sha256_hex(raw_concat);
                    out["framed_sha256"] = pl::TrafficRecorder::sha256_hex(framed_concat);
                    out["elapsed_ms"] = static_cast<int64_t>(wall_ms);
                    print_result(out, opt.json_output,
                                 "Sent " + std::to_string(sent_count) + " UDP datagrams (" + std::to_string(total_bytes) + " bytes)");
                    return 0;
                }
                if (opt.positional.size() < 3) { (void)(*dev)->close(); print_usage(); return 2; }
                const std::string& payload_str = opt.positional[2];
                auto wall_start = std::chrono::steady_clock::now();
                std::span<const std::byte> tx(reinterpret_cast<const std::byte*>(payload_str.data()), payload_str.size());
                auto sr = dg->send_to(tx, opt.peer, pl::Deadline::from_ms(opt.timeout_ms));
                if (!sr) {
                    const auto code = sr.error().code;
                    const std::string msg = sr.error().message;
                    (void)(*dev)->close();
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false;
                    err["error"] = msg;
                    err["error_code"] = std::string(pl::error_code_name(code));
                    print_result(err, opt.json_output, "ERROR: " + msg);
                    if (code == pl::ErrorCode::InvalidArg || code == pl::ErrorCode::SchemaInvalid) return 2;
                    if (code == pl::ErrorCode::Unsupported) return 4;
                    return 1;
                }
                if (opt.no_reply) {
                    auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - wall_start).count();
                    (void)(*dev)->close();
                    pl::JsonValue out = pl::JsonValue::object();
                    out["ok"] = true;
                    out["bytes_sent"] = static_cast<int64_t>(*sr);
                    out["no_reply"] = true;
                    out["elapsed_ms"] = static_cast<int64_t>(wall_ms);
                    print_result(out, opt.json_output, "Sent " + std::to_string(*sr) + " UDP bytes (no-reply)");
                    return 0;
                }
                std::vector<std::byte> rxbuf(4096);
                auto rr = dg->recv_from(rxbuf, pl::Deadline::from_ms(opt.timeout_ms));
                auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - wall_start).count();
                (void)(*dev)->close();
                if (!rr) {
                    const auto code = rr.error().code;
                    std::string msg;
                    if (code == pl::ErrorCode::Timeout) {
                        msg = "Timed out waiting for UDP reply after " + std::to_string(opt.timeout_ms) +
                              " ms (no reply received)";
                    } else if (!rr.error().message.empty()) {
                        msg = rr.error().message;
                    } else {
                        msg = "UDP receive failed (" + std::string(pl::error_code_name(code)) + ")";
                    }
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false;
                    err["bytes_sent"] = static_cast<int64_t>(*sr);
                    err["error"] = msg;
                    err["error_code"] = std::string(pl::error_code_name(code));
                    err["timeout_ms"] = static_cast<int64_t>(opt.timeout_ms);
                    err["elapsed_ms"] = static_cast<int64_t>(wall_ms);
                    print_result(err, opt.json_output, "ERROR: " + msg);
                    return 1;
                }
                std::string reply_str(reinterpret_cast<const char*>(rxbuf.data()), rr->first);
                pl::JsonValue out = pl::JsonValue::object();
                out["ok"] = true;
                out["bytes_sent"] = static_cast<int64_t>(*sr);
                out["reply"] = reply_str;
                out["peer"] = rr->second;
                out["elapsed_ms"] = static_cast<int64_t>(wall_ms);
                print_result(out, opt.json_output, reply_str);
                return 0;
            }
            if (!opt.batch_hex_path.empty()) {
                (void)(*dev)->close();
                const std::string msg = "--batch-hex is only supported for datagram (udp:) transports";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                err["error"] = msg;
                print_result(err, opt.json_output, "ERROR: " + msg);
                return 2;
            }
            if (opt.positional.size() < 3) { (void)(*dev)->close(); print_usage(); return 2; }
            const std::string& payload_str = opt.positional[2];
            if (!opt.peer.empty()) {
                (void)(*dev)->close();
                const std::string msg = "--peer is only supported for datagram (udp:) transports";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                err["error"] = msg;
                print_result(err, opt.json_output, "ERROR: " + msg);
                return 2;
            }
            /* Default idempotent=false so non-idempotent commands are never assumed safe to retry */
            bool is_idemp = (opt.positional.size() >= 4 && opt.positional[3] == "--idempotent");
            auto wall_start = std::chrono::steady_clock::now();
            const auto wall_ms_since_start = [&]() {
                return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wall_start).count());
            };
            const auto report_error = [&](const pl::Error& error, int64_t wall_ms) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                if (rv.is_named) err["device"] = rv.name;
                err["error"] = error.message;
                err["error_code"] = std::string(pl::error_code_name(error.code));
                err["elapsed_ms"] = wall_ms;
                err["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                print_result(err, opt.json_output, "ERROR: " + error.message);
                return 1;
            };
            if (auto* stream = (*dev)->as_stream(); stream && opt.no_reply) {
                auto sent = send_without_reply(*stream, payload_str, scfg.line_ending, pl::Deadline::from_ms(opt.timeout_ms));
                const int64_t wall_ms = wall_ms_since_start();
                (void)(*dev)->close();
                (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);
                if (!sent) return report_error(sent.error(), wall_ms);
                pl::JsonValue out = pl::JsonValue::object();
                out["ok"] = true;
                if (rv.is_named) out["device"] = rv.name;
                out["bytes_sent"] = static_cast<int64_t>(*sent);
                out["no_reply"] = true;
                out["elapsed_ms"] = wall_ms;
                out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                print_result(out, opt.json_output, "Sent " + std::to_string(*sent) + " bytes (no-reply)");
                return 0;
            }
            auto res = session.send_command(payload_str, is_idemp, pl::Deadline::from_ms(opt.timeout_ms));
            const int64_t wall_ms = wall_ms_since_start();
            (void)(*dev)->close();
            (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);
            if (!res) return report_error(res.error(), wall_ms);
            if (res->termination == pl::ReplyTermination::NoReply) {
                const std::string msg = "Timed out waiting for a reply after " + std::to_string(limit_ms) + " ms (no reply received)";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                if (rv.is_named) err["device"] = rv.name;
                err["reply"] = "";
                err["termination"] = termination_name(res->termination);
                err["error"] = msg;
                err["error_code"] = std::string(pl::error_code_name(pl::ErrorCode::Timeout));
                err["timeout_ms"] = static_cast<int64_t>(limit_ms);
                err["elapsed_ms"] = wall_ms;
                err["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                print_result(err, opt.json_output, "ERROR: " + msg);
                return 1;
            }
            if (res->hit_hard_cap && !opt.json_output) {
                std::cerr << "WARNING: the reply was still coming, or had only just ended, after " << wall_ms << " ms; it can be incomplete.\n";
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            if (rv.is_named) out["device"] = rv.name;
            out["reply"] = res->reply;
            out["termination"] = termination_name(res->termination);
            out["elapsed_ms"] = static_cast<int64_t>(std::max<int64_t>(res->elapsed_ms, wall_ms));
            out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
            print_result(out, opt.json_output, res->reply);
            return 0;
        }
        if (cmd == "receive") {
            if (auto* dg = (*dev)->as_datagram(); dg && !(*dev)->as_stream()) {
                if (!opt.has_count && opt.out_jsonl_path.empty()) {
                    std::vector<std::byte> rxbuf(65536);
                    auto rr = dg->recv_from(rxbuf, pl::Deadline::from_ms(opt.timeout_ms));
                    (void)(*dev)->close();
                    pl::JsonValue out = pl::JsonValue::object();
                    out["ok"] = rr.has_value();
                    if (rr) {
                        std::vector<uint8_t> raw(reinterpret_cast<const uint8_t*>(rxbuf.data()),
                                                 reinterpret_cast<const uint8_t*>(rxbuf.data()) + rr->first);
                        std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
                        out["bytes"] = static_cast<int64_t>(raw.size());
                        out["text"] = text;
                        out["payload_hex"] = bytes_to_hex_cli(raw);
                        out["peer"] = rr->second;
                        print_result(out, opt.json_output, text);
                        return 0;
                    }
                    out["error"] = rr.error().message;
                    out["error_code"] = std::string(pl::error_code_name(rr.error().code));
                    print_result(out, opt.json_output, "ERROR: " + rr.error().message);
                    return 1;
                }
                std::ofstream jf;
                if (!opt.out_jsonl_path.empty()) {
                    jf.open(opt.out_jsonl_path, std::ios::binary | std::ios::trunc);
                    if (!jf) {
                        (void)(*dev)->close();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false;
                        err["error"] = "Cannot open --out-jsonl file: " + opt.out_jsonl_path;
                        print_result(err, opt.json_output, "ERROR: cannot open --out-jsonl file: " + opt.out_jsonl_path);
                        return 2;
                    }
                }
                const uint32_t target_count = opt.has_count ? opt.count_opt : 1u;
                const auto overall_end = std::chrono::steady_clock::now() + std::chrono::milliseconds(opt.timeout_ms);
                auto idle_end = overall_end;
                std::vector<std::byte> rxbuf(65536);
                std::vector<uint8_t> raw_concat;
                std::vector<uint8_t> framed_concat;
                uint32_t count = 0;
                size_t total_bytes = 0;
                bool timed_out = false;
                while (count < target_count) {
                    const auto now = std::chrono::steady_clock::now();
                    auto step_end = (count > 0 && opt.has_idle_timeout_ms) ? std::min(overall_end, idle_end) : overall_end;
                    if (now >= step_end) {
                        timed_out = true;
                        break;
                    }
                    auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(step_end - now).count();
                    if (rem_ms <= 0) rem_ms = 1;
                    auto rr = dg->recv_from(rxbuf, pl::Deadline::from_ms(static_cast<uint32_t>(rem_ms)));
                    if (!rr) {
                        if (rr.error().code == pl::ErrorCode::Timeout) {
                            timed_out = true;
                            break;
                        }
                        (void)(*dev)->close();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false;
                        err["count"] = static_cast<int64_t>(count);
                        err["error"] = rr.error().message;
                        err["error_code"] = std::string(pl::error_code_name(rr.error().code));
                        print_result(err, opt.json_output, "ERROR: " + rr.error().message);
                        return 1;
                    }
                    std::vector<uint8_t> pkt(reinterpret_cast<const uint8_t*>(rxbuf.data()),
                                             reinterpret_cast<const uint8_t*>(rxbuf.data()) + rr->first);
                    if (jf.is_open()) {
                        pl::JsonValue rec = pl::JsonValue::object();
                        rec["index"] = static_cast<int64_t>(count);
                        rec["bytes"] = static_cast<int64_t>(pkt.size());
                        rec["peer"] = rr->second;
                        rec["payload_hex"] = bytes_to_hex_cli(pkt);
                        jf << rec.dump() << "\n";
                        if (!jf) {
                            (void)(*dev)->close();
                            jf.close();
                            pl::JsonValue err = pl::JsonValue::object();
                            err["ok"] = false;
                            err["count"] = static_cast<int64_t>(count);
                            err["error"] = "Failed writing --out-jsonl file: " + opt.out_jsonl_path;
                            err["error_code"] = "IO";
                            print_result(err, opt.json_output, "ERROR: failed writing --out-jsonl file: " + opt.out_jsonl_path);
                            return 1;
                        }
                    }
                    raw_concat.insert(raw_concat.end(), pkt.begin(), pkt.end());
                    append_u32_be(framed_concat, static_cast<uint32_t>(pkt.size()));
                    framed_concat.insert(framed_concat.end(), pkt.begin(), pkt.end());
                    total_bytes += pkt.size();
                    ++count;
                    if (opt.has_idle_timeout_ms) {
                        idle_end = std::chrono::steady_clock::now() + std::chrono::milliseconds(opt.idle_timeout_ms);
                    }
                }
                (void)(*dev)->close();
                if (jf.is_open()) {
                    jf.flush();
                    jf.close();
                    if (!jf) {
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false;
                        err["count"] = static_cast<int64_t>(count);
                        err["error"] = "Failed flushing --out-jsonl file: " + opt.out_jsonl_path;
                        err["error_code"] = "IO";
                        print_result(err, opt.json_output, "ERROR: failed flushing --out-jsonl file: " + opt.out_jsonl_path);
                        return 1;
                    }
                }
                if (count == 0) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false;
                    err["count"] = 0;
                    err["expected_count"] = static_cast<int64_t>(target_count);
                    err["error"] = "Timed out waiting for UDP datagrams";
                    err["error_code"] = "TIMEOUT";
                    print_result(err, opt.json_output, "ERROR: Timed out waiting for UDP datagrams");
                    return 1;
                }
                pl::JsonValue out = pl::JsonValue::object();
                out["ok"] = true;
                out["count"] = static_cast<int64_t>(count);
                out["expected_count"] = static_cast<int64_t>(target_count);
                out["complete"] = (count == target_count);
                out["timed_out"] = timed_out;
                out["total_bytes"] = static_cast<int64_t>(total_bytes);
                out["sha256"] = pl::TrafficRecorder::sha256_hex(raw_concat);
                out["framed_sha256"] = pl::TrafficRecorder::sha256_hex(framed_concat);
                print_result(out, opt.json_output,
                             "Received " + std::to_string(count) + "/" + std::to_string(target_count) +
                             " UDP datagrams (" + std::to_string(total_bytes) + " bytes)");
                return (count == target_count || opt.has_idle_timeout_ms) ? 0 : 1;
            }
            auto* st = (*dev)->as_stream();
            if (!st) { (void)(*dev)->close(); return 4; }
            std::vector<std::byte> buf(4096);
            auto r = st->read(buf, pl::Deadline::from_ms(opt.timeout_ms));
            (void)(*dev)->close();
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = r.has_value();
            if (r) {
                std::string text(reinterpret_cast<const char*>(buf.data()), *r);
                out["bytes"] = static_cast<int64_t>(*r);
                out["text"] = text;
                print_result(out, opt.json_output, text);
                return 0;
            }
            out["error"] = r.error().message;
            print_result(out, opt.json_output, "ERROR: " + r.error().message);
            return 1;
        }
        if (cmd == "monitor") {
            uint32_t wait_ms = opt.positional.size() >= 3 ? static_cast<uint32_t>(std::strtoul(opt.positional[2].c_str(), nullptr, 10)) : 200u;
            auto lines = session.poll_monitor(wait_ms);
            (void)(*dev)->close();
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = lines.has_value();
            pl::JsonValue arr = pl::JsonValue::array();
            std::ostringstream human;
            if (lines) {
                for (const auto& l : *lines) { arr.push_back(l); human << l << "\n"; }
            }
            out["events"] = std::move(arr);
            print_result(out, opt.json_output, human.str());
            return 0;
        }
    }

    if (cmd == "download") {
        if (opt.positional.size() < 3) { print_usage(); return 2; }
        std::ifstream f(opt.positional[2], std::ios::binary);
        if (!f) { std::cerr << "Cannot open file: " << opt.positional[2] << "\n"; return 2; }
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        ResolvedVirtualDevice rv;
        std::string rerr;
        std::string rcode;
        int rrc = resolve_target_or_virtual(opt.positional[1], opt, sim_hub, rv, rerr, rcode);
        if (rrc != 0) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = rerr; err["error_code"] = rcode;
            print_result(err, opt.json_output, "ERROR: " + rerr);
            return rrc;
        }
        auto dev = registry.create_from_uri(rv.uri);
        if (!dev || !(*dev)->open(pl::Deadline::from_ms(opt.timeout_ms))) return 1;
        pl::DeviceSession session(**dev, pl::ProfileSessionConfig{}, &diag);
        pl::BulkDownloadOptions dopts;
        dopts.chunk_bytes = 1024;
        uint32_t crc = pl::ReferenceLabelPrinter::crc32_ieee(bytes);
        char hdr[128];
        std::snprintf(hdr, sizeof(hdr), "@FWBEGIN %zu %08X", bytes.size(), crc);
        auto res = session.bulk_download(hdr, std::span<const std::byte>(reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()),
                                         dopts, pl::Deadline::from_ms(opt.timeout_ms));
        (void)(*dev)->close();
        (void)persist_resolved_virtual(rv, sim_hub, opt.fault_state_path.empty());
        if (!res) return 1;
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        if (rv.is_named) out["device"] = rv.name;
        out["bytes_sent"] = static_cast<int64_t>(res->bytes_sent);
        out["chunks_sent"] = static_cast<int64_t>(res->chunks_sent);
        print_result(out, opt.json_output, "Downloaded " + std::to_string(res->bytes_sent) + " bytes in " + std::to_string(res->chunks_sent) + " chunks");
        return 0;
    }

    if (cmd == "simulate") {
        uint16_t port = opt.positional.size() >= 2 ? static_cast<uint16_t>(std::strtoul(opt.positional[1].c_str(), nullptr, 10)) : 0u;
        uint32_t run_ms = opt.positional.size() >= 3 ? static_cast<uint32_t>(std::strtoul(opt.positional[2].c_str(), nullptr, 10)) : 500u;
        std::string bind_ip = opt.positional.size() >= 4 ? opt.positional[3] : "127.0.0.1";
        /* Host safety: allow binding strictly to loopback or RFC 5737 test subnets */
        bool allowed_bind = (bind_ip == "127.0.0.1") ||
                            bind_ip.starts_with("192.0.2.") ||
                            bind_ip.starts_with("198.51.100.") ||
                            bind_ip.starts_with("203.0.113.");
        if (!allowed_bind) {
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = false;
            out["error"] = "simulate bind_ip must be 127.0.0.1 or an RFC 5737 test-net address";
            print_result(out, opt.json_output, out.dump(2));
            return 2;
        }
        pl::ReferenceTcpServer srv(sim_hub->reference_printer);
        auto p = srv.start(port, bind_ip);
        if (!p) return 1;
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        out["fidelity"] = "V2";
        out["endpoint"] = "127.0.0.1:" + std::to_string(*p);
        out["run_ms"] = static_cast<int64_t>(run_ms);
        std::this_thread::sleep_for(std::chrono::milliseconds(run_ms));
        srv.stop();
        print_result(out, opt.json_output, "Ran V2 Reference Label Printer TCP host on 127.0.0.1:" + std::to_string(*p));
        return 0;
    }

    if (cmd == "verify") {
        pl::JsonValue out = pl::JsonValue::object();
        pl::JsonValue suites = pl::JsonValue::array();
        bool all_ok = true;

        auto r_ser = pl::run_provider_conformance(registry, "serial", "sim-serial:ref-lp1@115200,8N1,none", "serial:");
        suites.push_back(r_ser.to_json());
        if (!r_ser.all_passed()) all_ok = false;

        auto r_eth = pl::run_provider_conformance(registry, "ethernet", "sim-tcp:192.0.2.10:9100", "tcp:[invalid");
        suites.push_back(r_eth.to_json());
        if (!r_eth.all_passed()) all_ok = false;

        auto r_usb = pl::run_provider_conformance(registry, "usb", "sim-usb:usbprint:ref-lp1", "usb:");
        suites.push_back(r_usb.to_json());
        if (!r_usb.all_passed()) all_ok = false;

        auto r_par = pl::run_provider_conformance(registry, "parallel", "sim-parallel:LPT1", "parallel:", false);
        suites.push_back(r_par.to_json());
        if (!r_par.all_passed()) all_ok = false;

        auto r_bt = pl::run_provider_conformance(registry, "bluetooth", "bt:02:50:4C:00:00:01", "bt:");
        suites.push_back(r_bt.to_json());
        if (!r_bt.all_passed()) all_ok = false;

        auto r_wifi = pl::run_provider_conformance(registry, "wifi", "sim-wifi:vradio0", "wifi:", false);
        suites.push_back(r_wifi.to_json());
        if (!r_wifi.all_passed()) all_ok = false;

        /* Also verify dynamically loaded --plugin providers (e.g., rfc2217 or custom kits) */
        if (registry.find_by_kind("rfc2217").has_value()) {
            auto r_rfc = pl::run_provider_conformance(registry, "rfc2217", "sim-rfc2217:192.0.2.10:2217@115200,8N1,none", "rfc2217:");
            suites.push_back(r_rfc.to_json());
            if (!r_rfc.all_passed()) all_ok = false;
        }
        for (const auto& p : registry.list_providers()) {
            if (!p.dynamic_plugin || p.transport_kind == "rfc2217") continue;
            if (p.uri_schemes.empty()) continue;
            std::string valid_uri;
            if (opt.positional.size() >= 2 && !opt.positional[1].empty()) {
                valid_uri = opt.positional[1];
            } else {
                std::string scheme = p.uri_schemes[0];
                for (const auto& s : p.uri_schemes) {
                    if (s.rfind("sim-", 0) == 0) {
                        scheme = s;
                        break;
                    }
                }
                valid_uri = scheme + ":conformance-test";
            }
            std::string invalid_uri;
            if (opt.positional.size() >= 3) {
                invalid_uri = opt.positional[2];
            } else {
                std::string bad_scheme = p.uri_schemes[0];
                for (const auto& s : p.uri_schemes) {
                    if (s.rfind("sim-", 0) != 0) {
                        bad_scheme = s;
                        break;
                    }
                }
                invalid_uri = bad_scheme + ":";
            }
            bool expect_reply = std::find(p.capabilities.begin(), p.capabilities.end(), "stream") != p.capabilities.end();
            auto r_dyn = pl::run_provider_conformance(registry, p.transport_kind, valid_uri, invalid_uri, expect_reply);
            suites.push_back(r_dyn.to_json());
            if (!r_dyn.all_passed()) all_ok = false;
        }

        out["ok"] = all_ok;
        out["suites"] = std::move(suites);
        print_result(out, opt.json_output, all_ok ? "All conformance suites PASSED." : "Conformance failures detected.");
        return all_ok ? 0 : 3;
    }

    if (cmd == "benchmark") {
        size_t iters = opt.positional.size() >= 2 ? static_cast<size_t>(std::strtoull(opt.positional[1].c_str(), nullptr, 10)) : 500u;
        if (iters == 0 || iters > 100000) iters = 500u;
        auto dev = registry.create_from_uri("sim-tcp:192.0.2.10:9100");
        if (!dev || !(*dev)->open(pl::Deadline::from_ms(1000))) return 1;
        pl::ProfileSessionConfig scfg;
        scfg.idle_gap_ms = 1;
        pl::DeviceSession sess(**dev, scfg);
        auto t0 = std::chrono::steady_clock::now();
        for (size_t i = 0; i < iters; ++i) {
            auto r = sess.send_command("@ID?", true, pl::Deadline::from_ms(500));
            if (!r) { (void)(*dev)->close(); return 1; }
        }
        auto dt_us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
        (void)(*dev)->close();
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        out["label"] = "simulated_v1_in_process";
        out["iterations"] = static_cast<int64_t>(iters);
        out["total_us"] = dt_us;
        out["mean_us"] = static_cast<double>(dt_us) / static_cast<double>(iters);
        print_result(out, opt.json_output, "Simulated V1 benchmark: " + std::to_string(iters) + " ops in " + std::to_string(dt_us) + " us");
        return 0;
    }

    if (cmd == "doctor") {
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        out["sdk_version"] = pl_sdk_version();
        out["c_abi_version"] = static_cast<int64_t>(pl_abi_version());
        out["providers_registered"] = static_cast<int64_t>(registry.list_providers().size());
        out["profiles_loaded"] = static_cast<int64_t>(profiles.list().size());
        out["fidelity_note"] = "V1/V2 active on host; native Windows drivers require WDK + test VM; physical hardware untouched.";
        print_result(out, opt.json_output, "PeripheralLink doctor: OK (" + std::to_string(registry.list_providers().size()) + " providers, " + std::to_string(profiles.list().size()) + " profiles)");
        return 0;
    }

    /* Subcommands: record, replay, named virtual devices, and fault injection */
    if (cmd == "record") {
        if (opt.positional.size() < 2) { print_usage(); return 2; }
        const std::string& out_path = opt.positional[1];
        const std::string target = opt.positional.size() >= 3 ? opt.positional[2] : "sim-tcp:192.0.2.10:9100";
        const uint64_t sim_seed = 42;
        // With --proxy a ready line comes first, so every JSON object takes one line.
        const auto print = [&](const pl::JsonValue& j, const std::string& text) {
            if (opt.proxy && opt.json_output) {
                std::cout << j.dump(-1) << "\n" << std::flush;
            } else {
                print_result(j, opt.json_output, text);
            }
        };
        const auto fail = [&](int exit_code, const std::string& message) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "record"; err["error"] = message;
            print(err, "ERROR: " + message);
            return exit_code;
        };

        // With --proxy another program asks the questions, at a port that takes the place of the device's own.
        const bool proxy_tcp = !opt.serve_tcp_addr.empty();
        const bool proxy_udp = !opt.serve_udp_addr.empty();
        const int proxy_ports = (proxy_tcp ? 1 : 0) + (proxy_udp ? 1 : 0) + (opt.serve_pty ? 1 : 0);
        BindAddress bind;
        if (opt.proxy || proxy_ports > 0) {
            if (!opt.proxy || proxy_ports != 1 || opt.positional.size() < 3) {
                return fail(2, "Usage: pl-cli record <recording> <uri|name> --proxy (--tcp <host:port> | --udp <host:port> | --pty)");
            }
            if (std::string error; !opt.serve_pty &&
                !parse_bind_address(proxy_udp ? "--udp" : "--tcp", proxy_udp ? opt.serve_udp_addr : opt.serve_tcp_addr, bind, error)) {
                return fail(2, error);
            }
#ifdef _WIN32
            if (opt.serve_pty) return fail(4, "--pty is supported on POSIX (Linux/macOS) only; use --tcp or --udp on Windows");
#endif
        }

        pl::DiagnosticsBus rec_diag(1024);
        auto rec_hub = pl::SimulationHub::create_default(sim_seed);
        ResolvedVirtualDevice rv;
        std::string rerr;
        std::string rcode;
        int rrc = resolve_target_or_virtual(target, opt, rec_hub, rv, rerr, rcode, false);
        if (rrc != 0) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "record";
            err["error"] = rerr; err["error_code"] = rcode;
            print(err, "ERROR: " + rerr);
            return rrc;
        }
        const std::string& uri = rv.uri;
        pl::ProviderRegistry rec_reg(rec_diag);
        register_all_builtin_providers(rec_reg, rec_hub);
        if (!opt.plugin_path.empty()) {
            auto plg = rec_reg.load_plugin(opt.plugin_path);
            if (!plg) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "record"; err["error"] = "Failed to load plugin: " + plg.error().message;
                print(err, "ERROR: failed to load plugin: " + plg.error().message);
                return 1;
            }
        }

        std::vector<std::string> cmds;
        if (!opt.commands_file.empty()) {
            std::ifstream cf(opt.commands_file, std::ios::binary);
            if (!cf) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "record";
                err["error"] = "Cannot open commands file: " + opt.commands_file;
                print(err, "ERROR: cannot open commands file: " + opt.commands_file);
                return 2;
            }
            std::string line;
            while (std::getline(cf, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
                if (line.empty()) continue;
                cmds.push_back(line + "\r\n");
            }
            if (cmds.empty()) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "record";
                err["error"] = "Commands file contains no commands: " + opt.commands_file;
                print(err, "ERROR: commands file is empty: " + opt.commands_file);
                return 2;
            }
        } else {
            cmds = {
                "@ID?\r\n",
                "@STAT?\r\n",
                "@SET media.darkness=22\r\n",
                "@GET media.darkness\r\n",
                "@PRINT 2\r\n",
                "@STAT?\r\n"
            };
        }

        auto dev = rec_reg.create_from_uri(uri);
        if (!dev) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "record"; err["error"] = dev.error().message;
            print(err, "ERROR: " + dev.error().message);
            return 1;
        }
        auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms));
        if (!op) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "record"; err["error"] = op.error().message;
            print(err, "ERROR: " + op.error().message);
            return 1;
        }
        auto* stream = (*dev)->as_stream();
        auto* dgram = stream ? nullptr : (*dev)->as_datagram();
        if (!stream && !dgram) {
            (void)(*dev)->close();
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "record"; err["error"] = "Target URI does not expose a stream or datagram interface";
            print(err, "ERROR: Target URI does not expose a stream or datagram interface");
            return 1;
        }

        pl::TrafficRecorder recorder(SIZE_MAX);
        recorder.set_redact_credentials(!opt.keep_credentials);
        pl::SessionMetadata meta;
        meta.format_version = 1;
        meta.target_uri = rv.is_named ? rv.name : uri;
        meta.profile_id = opt.profile_id;
        meta.sim_seed = sim_seed;
        meta.sdk_version = pl_sdk_version();
        std::string entries_sha;
        std::string payload_sha;
        /* What every recording reports, once it is saved. */
        const auto saved_result = [&](size_t tx_total, size_t rx_total) {
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "record";
            out["file"] = out_path;
            if (rv.is_named) out["device"] = rv.name;
            out["uri"] = uri;
            out["profile_id"] = opt.profile_id;
            out["sim_seed"] = static_cast<int64_t>(sim_seed);
            out["entries"] = static_cast<int64_t>(recorder.size());
            out["tx_bytes"] = static_cast<int64_t>(tx_total);
            out["rx_bytes"] = static_cast<int64_t>(rx_total);
            out["entries_sha256"] = entries_sha;
            out["payload_sha256"] = payload_sha;
            return out;
        };

        if (opt.proxy) {
            const std::string transport = proxy_udp ? "udp" : proxy_tcp ? "tcp" : "pty";
            DevicePort device(**dev, opt.timeout_ms);
            if (device.keeps_datagrams() != proxy_udp) {
                return fail(2, proxy_udp ? "The device takes a stream of bytes; use --tcp or --pty"
                                         : "The device takes datagrams; use --udp");
            }
            // An hour of traffic must not be lost to a wrong path.
            std::error_code ignored;
            const bool existed = std::filesystem::exists(out_path, ignored);
            if (!std::ofstream(out_path, std::ios::binary | std::ios::app)) return fail(2, "Cannot write to " + out_path);
            const auto fail_empty = [&](const std::string& message) {
                if (!existed) std::filesystem::remove(out_path, ignored);
                return fail(1, message);
            };

            std::string endpoint;
            std::string open_error;
            Socket port;
            if (opt.serve_pty) {
#ifndef _WIN32
                port = open_pty(endpoint, open_error);
#endif
            } else {
                port = open_server(proxy_udp ? SOCK_DGRAM : SOCK_STREAM, bind.net_ip, bind.port, 1, open_error);
                endpoint = bind.host + ":" + std::to_string(bind.port);
            }
            if (!port.is_open()) return fail_empty(open_error);
            finish_on_ctrl_c();
            if (opt.json_output) {
                pl::JsonValue rdy = pl::JsonValue::object();
                rdy["ok"] = true;
                rdy["command"] = "record";
                rdy["event"] = "ready";
                rdy["transport"] = transport;
                rdy["endpoint"] = endpoint;
                if (opt.serve_pty) {
                    rdy["pty_path"] = endpoint;
                } else {
                    rdy["host"] = bind.host;
                    rdy["port"] = static_cast<int64_t>(bind.port);
                }
                rdy["uri"] = uri;
                std::cout << rdy.dump(-1) << "\n" << std::flush;
            } else {
                std::cout << "RECORD_READY " << transport << "=" << endpoint << " device=" << uri << "\n" << std::flush;
            }

            std::unique_ptr<ProgramPort> program;
            const UdpProgramPort* udp_program = nullptr;
            const TcpProgramPort* tcp_program = nullptr;
            if (proxy_tcp) {
                Socket client;
                const auto until = opt.has_idle_timeout_ms ? Clock::now() + std::chrono::milliseconds(opt.idle_timeout_ms) : Clock::time_point::max();
                const Ready came = accept_client(port, until, client);
                if (came != Ready::Yes) return fail_empty(came == Ready::No ? "No program connected" : "accept() failed (" + socket_error_text() + ")");
                port.close();
                auto tcp = std::make_unique<TcpProgramPort>(std::move(client));
                tcp_program = tcp.get();
                program = std::move(tcp);
            } else if (proxy_udp) {
                auto udp = std::make_unique<UdpProgramPort>(std::move(port));
                udp_program = udp.get();
                program = std::move(udp);
            } else {
#ifndef _WIN32
                program = std::make_unique<PtyProgramPort>(std::move(port), endpoint);
#endif
            }

            ProxyLog log(recorder, rv.is_named ? rv.name : uri, uri, device.keeps_datagrams());
            const ProxyEnd end = run_proxy(*program, device, log, opt.timeout_ms, opt.idle_timeout_ms);
            log.finish_turn();
            // After the device has left, the program has as long to take the rest as the device has when the program leaves first.
            constexpr std::chrono::milliseconds kSecond{1000};
            const bool device_left = !end.device_open && end.program_has_all;
            const auto to_take_the_rest = device_left ? std::max(kSecond, std::chrono::milliseconds(opt.timeout_ms)) : kSecond;
            const size_t sent_too_late = end.by == "program" ? 0 : program->finish(to_take_the_rest);
            (void)(*dev)->close();
            if (recorder.size() == 0) return fail_empty(end.error.empty() ? "Nothing was recorded: no traffic came" : end.error);
            if (auto saved = recorder.export_verified_jsonl(out_path, meta, &entries_sha, &payload_sha); !saved) {
                return fail(1, saved.error().message);
            }

            const auto entries = recorder.filter();
            const auto redacted = std::ranges::count_if(entries, [](const pl::RecordedEntry& e) { return e.redacted; });
            pl::JsonValue out = saved_result(log.tx_bytes(), log.rx_bytes());
            out["ok"] = end.error.empty();
            out["event"] = "done";
            out["transport"] = transport;
            out["endpoint"] = endpoint;
            out["requests"] = static_cast<int64_t>(log.requests());
            out["ended_by"] = std::string(end.by);
            out["redacted_entries"] = static_cast<int64_t>(redacted);
            if (udp_program) out["ignored_other_sender_datagrams"] = static_cast<int64_t>(udp_program->ignored_other_sender());
            std::string summary = "Recorded " + std::to_string(log.requests()) + " requests (" + std::to_string(log.tx_bytes()) + " bytes to the device, " +
                                  std::to_string(log.rx_bytes()) + " back) to " + out_path + " (ended by " + std::string(end.by) + ")";
            std::string warning;
            if (redacted > 0) {
                warning = std::to_string(redacted) + " entries held credentials and were redacted: `serve` will not recognise "
                          "or repeat them. Record with --keep-credentials to keep them in the file.";
            }
            if (tcp_program && tcp_program->was_reset()) {
                if (!warning.empty()) warning += " ";
                warning += "The program closed its port without reading all that the device sent; what it sent last itself may be missing.";
            }
            if (sent_too_late > 0) {
                if (!warning.empty()) warning += " ";
                warning += "The program sent " + std::to_string(sent_too_late) + " more bytes after the recording had ended; they are not in it.";
            }
            if (end.device_still_sends) {
                if (!warning.empty()) warning += " ";
                warning += "The device was still sending when the recording ended. If it was still busy with the program's data, "
                           "record again with a longer --timeout than " + std::to_string(opt.timeout_ms) + " ms.";
            }
            if (!warning.empty()) {
                out["warning"] = warning;
                summary += "\nWARNING: " + warning;
            }
            if (!end.error.empty()) {
                out["error"] = end.error;
                summary = "ERROR: " + end.error + "\n" + summary;
            }
            print(out, summary);
            return end.error.empty() ? 0 : 1;
        }

        size_t tx_bytes = 0;
        size_t rx_bytes = 0;
        for (size_t i = 0; i < cmds.size(); ++i) {
            const std::string& c = cmds[i];
            std::string corr = "cli-rec-" + std::to_string(i + 1);
            std::span<const std::byte> tx(reinterpret_cast<const std::byte*>(c.data()), c.size());
            std::vector<uint8_t> rx;
            if (stream) {
                auto wr = stream->write(tx, pl::Deadline::from_ms(opt.timeout_ms));
                if (!wr || *wr != c.size()) {
                    (void)(*dev)->close();
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "record";
                    err["error"] = wr ? "Short write during record" : wr.error().message;
                    print_result(err, opt.json_output, "ERROR: write failed during record");
                    return 1;
                }
                tx_bytes += *wr;
                recorder.record(corr, "pl-ref-lp1", uri, pl::RecordDirection::Tx, "tx",
                                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(c.data()), c.size()));

                rx = read_reply_bytes(stream, opt.timeout_ms);
            } else {
                auto wr = dgram->send_to(tx, "", pl::Deadline::from_ms(opt.timeout_ms));
                if (!wr || *wr != c.size()) {
                    (void)(*dev)->close();
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "record";
                    err["error"] = wr ? "Short datagram send during record" : wr.error().message;
                    print_result(err, opt.json_output, "ERROR: datagram send failed during record");
                    return 1;
                }
                tx_bytes += *wr;
                recorder.record(corr, "pl-ref-lp1", uri, pl::RecordDirection::Tx, "tx",
                                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(c.data()), c.size()));

                std::vector<std::byte> rx_buf(65536u);
                auto rr = dgram->recv_from(rx_buf, pl::Deadline::from_ms(opt.timeout_ms));
                if (!rr || rr->first == 0) {
                    (void)(*dev)->close();
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "record";
                    err["error"] = rr ? ("Empty datagram reply for command index " + std::to_string(i + 1)) : rr.error().message;
                    print_result(err, opt.json_output, "ERROR: empty/failed datagram reply during record");
                    return 1;
                }
                rx.resize(rr->first);
                std::memcpy(rx.data(), rx_buf.data(), rr->first);
            }
            if (rx.empty()) {
                (void)(*dev)->close();
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "record";
                err["error"] = "Empty reply for command index " + std::to_string(i + 1);
                print_result(err, opt.json_output, "ERROR: empty reply during record");
                return 1;
            }
            rx_bytes += rx.size();
            recorder.record(corr, "pl-ref-lp1", uri, pl::RecordDirection::Rx, "rx", rx);
        }
        (void)(*dev)->close();

        auto exp = recorder.export_verified_jsonl(out_path, meta, &entries_sha, &payload_sha);
        if (!exp) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "record"; err["error"] = exp.error().message;
            print_result(err, opt.json_output, "ERROR: " + exp.error().message);
            return 1;
        }

        pl::JsonValue out = saved_result(tx_bytes, rx_bytes);
        out["commands"] = static_cast<int64_t>(cmds.size());
        print_result(out, opt.json_output,
                     "Recorded " + std::to_string(cmds.size()) + " exchanges to " + out_path + " (sha256=" + entries_sha + ")");
        return 0;
    }

    if (cmd == "replay") {
        if (opt.positional.size() < 2) { print_usage(); return 2; }
        const std::string& in_path = opt.positional[1];
        auto loaded = pl::TrafficRecorder::import_verified_jsonl(in_path);
        if (!loaded) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "replay";
            err["file"] = in_path;
            err["tampered"] = true;
            err["error"] = loaded.error().message;
            print_result(err, opt.json_output, "ERROR [TAMPERED/INVALID]: " + loaded.error().message);
            return 3;
        }

        const std::string target = opt.positional.size() >= 3 ? opt.positional[2] : loaded->meta.target_uri;
        pl::DiagnosticsBus rep_diag(1024);
        auto rep_hub = pl::SimulationHub::create_default(loaded->meta.sim_seed);
        ResolvedVirtualDevice rv;
        std::string rerr;
        std::string rcode;
        int rrc = resolve_target_or_virtual(target, opt, rep_hub, rv, rerr, rcode, false);
        if (rrc != 0) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "replay";
            err["error"] = rerr; err["error_code"] = rcode;
            print_result(err, opt.json_output, "ERROR: " + rerr);
            return rrc;
        }
        const std::string& uri = rv.uri;
        pl::ProviderRegistry rep_reg(rep_diag);
        register_all_builtin_providers(rep_reg, rep_hub);
        if (!opt.plugin_path.empty()) {
            auto plg = rep_reg.load_plugin(opt.plugin_path);
            if (!plg) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "replay"; err["error"] = "Failed to load plugin: " + plg.error().message;
                print_result(err, opt.json_output, "ERROR: failed to load plugin: " + plg.error().message);
                return 1;
            }
        }

        auto dev = rep_reg.create_from_uri(uri);
        if (!dev || !(*dev)->open(pl::Deadline::from_ms(opt.timeout_ms))) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "replay"; err["uri"] = uri;
            err["error"] = dev ? "Failed to open replay target URI" : dev.error().message;
            print_result(err, opt.json_output, "ERROR: failed to open replay target");
            return 1;
        }
        auto* stream = (*dev)->as_stream();
        auto* dgram = stream ? nullptr : (*dev)->as_datagram();
        if (!stream && !dgram) {
            (void)(*dev)->close();
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "replay"; err["error"] = "Replay target URI lacks stream or datagram interface";
            print_result(err, opt.json_output, "ERROR: replay target lacks stream or datagram interface");
            return 1;
        }

        std::vector<RecordedExchange> exchanges;
        if (std::string error; !group_exchanges(loaded->entries, dgram != nullptr, exchanges, error)) {
            (void)(*dev)->close();
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "replay"; err["file"] = in_path;
            err["error"] = error;
            print_result(err, opt.json_output, "ERROR: " + error);
            return 3;
        }

        size_t tx_bytes = 0;
        size_t rx_bytes = 0;
        size_t exchange_idx = 0;
        const auto mismatch = [&](size_t index, const std::vector<uint8_t>& reply, const std::vector<uint8_t>& live_rx) {
            (void)(*dev)->close();
            size_t first_diff_offset = 0;
            const size_t min_len = std::min(live_rx.size(), reply.size());
            while (first_diff_offset < min_len && live_rx[first_diff_offset] == reply[first_diff_offset]) {
                ++first_diff_offset;
            }
            const uint64_t last_seq = exchanges[index - 1].last_seq;
            const std::string detail = "exchange " + std::to_string(index) +
                                       ", byte offset " + std::to_string(first_diff_offset) +
                                       " (seq " + std::to_string(last_seq) + ")";
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "replay";
            err["file"] = in_path;
            err["uri"] = uri;
            err["byte_exact"] = false;
            err["mismatch_exchange"] = static_cast<int64_t>(index);
            err["mismatch_byte_offset"] = static_cast<int64_t>(first_diff_offset);
            err["mismatch_seq"] = static_cast<int64_t>(last_seq);
            err["expected_hex"] = bytes_to_hex_cli(reply);
            err["actual_hex"] = bytes_to_hex_cli(live_rx);
            err["error"] = "Replay byte mismatch at " + detail;
            print_result(err, opt.json_output, "ERROR: replay byte mismatch at " + detail);
            return 3;
        };
        // What is there before a request does not belong to it, but to the exchange before. Between exchanges this does not
        // wait: what comes later is compared with the next reply.
        const auto* datagrams = dynamic_cast<const pl::IStream*>(dgram); // IDatagram cannot tell what has come
        const auto surplus = [&](bool wait) -> std::optional<std::vector<uint8_t>> {
            if (!wait && !more_has_come(stream ? stream : datagrams)) return std::nullopt;
            std::vector<uint8_t> more;
            if (stream) {
                more = read_reply_bytes(stream, 100);
                if (more.empty()) return std::nullopt;
            } else {
                more.resize(65536u);
                const auto rr = dgram->recv_from(std::as_writable_bytes(std::span(more)), pl::Deadline::from_ms(100));
                if (!rr) return std::nullopt;
                more.resize(rr->first);
            }
            return more;
        };
        const auto surplus_after = [&](size_t index, const std::vector<uint8_t>& more) {
            const auto& reply = exchanges[index - 1].replies.back();
            auto live_rx = reply;
            live_rx.insert(live_rx.end(), more.begin(), more.end());
            return mismatch(index, reply, live_rx);
        };
        // A program can send several requests at once. The recording then holds one without a reply, and its answer among
        // those to a later one, or over a stream several requests before a reply. From there on, what is there early can
        // be right, and only the next reply shows it.
        bool can_be_early = false;
        std::vector<uint8_t> early; // over a stream: what has come of the next reply together with the one before
        for (const auto& ex : exchanges) {
            if (exchange_idx > 0) {
                can_be_early = can_be_early || exchanges[exchange_idx - 1].replies.empty();
                if (const auto more = can_be_early ? std::nullopt : surplus(false)) return surplus_after(exchange_idx, *more);
            }
            can_be_early = can_be_early || ex.several_requests;
            ++exchange_idx;
            const auto tx = std::as_bytes(std::span(ex.request));
            if (stream && !tx.empty()) {
                size_t sent = 0;
                pl::Result<size_t> wr{0};
                while (sent < tx.size() && (wr = stream->write(tx.subspan(sent), pl::Deadline::from_ms(opt.timeout_ms))) && *wr > 0) sent += *wr;
                if (sent != tx.size()) {
                    (void)(*dev)->close();
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "replay";
                    err["error"] = wr ? "Short write during replay" : wr.error().message;
                    print_result(err, opt.json_output, "ERROR: write failed during replay");
                    return 1;
                }
            } else if (dgram) {
                auto wr = dgram->send_to(tx, "", pl::Deadline::from_ms(opt.timeout_ms));
                if (!wr || *wr != tx.size()) {
                    (void)(*dev)->close();
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "replay";
                    err["error"] = wr ? "Short datagram send during replay" : wr.error().message;
                    print_result(err, opt.json_output, "ERROR: datagram send failed during replay");
                    return 1;
                }
            }
            tx_bytes += tx.size();
            auto expected = ex.replies;
            // A reply that the recording does not hold shows up in front of the next one. After the last request nothing follows.
            const bool silence = expected.empty() && exchange_idx == exchanges.size();
            if (silence) expected.emplace_back();
            for (const auto& reply : expected) {
                std::vector<uint8_t> live_rx;
                if (stream && silence && !early.empty()) {
                    live_rx = early;
                } else if (stream) {
                    live_rx = read_reply_bytes(stream, opt.timeout_ms, &reply, can_be_early && !silence ? &early : nullptr);
                } else {
                    live_rx.resize(65536u);
                    auto rr = dgram->recv_from(std::as_writable_bytes(std::span(live_rx)), pl::Deadline::from_ms(opt.timeout_ms));
                    if (!rr && silence && rr.error().code == pl::ErrorCode::Timeout) break;
                    if (!rr) {
                        (void)(*dev)->close();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "replay";
                        err["error"] = rr.error().message;
                        print_result(err, opt.json_output, "ERROR: datagram receive failed during replay");
                        return 1;
                    }
                    live_rx.resize(rr->first);
                }
                rx_bytes += live_rx.size();
                // An empty datagram is an answer too.
                if (live_rx != reply || (dgram && silence)) return mismatch(exchange_idx, reply, live_rx);
            }
        }
        if (!early.empty()) return surplus_after(exchanges.size(), early);
        // After the last reply nothing follows that would show what comes late, and the recording holds no answer that could
        // still be early. Over a stream, a line end ends the reply.
        if (const auto& last = exchanges.back().replies; !last.empty()) {
            const bool wait = dgram || last.back().empty() || last.back().back() != '\n';
            if (const auto more = surplus(wait)) return surplus_after(exchanges.size(), *more);
        }
        (void)(*dev)->close();

        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        out["command"] = "replay";
        out["file"] = in_path;
        if (rv.is_named) out["device"] = rv.name;
        out["uri"] = uri;
        out["entries_verified"] = static_cast<int64_t>(loaded->entries.size());
        out["exchanges_replayed"] = static_cast<int64_t>(exchanges.size());
        out["tx_bytes"] = static_cast<int64_t>(tx_bytes);
        out["rx_bytes"] = static_cast<int64_t>(rx_bytes);
        out["byte_exact"] = true;
        out["entries_sha256"] = loaded->entries_sha256;
        out["payload_sha256"] = loaded->payload_sha256;
        print_result(out, opt.json_output,
                     "Replay PASSED byte-for-byte (" + std::to_string(exchanges.size()) + " exchanges, " + std::to_string(rx_bytes) + " rx bytes)");
        return 0;
    }

    if (cmd == "serve") {
        size_t client_no = 0; // the client being served, with --loop
        LinePrinter loop_results;
        auto emit_serve_result = [&](pl::JsonValue j, std::string_view human_summary) {
            std::string line(human_summary);
            if (client_no > 0) {
                j["client"] = static_cast<int64_t>(client_no);
                line = "Client " + std::to_string(client_no) + ": " + line;
            }
            if (opt.json_output) line = j.dump(-1);
            if (opt.loop) {
                loop_results.print(std::move(line), client_no > 0);
            } else {
                std::cout << line << "\n" << std::flush;
            }
        };

        if (opt.positional.size() < 2) {
            if (opt.json_output) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                err["command"] = "serve";
                err["error"] = "Usage: pl-cli serve <recording> (--tcp <host:port> | --udp <host:port> | --pty) [--loop [--count <n>]]";
                emit_serve_result(err, "");
            } else {
                print_usage();
            }
            return 2;
        }
        const bool use_tcp = !opt.serve_tcp_addr.empty();
        const bool use_udp = !opt.serve_udp_addr.empty();
        const bool use_pty = opt.serve_pty;
        const int mode_count = (use_tcp ? 1 : 0) + (use_udp ? 1 : 0) + (use_pty ? 1 : 0);
        if (mode_count != 1) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "serve";
            err["error"] = "Specify exactly one of --tcp <host:port>, --udp <host:port>, or --pty";
            emit_serve_result(err, "ERROR: specify exactly one of --tcp <host:port>, --udp <host:port>, or --pty");
            return 2;
        }
        if (opt.until_stdin_ends && !opt.loop) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "serve";
            err["error"] = "--until-stdin-ends needs --loop";
            emit_serve_result(err, "ERROR: --until-stdin-ends needs --loop");
            return 2;
        }
        const std::string& in_path = opt.positional[1];
        const uint32_t serve_timeout_ms = opt.has_timeout ? opt.timeout_ms : 10000u;

        // 1. Validate the recording BEFORE opening any port or PTY.
        auto loaded = pl::TrafficRecorder::import_verified_jsonl(in_path);
        if (!loaded) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "serve";
            err["file"] = in_path;
            err["tampered"] = true;
            err["error"] = loaded.error().message;
            emit_serve_result(err, "ERROR [TAMPERED/INVALID]: " + loaded.error().message);
            return 3;
        }

        std::vector<RecordedExchange> exchanges;
        if (std::string error; !group_exchanges(loaded->entries, use_udp, exchanges, error)) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
            err["error"] = error;
            emit_serve_result(err, "ERROR: " + error);
            return 3;
        }

        // 2. Validate transport arguments BEFORE opening any port or PTY.
        BindAddress bind;
        if (use_tcp || use_udp) {
            if (std::string error; !parse_bind_address(use_udp ? "--udp" : "--tcp", use_udp ? opt.serve_udp_addr : opt.serve_tcp_addr, bind, error)) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["error"] = error;
                emit_serve_result(err, "ERROR: " + error);
                return 2;
            }
        }
        for (size_t i = 0; use_udp && i < exchanges.size(); ++i) {
            const auto too_long = [](const std::vector<uint8_t>& payload) { return payload.size() > 65507u; };
            if (too_long(exchanges[i].request) || std::ranges::any_of(exchanges[i].replies, too_long)) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                err["error"] = "Recording exchange " + std::to_string(i + 1) + " exceeds maximum UDP payload size (65507 bytes)";
                emit_serve_result(err, "ERROR: recording payload exceeds maximum UDP datagram size (65507 bytes)");
                return 2;
            }
        }
#ifdef _WIN32
        if (use_pty) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "serve";
            err["error"] = "--pty is supported on POSIX (Linux/macOS) only; use --tcp or --udp on Windows";
            emit_serve_result(err, "ERROR: --pty is supported on POSIX (Linux/macOS) only; use --tcp or --udp on Windows");
            return 4;
        }
#endif

        if (opt.loop && use_pty && exchanges.front().request.empty()) {
            const std::string msg = "The recording begins with data from the device; with --loop over pty nothing tells when the next client is there to read it";
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
            err["error_code"] = "UNSUPPORTED";
            err["error"] = msg;
            emit_serve_result(err, "ERROR: " + msg);
            return 4;
        }

        const std::string serve_transport = use_udp ? "udp" : (use_tcp ? "tcp" : "pty");
        ServeFaults faults;
        for (const std::string& name : opt.serve_faults) {
            const ScenarioSpec* spec = find_scenario_by_name(name);
            if (!spec || !ServeFaults::supports(serve_transport, spec->kind)) {
                std::string msg = spec ? "Fault '" + name + "' cannot be shown over " + serve_transport
                                       : "Unknown fault '" + name + "'";
                msg += "; choose from:";
                for (const auto& s : kScenarios) {
                    if (ServeFaults::supports(serve_transport, s.kind)) msg += " " + std::string(s.name);
                }
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                if (spec) err["error_code"] = "UNSUPPORTED";
                err["error"] = msg;
                emit_serve_result(err, "ERROR: " + msg);
                return spec ? 4 : 2;
            }
            if (opt.loop && use_pty && spec->kind == pl::FaultKind::SurpriseRemoval) {
                const std::string msg = "Fault 'surprise_removal' cannot be shown over pty with --loop: a removed port does not come back under the same name";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                err["error_code"] = "UNSUPPORTED";
                err["error"] = msg;
                emit_serve_result(err, "ERROR: " + msg);
                return 4;
            }
            pl::FaultRule rule;
            rule.rule_id = name;
            rule.target_device = "*";
            rule.target_transport = "*";
            rule.kind = spec->kind;
            if (opt.has_probability_ppm) rule.probability_ppm = opt.probability_ppm;
            if (opt.has_delay_ms) rule.delay_ms = opt.delay_ms;
            if (opt.has_limit_bytes) rule.limit_bytes = opt.limit_bytes;
            if (opt.has_max_activations) rule.max_activations = opt.max_activations;
            faults.injector.add_rule(std::move(rule));
        }

        // One client: the time limits the whole session. With --loop it starts again with every client, every exchange,
        // and whatever part of a request arrives or of a reply the client takes, so it limits each wait for the next part.
        // What the device itself takes for a late reply does not count.
        // What the system has buffered of a reply counts as taken.
        auto deadline_end = Clock::now() + std::chrono::milliseconds(serve_timeout_ms);
        auto renew_deadline = [&]() {
            if (opt.loop) deadline_end = Clock::now() + std::chrono::milliseconds(serve_timeout_ms);
            return deadline_end;
        };
        auto remaining_ms = [&]() -> int {
            auto now = Clock::now();
            if (now >= deadline_end || stop_requested()) return 0;
            return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline_end - now).count());
        };

        auto emit_ready = [&](const std::string& transport, const std::string& endpoint, uint16_t actual_port) {
            if (opt.json_output) {
                pl::JsonValue rdy = pl::JsonValue::object();
                rdy["ok"] = true;
                rdy["command"] = "serve";
                rdy["event"] = "ready";
                rdy["transport"] = transport;
                rdy["endpoint"] = endpoint;
                if (transport == "tcp" || transport == "udp") {
                    rdy["host"] = bind.host;
                    rdy["port"] = static_cast<int64_t>(actual_port);
                } else {
                    rdy["pty_path"] = endpoint;
                }
                rdy["exchanges"] = static_cast<int64_t>(exchanges.size());
                if (opt.loop) rdy["loop"] = true;
                std::cout << rdy.dump(-1) << "\n" << std::flush;
            } else {
                std::cout << "SERVE_READY " << transport << "=" << endpoint
                          << " exchanges=" << exchanges.size() << (opt.loop ? " loop=on" : "") << "\n" << std::flush;
            }
        };

        /* Holds a reply back. client_left(ms) waits that long, or less if the client leaves. False if it has left. */
        auto wait_before_reply = [&](uint32_t delay_ms, auto&& client_left) {
            // The device takes this time, not the client: with --loop it does not count.
            const auto late = Clock::now() + std::chrono::milliseconds(delay_ms);
            const auto until = opt.loop ? late : std::min(deadline_end, late);
            while (!stop_requested() && Clock::now() < until) {
                if (client_left(wait_slice_ms(until))) return false;
            }
            renew_deadline();
            return true;
        };
        /* A late reply over a socket cannot reach another client, so nothing needs to be watched. */
        auto only_wait = [](int wait_ms) {
            std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
            return false;
        };

        size_t clients_complete = 0;
        size_t faults_shown = 0;
        /* Once the client has seen a fault it may leave at any point; that ends the session without an error. */
        auto emit_done = [&](pl::JsonValue& out, const std::string& endpoint, size_t served, size_t tx_bytes, size_t rx_bytes) -> int {
            out["ok"] = true;
            out["command"] = "serve";
            out["event"] = "done";
            out["file"] = in_path;
            out["transport"] = serve_transport;
            out["endpoint"] = endpoint;
            out["exchanges_served"] = static_cast<int64_t>(served);
            out["tx_bytes_received"] = static_cast<int64_t>(tx_bytes);
            out["rx_bytes_sent"] = static_cast<int64_t>(rx_bytes);
            out["entries_sha256"] = loaded->entries_sha256;
            out["payload_sha256"] = loaded->payload_sha256;
            std::string summary = "Serve PASSED (" + serve_transport + ", " + std::to_string(served) + " exchanges, " +
                                  std::to_string(rx_bytes) + " reply bytes)";
            if (faults.active()) {
                const auto shown = activations_to_json(faults.injector);
                summary = "Serve ENDED (" + serve_transport + ", " + std::to_string(served) + " of " +
                          std::to_string(exchanges.size()) + " exchanges answered, " +
                          std::to_string(faults.injector.activations().size()) + " faults shown)";
                out["complete"] = served == exchanges.size();
                out["fault_activations"] = shown;
            }
            emit_serve_result(out, summary);
            if (served == exchanges.size()) ++clients_complete;
            return 0;
        };
        auto emit_mismatch = [&](pl::JsonValue& err, const std::string& msg) -> int {
            if (faults.active()) err["fault_activations"] = activations_to_json(faults.injector);
            emit_serve_result(err, "ERROR: " + msg);
            return 3;
        };
        /* The client has every reply of the recording, and asks for more. */
        auto emit_extra_request = [&](pl::JsonValue& err, const std::string& endpoint, const std::vector<uint8_t>& received) -> int {
            const std::string msg = "Unexpected request after the last exchange (" + std::to_string(exchanges.size()) + ")";
            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
            err["transport"] = serve_transport; err["endpoint"] = endpoint;
            err["extra_request"] = true;
            err["mismatch_exchange"] = static_cast<int64_t>(exchanges.size() + 1u);
            err["mismatch_byte_offset"] = int64_t{0};
            err["expected_hex"] = "";
            err["actual_hex"] = bytes_to_hex_cli(received);
            err["error"] = msg;
            return emit_mismatch(err, msg);
        };
        constexpr size_t kShownBytes = 256; // of an unexpected request

        bool write_timed_out = false;
        bool device_removed = false;
        bool client_here = false;
        bool server_failed = false; // no other client can be served
        constexpr int kNoClient = -1;
        /* Calls serve_client(last) for the one client, or with --loop for one after another. */
        auto serve_clients = [&](const std::string& endpoint, auto&& serve_client) -> int {
            if (!opt.loop) return serve_client(true);
            finish_on_ctrl_c();
            if (opt.until_stdin_ends) finish_when_stdin_ends();
#ifndef _WIN32
            // Whoever reads the results may leave before the device does.
            (void)std::signal(SIGPIPE, SIG_IGN);
#endif
            int worst = 0;
            size_t clients = 0;
            while (!stop_requested() && !server_failed && (!opt.has_count || clients < opt.count_opt)) {
                write_timed_out = device_removed = client_here = false;
                faults.begin_client();
                renew_deadline();
                client_no = clients + 1u;
                const int rc = serve_client(opt.has_count && client_no == opt.count_opt);
                client_no = 0;
                if (rc == kNoClient) break;
                ++clients;
                faults_shown += faults.injector.activations().size();
                worst = std::max(worst, rc);
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = worst == 0;
            out["command"] = "serve";
            out["event"] = "loop_done";
            out["file"] = in_path;
            out["transport"] = serve_transport;
            out["endpoint"] = endpoint;
            out["clients"] = static_cast<int64_t>(clients);
            out["clients_complete"] = static_cast<int64_t>(clients_complete);
            if (faults.active()) out["faults_shown"] = static_cast<int64_t>(faults_shown);
            if (const size_t dropped = loop_results.dropped(); dropped > 0) out["results_dropped"] = static_cast<int64_t>(dropped);
            emit_serve_result(out, "Serve ENDED (" + serve_transport + ", " + std::to_string(clients) + " clients, " +
                                       std::to_string(clients_complete) + " got every reply)");
            // A write into a full pipe cannot be interrupted. The rest of the output is lost, the exit code is not.
            if (!loop_results.finish()) std::_Exit(worst);
            return worst;
        };
        /* after_last() returns what the client sends after the last exchange, as long as the device still listens. */
        auto serve_exchanges = [&](auto&& read_some, auto&& write_all, auto&& client_left, auto&& after_last, const std::string& transport, const std::string& endpoint) -> int {
            size_t tx_bytes = 0;
            size_t rx_bytes = 0;
            auto finish = [&](size_t served) {
                pl::JsonValue out = pl::JsonValue::object();
                return emit_done(out, endpoint, served, tx_bytes, rx_bytes);
            };
            // Best-effort brief drain so error message shows full unexpected frame.
            // A terminal hands what is left of it to the next client, so with --loop it is read to its end.
            const auto read_rest = [&](std::vector<uint8_t>& received) {
                const bool read_all = opt.loop && transport == "pty";
                while ((read_all || received.size() < kShownBytes) && remaining_ms() > 0) {
                    uint8_t extra[64];
                    const size_t room = kShownBytes - std::min(received.size(), kShownBytes);
                    const auto drain_until = std::min(deadline_end, Clock::now() + std::chrono::milliseconds(30));
                    int en = read_some(extra, read_all ? sizeof(extra) : std::min(sizeof(extra), room), drain_until);
                    if (en <= 0) break;
                    received.insert(received.end(), extra, extra + std::min(static_cast<size_t>(en), room));
                }
            };
            for (size_t idx = 0; idx < exchanges.size(); ++idx) {
                renew_deadline();
                const size_t exchange_idx = idx + 1u;
                const auto& expected = exchanges[idx].request;
                std::vector<uint8_t> received;
                received.reserve(expected.size());

                while (received.size() < expected.size()) {
                    const int wait_ms = remaining_ms();
                    if (!client_here && stop_requested()) return kNoClient;
                    if (wait_ms <= 0 && faults.shown()) return finish(idx);
                    if (wait_ms <= 0) {
                        const size_t off = received.size();
                        const std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                                ", byte offset " + std::to_string(off) +
                                                (stop_requested() ? " (stopped)" : " (timed out waiting for request)");
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = transport; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(off);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(received);
                        if (!stop_requested()) err["timed_out"] = true;
                        err["error"] = msg;
                        emit_serve_result(err, "ERROR: " + msg);
                        return 3;
                    }
                    uint8_t buf[1024];
                    const size_t want = std::min<size_t>(sizeof(buf), expected.size() - received.size());
                    const int n = read_some(buf, want, deadline_end);
                    if (n <= 0 && !client_here && stop_requested()) return kNoClient;
                    if (n <= 0 && faults.shown()) return finish(idx);
                    if (n <= 0) {
                        const size_t off = received.size();
                        const bool timed_out = remaining_ms() <= 0 && !stop_requested();
                        const std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                                ", byte offset " + std::to_string(off) +
                                                (n == 0 ? " (client closed early)" : stop_requested() ? " (stopped)" : " (read error/timeout)");
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = transport; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(off);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(received);
                        if (timed_out) err["timed_out"] = true;
                        err["error"] = msg;
                        emit_serve_result(err, "ERROR: " + msg);
                        return 3;
                    }
                    received.insert(received.end(), buf, buf + n);
                    for (size_t k = received.size() - static_cast<size_t>(n); k < received.size(); ++k) {
                        if (received[k] != expected[k]) {
                            read_rest(received);
                            const std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                                    ", byte offset " + std::to_string(k);
                            pl::JsonValue err = pl::JsonValue::object();
                            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                            err["transport"] = transport; err["endpoint"] = endpoint;
                            err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                            err["mismatch_byte_offset"] = static_cast<int64_t>(k);
                            err["expected_hex"] = bytes_to_hex_cli(expected);
                            err["actual_hex"] = bytes_to_hex_cli(received);
                            err["error"] = msg;
                            return emit_mismatch(err, msg);
                        }
                    }
                    renew_deadline();
                }
                tx_bytes += received.size();

                if (exchanges[idx].replies.empty()) continue;
                std::vector<uint8_t> reply = exchanges[idx].replies.front();
                ServeFaults::Delivery delivery;
                const auto action = faults.answer(transport, reply, delivery);
                if (action == ServeFaults::Answer::Disconnect) {
                    device_removed = true;
                    return finish(idx);
                }
                if (action == ServeFaults::Answer::NoReply) {
                    // The device keeps listening and says nothing until the client gives up.
                    uint8_t ignored[256];
                    while (read_some(ignored, sizeof(ignored), deadline_end) > 0) {}
                    return finish(idx);
                }
                if (!wait_before_reply(delivery.delay_ms, client_left)) return finish(idx);
                const size_t piece = delivery.piece_bytes > 0 ? delivery.piece_bytes : reply.size();
                bool written = true;
                for (size_t off = 0; written && off < reply.size(); off += piece) {
                    if (off > 0 && !wait_before_reply(5, client_left)) return finish(idx);
                    written = write_all(reply.data() + off, std::min(piece, reply.size() - off));
                }
                if (!written) {
                    const bool timed_out = !stop_requested() && (write_timed_out || remaining_ms() <= 0);
                    if (!timed_out && faults.shown()) return finish(idx);
                    const std::string msg = timed_out
                        ? ("Timed out writing recorded reply at exchange " + std::to_string(exchange_idx))
                        : ("Failed to write recorded reply at exchange " + std::to_string(exchange_idx));
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                    err["transport"] = transport; err["endpoint"] = endpoint;
                    err["timed_out"] = timed_out;
                    err["error"] = msg;
                    emit_serve_result(err, "ERROR: " + msg);
                    return 1;
                }
                rx_bytes += reply.size();
            }
            // After a fault the client may try again, or give up in its own way.
            if (std::vector<uint8_t> more = after_last(); !more.empty() && !faults.shown()) {
                read_rest(more);
                pl::JsonValue err = pl::JsonValue::object();
                return emit_extra_request(err, endpoint, more);
            }
            return finish(exchanges.size());
        };

        if (use_udp) {
            uint16_t actual_port = bind.port;
            std::string open_error;
            const Socket sock = open_server(SOCK_DGRAM, bind.net_ip, actual_port, 0, open_error);
            if (!sock.is_open()) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve";
                err["error"] = open_error + " on " + opt.serve_udp_addr;
                emit_serve_result(err, "ERROR: " + open_error + " on " + opt.serve_udp_addr);
                return 1;
            }
            const std::string endpoint = bind.host + ":" + std::to_string(actual_port);
            emit_ready("udp", endpoint, actual_port);

            // The last datagram that came. With --loop it can end one client's session and begin the next one's.
            std::vector<uint8_t> dgram_buf(65536u);
            int dgram_len = 0;
            sockaddr_in src{};
            bool next_client_called = false;

            enum class RecvResult { Datagram, Nothing, PollFailed, RecvFailed };
            std::string recv_error;
            auto receive_datagram = [&](Clock::time_point until) -> RecvResult {
                const Ready ready = wait_socket(sock, false, until);
                if (ready != Ready::Yes) return ready == Ready::No ? RecvResult::Nothing : RecvResult::PollFailed;
                socklen_t srclen = sizeof(src);
                const auto n = ::recvfrom(sock, reinterpret_cast<char*>(dgram_buf.data()),
                                          static_cast<int>(dgram_buf.size()), 0, reinterpret_cast<sockaddr*>(&src), &srclen);
                if (n < 0) {
                    if (const int error = socket_error(); try_again(error) || other_side_gone(error)) return RecvResult::Nothing;
                    recv_error = socket_error_text();
                    return RecvResult::RecvFailed;
                }
                dgram_len = static_cast<int>(n);
                return RecvResult::Datagram;
            };
            const auto datagram_is = [&](const std::vector<uint8_t>& payload) {
                return payload.size() == static_cast<size_t>(dgram_len) &&
                       std::equal(payload.begin(), payload.end(), dgram_buf.begin());
            };
            constexpr std::chrono::milliseconds kQuiet{1000};

            return serve_clients(endpoint, [&](bool last) -> int {
                sockaddr_in locked_peer{};
                auto last_heard = Clock::now();
                uint64_t ignored_other_sender = 0;
                uint64_t repeated_requests = 0;
                std::vector<uint8_t> unmatched_first;
                size_t tx_bytes = 0;
                size_t rx_bytes = 0;
                std::vector<bool> answered(exchanges.size()); // exchanges whose reply has been sent
                const auto from_peer = [&]() {
                    return src.sin_addr.s_addr == locked_peer.sin_addr.s_addr && src.sin_port == locked_peer.sin_port;
                };
                const auto starts_next_client = [&]() { return !last && datagram_is(exchanges.front().request); };

                enum class SendResult { Ok, NotSent, TimedOut, Failed };
                auto send_to_peer = [&](const std::vector<uint8_t>& reply) -> SendResult {
                    while (true) {
                        const Ready ready = wait_socket(sock, true, deadline_end);
                        if (ready != Ready::Yes) return ready == Ready::No ? SendResult::TimedOut : SendResult::Failed;
                        const auto sn = ::sendto(sock, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()), 0,
                                                 reinterpret_cast<const sockaddr*>(&locked_peer), sizeof(locked_peer));
                        if (sn < 0 && try_again(socket_error())) continue;
                        return sn >= 0 && static_cast<size_t>(sn) == reply.size() ? SendResult::Ok : SendResult::Failed;
                    }
                };
                auto answer_exchange = [&](size_t idx) -> SendResult {
                    bool all_sent = true;
                    size_t bytes = 0;
                    for (std::vector<uint8_t> reply : exchanges[idx].replies) {
                        ServeFaults::Delivery delivery;
                        if (faults.answer("udp", reply, delivery) != ServeFaults::Answer::Send) {
                            all_sent = false;
                            continue;
                        }
                        (void)wait_before_reply(delivery.delay_ms, only_wait);
                        if (const SendResult sent = send_to_peer(reply); sent != SendResult::Ok) return sent;
                        renew_deadline();
                        bytes += reply.size();
                    }
                    if (!all_sent) return SendResult::NotSent;
                    if (!answered[idx]) {
                        answered[idx] = true;
                        rx_bytes += bytes;
                    }
                    return SendResult::Ok;
                };
                auto finish = [&]() {
                    pl::JsonValue out = pl::JsonValue::object();
                    out["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                    out["repeated_requests_answered"] = static_cast<int64_t>(repeated_requests);
                    return emit_done(out, endpoint, static_cast<size_t>(std::count(answered.begin(), answered.end(), true)),
                                     tx_bytes, rx_bytes);
                };
                auto send_failed = [&](SendResult result, size_t exchange_idx) -> int {
                    const bool timed_out = !stop_requested() && result == SendResult::TimedOut;
                    const std::string msg = (timed_out ? "Timed out sending recorded UDP reply at exchange "
                                                       : "Failed to send recorded UDP reply at exchange ") +
                                            std::to_string(exchange_idx);
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                    err["transport"] = "udp"; err["endpoint"] = endpoint;
                    err["timed_out"] = timed_out;
                    err["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                    err["error"] = msg;
                    emit_serve_result(err, "ERROR: " + msg);
                    return 1;
                };

                // The request did not come. Names the datagram that came instead, if there was one.
                auto no_request = [&](size_t idx, const std::string& why, bool timed_out) -> int {
                    const auto& expected = exchanges[idx].request;
                    const size_t first_diff = static_cast<size_t>(
                        std::mismatch(unmatched_first.begin(), unmatched_first.end(), expected.begin(), expected.end()).first -
                        unmatched_first.begin());
                    const std::string msg = "Unexpected request at exchange " + std::to_string(idx + 1u) +
                                            ", byte offset " + std::to_string(first_diff) + " (" + why + ")";
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                    err["transport"] = "udp"; err["endpoint"] = endpoint;
                    err["mismatch_exchange"] = static_cast<int64_t>(idx + 1u);
                    err["mismatch_byte_offset"] = static_cast<int64_t>(first_diff);
                    err["expected_hex"] = bytes_to_hex_cli(expected);
                    err["actual_hex"] = bytes_to_hex_cli(unmatched_first);
                    if (timed_out) err["timed_out"] = true;
                    err["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                    err["error"] = msg;
                    emit_serve_result(err, "ERROR: " + msg);
                    return 3;
                };

                for (size_t idx = 0; idx < exchanges.size(); ++idx) {
                    renew_deadline();
                    const size_t exchange_idx = idx + 1u;
                    const auto& expected = exchanges[idx].request;

                    while (true) {
                        // With --loop the next client may come at any time.
                        const bool nobody_yet = !client_here && ignored_other_sender == 0;
                        if (nobody_yet && stop_requested()) return kNoClient;
                        const auto until = opt.loop && nobody_yet ? Clock::time_point::max() : deadline_end;
                        if (stop_requested() || Clock::now() >= until) {
                            if (faults.shown()) return finish();
                            if (nobody_yet) {
                                pl::JsonValue err = pl::JsonValue::object();
                                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                                err["transport"] = "udp"; err["endpoint"] = endpoint;
                                err["timed_out"] = true;
                                err["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                                err["error"] = "Timed out waiting for UDP client datagram";
                                emit_serve_result(err, "ERROR: timed out waiting for UDP client datagram");
                                return 1;
                            }
                            return no_request(idx, stop_requested() ? "stopped" : "timed out waiting for datagram", !stop_requested());
                        }
                        const RecvResult got = std::exchange(next_client_called, false) ? RecvResult::Datagram : receive_datagram(until);
                        if (got == RecvResult::Nothing) continue;
                        if (got != RecvResult::Datagram) {
                            server_failed = true;
                            const std::string msg = got == RecvResult::PollFailed ? "UDP poll read error" : "UDP recvfrom() failed";
                            pl::JsonValue err = pl::JsonValue::object();
                            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                            err["transport"] = "udp"; err["endpoint"] = endpoint;
                            err["error"] = msg + (got == RecvResult::PollFailed ? "" : " (" + recv_error + ")");
                            emit_serve_result(err, "ERROR: " + msg);
                            return 1;
                        }
                        if (!client_here) {
                            // The client is the first sender whose datagram is the recording's first request.
                            if (nobody_yet) renew_deadline();
                            if (!datagram_is(expected)) {
                                unmatched_first.assign(dgram_buf.begin(), dgram_buf.begin() + dgram_len);
                                ++ignored_other_sender;
                                continue;
                            }
                            renew_deadline();
                            locked_peer = src;
                            client_here = true;
                            unmatched_first.clear();
                        } else if (!from_peer()) {
                            // A client that has been quiet for a second gives way to the next one.
                            if (starts_next_client() && Clock::now() - last_heard >= kQuiet) {
                                next_client_called = true;
                                return faults.shown() ? finish() : no_request(idx, "another client began", false);
                            }
                            ++ignored_other_sender;
                            continue;
                        } else if (idx > 0 && !datagram_is(expected) && datagram_is(exchanges[idx - 1].request)) {
                            // The client asks again, for example because the reply was lost.
                            const SendResult again = answer_exchange(idx - 1);
                            last_heard = Clock::now();
                            if (again == SendResult::TimedOut || again == SendResult::Failed) return send_failed(again, idx);
                            if (again == SendResult::Ok) ++repeated_requests;
                            continue;
                        }
                        last_heard = Clock::now();
                        break;
                    }

                    const size_t recv_sz = static_cast<size_t>(dgram_len);
                    if (recv_sz != expected.size() ||
                        (recv_sz > 0 && std::memcmp(dgram_buf.data(), expected.data(), recv_sz) != 0)) {
                        size_t first_diff = 0;
                        const size_t min_len = std::min(recv_sz, expected.size());
                        while (first_diff < min_len && dgram_buf[first_diff] == expected[first_diff]) {
                            ++first_diff;
                        }
                        std::vector<uint8_t> actual(dgram_buf.begin(), dgram_buf.begin() + static_cast<ptrdiff_t>(recv_sz));
                        const std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                                ", byte offset " + std::to_string(first_diff);
                        // The client may have started again from the beginning.
                        next_client_called = starts_next_client();
                        if (next_client_called && faults.shown()) return finish();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = "udp"; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(first_diff);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(actual);
                        err["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                        err["error"] = msg;
                        return emit_mismatch(err, msg);
                    }
                    tx_bytes += recv_sz;

                    const SendResult sent = answer_exchange(idx);
                    last_heard = Clock::now(); // a client that waits for a late reply is not quiet
                    if (sent == SendResult::TimedOut || sent == SendResult::Failed) return send_failed(sent, exchange_idx);
                }

                // The last reply can be lost too: answer that request again until the client has been quiet for a second.
                // If a fault held the reply back, the client has nothing yet and may ask again up to the deadline.
                // The first request of the next client also shows that this one is done.
                auto quiet_at = Clock::now() + kQuiet;
                while (true) {
                    const auto until = answered.back() ? std::min(quiet_at, deadline_end) : deadline_end;
                    if (stop_requested() || Clock::now() >= until) break;
                    const RecvResult got = receive_datagram(until);
                    if (got == RecvResult::Nothing) continue;
                    if (got != RecvResult::Datagram) break;
                    const bool repeated = from_peer() && datagram_is(exchanges.back().request);
                    if (!repeated && starts_next_client()) {
                        next_client_called = true;
                        break;
                    }
                    if (repeated) {
                        const SendResult again = answer_exchange(exchanges.size() - 1u);
                        if (again == SendResult::TimedOut || again == SendResult::Failed) break;
                        if (again == SendResult::Ok) ++repeated_requests;
                        quiet_at = Clock::now() + kQuiet;
                    } else if (!from_peer()) {
                        ++ignored_other_sender;
                    } else if (!faults.shown()) {
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                        const auto shown = static_cast<ptrdiff_t>(std::min(static_cast<size_t>(dgram_len), kShownBytes));
                        return emit_extra_request(err, endpoint, {dgram_buf.begin(), dgram_buf.begin() + shown});
                    }
                }

                return finish();
            });
        }

        if (use_tcp) {
            uint16_t actual_port = bind.port;
            std::string open_error;
            // With --loop the clients that come while another one is served wait for their turn.
            Socket srv = open_server(SOCK_STREAM, bind.net_ip, actual_port, opt.loop ? SOMAXCONN : 1, open_error);
            if (!srv.is_open()) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve";
                err["error"] = open_error + " on " + opt.serve_tcp_addr;
                emit_serve_result(err, "ERROR: " + open_error + " on " + opt.serve_tcp_addr);
                return 1;
            }
            const std::string endpoint = bind.host + ":" + std::to_string(actual_port);
            emit_ready("tcp", endpoint, actual_port);

            return serve_clients(endpoint, [&](bool last) -> int {
                Socket cli;
                const Ready came = accept_client(srv, opt.loop ? Clock::time_point::max() : deadline_end, cli);
                if (came == Ready::No && stop_requested()) return kNoClient;
                if (came != Ready::Yes) {
                    server_failed = true;
                    const std::string msg = came == Ready::No ? "Timed out waiting for TCP client connection" : "accept() failed";
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "serve"; err["endpoint"] = endpoint;
                    if (came == Ready::No) err["timed_out"] = true;
                    err["error"] = msg;
                    emit_serve_result(err, "ERROR: " + msg);
                    return 1;
                }
                if (last) srv.close();
                client_here = true;
                renew_deadline();
                // The pieces of a partial read leave at once.
                if (faults.active()) set_option(cli, IPPROTO_TCP, TCP_NODELAY, int{1});

                /* Tells the client that nothing more will come, and gives it a moment to leave. Returns what it sends instead. */
                bool finished = false;
                const auto finish_connection = [&]() {
                    finished = true;
                    finish_sending(cli);
                    std::vector<uint8_t> more(kShownBytes);
                    const int n = receive_some(cli, more.data(), more.size(), std::min(deadline_end, Clock::now() + std::chrono::milliseconds(150)));
                    more.resize(static_cast<size_t>(std::max(n, 0)));
                    return more;
                };
                const int rc = serve_exchanges(
                    [&](uint8_t* buf, size_t max_len, Clock::time_point until) { return receive_some(cli, buf, max_len, until); },
                    [&](const uint8_t* data, size_t len) -> bool {
                        const Sent sent = send_all(cli, data, len, deadline_end, renew_deadline);
                        write_timed_out = sent == Sent::TimedOut;
                        return sent == Sent::All;
                    },
                    only_wait, finish_connection, "tcp", endpoint);
                if (device_removed) {
                    reset_on_close(cli);
                } else if (rc == 0 && !finished) {
                    (void)finish_connection();
                }
                return rc;
            });
        }

#ifndef _WIN32
        std::string slave_path;
        std::string open_error;
        const Socket mfd = open_pty(slave_path, open_error);
        if (!mfd.is_open()) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "serve"; err["error"] = open_error;
            emit_serve_result(err, "ERROR: " + open_error);
            return 1;
        }
        PortWatch port_watch{slave_path};
        emit_ready("pty", slave_path, 0);

        RawPort raw_port{slave_path};
        uint64_t visit = 0; // that of the client being served, or served last
        const auto next_is_here = [&]() { return opt.loop && port_watch.begun() > visit; };
        bool unread_replies = false;
        // The client has closed the port. What it did not read is lost, as on a real port, and must not reach the next one.
        const auto forget_unread_replies = [&]() {
            if (!opt.loop || !std::exchange(unread_replies, false)) return;
#ifdef __linux__
            // Also what the terminal has not taken over yet. A next client that already waits would see the end of the
            // connection for a moment. Elsewhere this would drop what it has already sent.
            if (!next_is_here()) (void)::tcflush(mfd, TCOFLUSH);
#endif
            port_watch.not_a_visit(mfd, [&] {
                if (const int slave = ::open(slave_path.c_str(), O_RDONLY | O_NOCTTY | O_NONBLOCK); slave >= 0) {
                    drop_unread(slave);
                    ::close(slave);
                }
            });
        };
        // With --loop, what the terminal hands over in one piece can come from a client that has left and from the next one.
        std::vector<uint8_t> arrived;      // from the client being served, or from the next one if none is
        std::vector<uint8_t> next_arrived; // from the one after it, which has then taken over
        const auto read_all = [&]() -> bool {
            auto& into = next_arrived.empty() ? arrived : next_arrived;
            const size_t before = into.size();
            uint8_t buf[256];
            // More than a terminal holds, so a client that never stops sending does not keep the device here.
            for (int i = 0; i < 256; ++i) {
                const ssize_t n = ::read(mfd, buf, sizeof(buf));
                if (n <= 0) break;
                into.insert(into.end(), buf, buf + n);
            }
            port_watch.look(mfd);
            return into.size() > before;
        };
        /*
         * What a client has sent can come a moment after the news that it has left, and the next one speaks a moment after
         * it has come. So this reads until nothing has come for 20 ms. False if nothing came at all.
         */
        constexpr size_t kMost = 65536;
        const auto read_what_is_on_its_way = [&]() -> bool {
            bool any = false;
            for (int i = 0; i < 20 && arrived.size() < kMost; ++i) {
                struct pollfd pfd{mfd, POLLIN, 0};
                const int r = ::poll(&pfd, 1, 1);
                if (r > 0 && (pfd.revents & POLLIN) && read_all()) {
                    any = true;
                    i = 0;
                } else if (r > 0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            return any;
        };
        const auto begins_recording = [&](std::span<const uint8_t> data) {
            for (const auto& ex : exchanges) {
                const size_t n = std::min(data.size(), ex.request.size());
                if (!std::equal(ex.request.begin(), ex.request.begin() + static_cast<ptrdiff_t>(n), data.begin())) return false;
                data = data.subspan(n);
            }
            return data.empty();
        };
        /* Finds where the next client begins: with the first request of the recording. False if nothing shows it. */
        const auto split_off_next = [&](size_t from) -> bool {
            const std::span<const uint8_t> all(arrived);
            for (size_t i = from; i < all.size() && (i == 0 || all.size() - i >= exchanges.front().request.size()); ++i) {
                if (!begins_recording(all.subspan(i))) continue;
                next_arrived.assign(arrived.begin() + static_cast<ptrdiff_t>(i), arrived.end());
                arrived.resize(i);
                return true;
            }
            return false;
        };
        /*
         * To be called after read_what_is_on_its_way(). True if all of it is from clients that have left, because the one
         * that came last has sent nothing yet. Of one that sends very much at once, that is only known when it is done.
         */
        const auto next_is_silent = [&]() {
            port_watch.look(mfd);
            return port_watch.last_is_silent() && arrived.size() < kMost;
        };
        /* Something has arrived, and nobody is served: from which visit is it? */
        const auto begin_client = [&]() {
            if (port_watch.begun() > visit + 1u) {
                (void)read_what_is_on_its_way();
                if (next_is_silent()) visit = port_watch.begun() - 2u;
                // If it can all be from one client, that is the one that is still there and waits for its reply.
                else if (begins_recording(arrived)) visit = port_watch.begun() - 1u;
                else (void)split_off_next(1);
            }
            if (port_watch.begun() > visit) ++visit;
        };
        // Neither must the requests that it sent and that were not answered.
        const auto forget_unanswered_requests = [&]() {
            if (!opt.loop) return;
            (void)read_all();
            if (next_arrived.empty() && next_is_here()) {
                (void)read_what_is_on_its_way();
                if (!next_is_silent()) (void)split_off_next(0);
            }
            arrived.clear();
        };
        return serve_clients(slave_path, [&](bool last) -> int {
            if (!next_arrived.empty()) arrived = std::exchange(next_arrived, {});
            // Keep the PTY master open until the client closes the slave (or the session deadline
            // expires) so unread final reply bytes in the kernel PTY buffer are not discarded.
            // With --loop it stays open for the next client anyway.
            // Returns what the client sends instead; after a fault that is ignored.
            bool closed = false;
            const auto wait_for_close = [&]() {
                std::vector<uint8_t> more = std::exchange(arrived, {});
                if (!more.empty() && !faults.shown()) return more;
                more.clear();
                while (remaining_ms() > 0) {
                    struct pollfd pfd{mfd, POLLIN, 0};
                    const int r = ::poll(&pfd, 1, std::min(remaining_ms(), 100));
                    if (r < 0 && errno != EINTR) break;
                    if (r <= 0) continue;
                    if (pfd.revents & POLLIN) {
                        more.resize(kShownBytes);
                        const ssize_t n = ::read(mfd, more.data(), more.size());
                        more.resize(static_cast<size_t>(std::max<ssize_t>(n, 0)));
                        if (n > 0 && !faults.shown()) return more;
                        more.clear();
                        if (n > 0 || (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))) continue;
                        break;
                    }
                    if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) break;
                }
                closed = true;
                return more;
            };
            const int rc = serve_exchanges(
                [&](uint8_t* buf, size_t max_len, Clock::time_point until) -> int {
                    while (!stop_requested()) {
                        // With --loop the next client may come at any time. Only its first bytes tell that it asks something.
                        const bool nobody_yet = !client_here;
                        if (!arrived.empty()) {
                            if (nobody_yet) {
                                if (next_is_here()) forget_unread_replies();
                                begin_client();
                                renew_deadline();
                            }
                            const size_t n = std::min(max_len, arrived.size());
                            std::copy_n(arrived.begin(), n, buf);
                            arrived.erase(arrived.begin(), arrived.begin() + static_cast<ptrdiff_t>(n));
                            client_here = true;
                            unread_replies = true;
                            return static_cast<int>(n);
                        }
                        if (!next_arrived.empty()) {
                            forget_unread_replies();
                            return 0;
                        }
                        (void)raw_port.look(mfd);
                        int slice_ms = wait_slice_ms(opt.loop && nobody_yet ? Clock::time_point::max() : until);
                        // Only a look tells that a client has opened the port.
                        if (RawPort::kOpeningResetsMode && nobody_yet) slice_ms = std::min(slice_ms, 5);
                        struct pollfd pfd{mfd, POLLIN, 0};
                        const int r = port_watch.wait(pfd, slice_ms);
                        if (r < 0 && errno != EINTR) return -1;
                        if (opt.loop) {
                            const uint64_t ended = port_watch.ended();
                            bool more = r > 0 && (pfd.revents & POLLIN) && read_all();
                            if (next_is_here()) {
                                forget_unread_replies();
                                if (!nobody_yet || (!more && ended > visit)) more = read_what_is_on_its_way() || more;
                                if (more && !nobody_yet && !next_is_silent()) (void)split_off_next(0);
                                if (!more && !nobody_yet) return 0;
                                if (!more) visit = std::max(visit, ended); // those came and went without a word
                            }
                            if (more) continue;
                        }
                        if (r > 0 && (pfd.revents & POLLIN)) {
                            const ssize_t n = ::read(mfd, buf, max_len);
                            if (n > 0) {
                                if (nobody_yet) renew_deadline();
                                client_here = true;
                                unread_replies = true;
                                return static_cast<int>(n);
                            }
                            const bool closed = n == 0 || errno == EIO;
                            if (closed && !nobody_yet) forget_unread_replies();
                            if (n == 0 && !(opt.loop && nobody_yet)) return 0;
                            if (n < 0 && !try_again(errno) && !(closed && nobody_yet)) return -1;
                        } else if (r > 0 && !nobody_yet) {
                            forget_unread_replies();
                            return 0;
                        }
                        if (r > 0 && nobody_yet) {
                            // The port is closed. On Linux it also looks closed before the first client opens it.
                            forget_unread_replies();
                            std::this_thread::sleep_for(std::chrono::milliseconds(5));
                        }
                        if (!(opt.loop && nobody_yet) && Clock::now() >= until) return -1;
                    }
                    return -1;
                },
                [&](const uint8_t* data, size_t len) -> bool {
                    size_t off = 0;
                    bool client_left = false;
                    while (off < len && !client_left) {
                        if (remaining_ms() <= 0) {
                            write_timed_out = true;
                            break;
                        }
                        struct pollfd pfd{mfd, POLLOUT, 0};
                        const int r = port_watch.wait(pfd, wait_slice_ms(deadline_end));
                        if (r < 0 && errno != EINTR) break;
                        client_left = next_is_here();
                        if (r <= 0 || client_left) continue;
                        if (!(pfd.revents & POLLOUT)) {
                            client_left = true;
                            break;
                        }
                        if (raw_port.look(mfd) != RawPort::State::Raw) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(1));
                            continue;
                        }
                        const ssize_t n = ::write(mfd, data + off, len - off);
                        if (n > 0) {
                            off += static_cast<size_t>(n);
                            renew_deadline();
                        } else if (n == 0 || !try_again(errno)) {
                            client_left = true;
                            break;
                        }
                    }
                    if (off == len) return true;
                    forget_unanswered_requests();
                    if (client_left) forget_unread_replies();
                    return false;
                },
                [&](int wait_ms) {
                    struct pollfd pfd{mfd, POLLHUP, 0};
                    const int r = port_watch.wait(pfd, wait_ms);
                    if (client_here && (next_is_here() || (r > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))))) {
                        forget_unanswered_requests();
                        forget_unread_replies();
                        return true;
                    }
                    if (r > 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    return false;
                },
                [&]() { return last ? wait_for_close() : std::vector<uint8_t>{}; },
                "pty", slave_path);
            if (last && rc == 0 && !device_removed && !closed) (void)wait_for_close();
            return rc;
        });
#endif
        return 1;
    }

    if (cmd == "virtual") {
        if (opt.positional.size() < 2) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "virtual";
            err["error"] = "Missing subcommand for virtual (expected: list | create | remove)";
            print_result(err, opt.json_output, "ERROR: missing subcommand for virtual (list|create|remove)");
            return 2;
        }
        const std::string& sub = opt.positional[1];
        if (sub == "list") {
            pl::JsonValue devices = pl::JsonValue::array();
            auto devs = registry.discover_all();
            if (devs) {
                for (const auto& d : *devs) {
                    if (d.is_virtual) devices.push_back(d.to_json());
                }
            }
            const std::string vpath = resolve_virtual_state_path(opt);
            pl::JsonValue custom = pl::JsonValue::array();
            std::string verr;
            {
                ScopedFileLock lock(vpath);
                if (!load_virtual_state_file(vpath, custom, verr)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "virtual"; err["error"] = verr;
                    print_result(err, opt.json_output, "ERROR: " + verr);
                    return 2;
                }
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "virtual";
            out["action"] = "list";
            out["virtual_state"] = vpath;
            out["devices"] = std::move(devices);
            out["custom_devices"] = std::move(custom);
            print_result(out, opt.json_output, out.dump(2));
            return 0;
        }
        if (sub == "create") {
            if (opt.positional.size() < 3) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "virtual";
                err["error"] = "Usage: pl-cli virtual create <sim-uri> [--name <name>] [--serial <sn>] [--firmware <v>] [--set <k=v>]... [--paper-out] [--cover-open] [--virtual-state <path>]";
                print_result(err, opt.json_output, "ERROR: missing virtual device URI");
                return 2;
            }
            const std::string& uri = opt.positional[2];
            if (!is_virtual_uri(uri)) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "virtual"; err["uri"] = uri;
                err["error"] = "virtual create refuses non-virtual/physical URI: " + uri;
                print_result(err, opt.json_output, "ERROR: virtual create refuses non-virtual URI: " + uri);
                return 2;
            }
            if (!opt.name_opt.empty() && !is_valid_virtual_name(opt.name_opt)) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "virtual"; err["name"] = opt.name_opt;
                err["error"] = "Invalid virtual device name (must be 1..64 printable non-whitespace chars without ':'): " + opt.name_opt;
                print_result(err, opt.json_output, "ERROR: invalid virtual device name: " + opt.name_opt);
                return 2;
            }
            auto dev = registry.create_from_uri(uri);
            if (!dev) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "virtual"; err["uri"] = uri;
                err["error"] = dev.error().message;
                print_result(err, opt.json_output, "ERROR: " + dev.error().message);
                return 1;
            }
            auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms));
            if (!op) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "virtual"; err["uri"] = uri;
                err["error"] = op.error().message;
                err["error_code"] = std::string(pl::error_code_name(op.error().code));
                print_result(err, opt.json_output, "ERROR: " + op.error().message);
                return 1;
            }
            pl::JsonValue ident = (*dev)->identity().to_json();
            (void)(*dev)->close();

            pl::ReferenceLabelPrinter printer(opt.serial_opt.empty() ? "PLREF-000001" : opt.serial_opt);
            if (!opt.firmware_opt.empty()) {
                pl::JsonValue snap = printer.snapshot();
                snap["firmware_version"] = opt.firmware_opt;
                printer.restore(snap);
            }
            for (const auto& [k, v] : opt.set_vars) {
                printer.set_variable(k, v);
            }
            if (opt.paper_out_opt) printer.set_paper_out(true);
            if (opt.cover_open_opt) printer.set_cover_open(true);
            pl::JsonValue pstate = printer.snapshot();
            pl::FaultInjector fresh_faults(42ull ^ 0xA5A5A5A5ull);

            const std::string vpath = resolve_virtual_state_path(opt);
            std::string entry_id = opt.name_opt;
            {
                ScopedFileLock lock(vpath);
                pl::JsonValue arr = pl::JsonValue::array();
                std::string verr;
                if (!load_virtual_state_file(vpath, arr, verr)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "virtual"; err["error"] = verr;
                    print_result(err, opt.json_output, "ERROR: " + verr);
                    return 2;
                }
                if (!entry_id.empty()) {
                    for (const auto& item : arr.as_array()) {
                        if (!item.is_object()) continue;
                        auto* id = item.find("id");
                        auto* nm = item.find("name");
                        if ((id && id->is_string() && id->as_string() == entry_id) ||
                            (nm && nm->is_string() && nm->as_string() == entry_id)) {
                            pl::JsonValue err = pl::JsonValue::object();
                            err["ok"] = false; err["command"] = "virtual"; err["name"] = entry_id;
                            err["error"] = "Virtual device already exists: " + entry_id;
                            print_result(err, opt.json_output, "ERROR: virtual device already exists: " + entry_id);
                            return 2;
                        }
                    }
                } else {
                    for (size_t idx = 1; ; ++idx) {
                        std::string cand = "virt-" + std::to_string(idx);
                        bool used = false;
                        for (const auto& item : arr.as_array()) {
                            if (!item.is_object()) continue;
                            auto* id = item.find("id");
                            auto* nm = item.find("name");
                            if ((id && id->is_string() && id->as_string() == cand) ||
                                (nm && nm->is_string() && nm->as_string() == cand)) {
                                used = true;
                                break;
                            }
                        }
                        if (!used) { entry_id = std::move(cand); break; }
                    }
                }
                pl::JsonValue entry = pl::JsonValue::object();
                entry["id"] = entry_id;
                entry["name"] = entry_id;
                entry["uri"] = uri;
                entry["printer_state"] = pstate;
                entry["faults"] = fresh_faults.snapshot();
                arr.push_back(std::move(entry));
                if (!save_virtual_state_file(vpath, arr)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "virtual";
                    err["error"] = "Failed to save virtual state file: " + vpath;
                    print_result(err, opt.json_output, "ERROR: failed to save virtual state file");
                    return 1;
                }
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "virtual";
            out["action"] = "create";
            out["id"] = entry_id;
            out["name"] = entry_id;
            out["uri"] = uri;
            out["virtual_state"] = vpath;
            out["printer_state"] = std::move(pstate);
            out["identity"] = std::move(ident);
            print_result(out, opt.json_output, "Created virtual device " + entry_id + " (" + uri + ")");
            return 0;
        }
        if (sub == "remove") {
            if (opt.positional.size() < 3) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "virtual";
                err["error"] = "Usage: pl-cli virtual remove <name_or_id_or_uri> [--virtual-state <path>]";
                print_result(err, opt.json_output, "ERROR: virtual remove requires <name_or_id_or_uri>");
                return 2;
            }
            const std::string& target = opt.positional[2];
            const std::string vpath = resolve_virtual_state_path(opt);
            {
                ScopedFileLock lock(vpath);
                pl::JsonValue arr = pl::JsonValue::array();
                std::string verr;
                if (!load_virtual_state_file(vpath, arr, verr)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "virtual"; err["error"] = verr;
                    print_result(err, opt.json_output, "ERROR: " + verr);
                    return 2;
                }
                pl::JsonValue kept = pl::JsonValue::array();
                bool removed = false;
                for (const auto& item : arr.as_array()) {
                    bool match = false;
                    if (item.is_object()) {
                        if (auto* id = item.find("id"); id && id->is_string() && id->as_string() == target) match = true;
                        if (auto* u = item.find("uri"); u && u->is_string() && u->as_string() == target) match = true;
                        if (auto* nm = item.find("name"); nm && nm->is_string() && nm->as_string() == target) match = true;
                    }
                    if (match) removed = true;
                    else kept.push_back(item);
                }
                if (!removed) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "virtual"; err["target"] = target;
                    err["error_code"] = "NOT_FOUND";
                    err["error"] = "Virtual device not found: " + target;
                    print_result(err, opt.json_output, "ERROR: virtual device not found: " + target);
                    return 1;
                }
                if (!save_virtual_state_file(vpath, kept)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "virtual";
                    err["error"] = "Failed to save virtual state file: " + vpath;
                    print_result(err, opt.json_output, "ERROR: failed to save virtual state file");
                    return 1;
                }
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "virtual";
            out["action"] = "remove";
            out["removed"] = target;
            print_result(out, opt.json_output, "Removed virtual device " + target);
            return 0;
        }
        pl::JsonValue err = pl::JsonValue::object();
        err["ok"] = false; err["command"] = "virtual";
        err["error"] = "Unknown virtual subcommand: " + sub + " (expected: list | create | remove)";
        print_result(err, opt.json_output, "ERROR: unknown virtual subcommand: " + sub);
        return 2;
    }

    if (cmd == "fault") {
        if (opt.positional.size() < 2) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "fault";
            err["error"] = "Missing subcommand for fault (expected: list | schema | inject | clear)";
            print_result(err, opt.json_output, "ERROR: missing subcommand for fault (list|schema|inject|clear)");
            return 2;
        }
        const std::string& sub = opt.positional[1];
        if (sub == "list") {
            std::string list_dev = !opt.device_opt.empty() ? opt.device_opt : (opt.positional.size() >= 3 ? opt.positional[2] : "");
            ResolvedVirtualDevice rv;
            if (!list_dev.empty()) {
                std::string rerr;
                std::string rcode;
                int rrc = resolve_target_or_virtual(list_dev, opt, sim_hub, rv, rerr, rcode, false);
                if (rrc != 0) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault"; err["device"] = list_dev;
                    err["error"] = rerr; err["error_code"] = rcode;
                    print_result(err, opt.json_output, "ERROR: " + rerr);
                    return rrc;
                }
            }
            pl::JsonValue scenarios = pl::JsonValue::array();
            std::ostringstream human;
            for (const auto& s : kScenarios) {
                scenarios.push_back(scenario_spec_to_json(s));
                human << s.name << " (kind=" << static_cast<int>(s.kind)
                      << ", transport=" << s.default_transport
                      << ", effect=" << s.effect_type << ")\n";
            }
            pl::JsonValue rules_arr = pl::JsonValue::array();
            for (const auto& r : sim_hub->engine->faults().rules()) rules_arr.push_back(r.to_json());
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "fault";
            out["action"] = "list";
            if (rv.is_named) out["device"] = rv.name;
            out["scenarios"] = std::move(scenarios);
            out["active_rules"] = std::move(rules_arr);
            out["activations"] = activations_to_json(sim_hub->engine->faults());
            print_result(out, opt.json_output, human.str());
            return 0;
        }
        if (sub == "schema") {
            pl::JsonValue schema_json;
            std::string serr;
            if (!load_fault_schema_json(argv[0], schema_json, serr)) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "fault"; err["error"] = serr;
                print_result(err, opt.json_output, "ERROR: " + serr);
                return 1;
            }
            std::cout << schema_json.dump(2) << "\n";
            return 0;
        }
        if (sub == "clear") {
            std::string clr_dev = !opt.device_opt.empty() ? opt.device_opt : (opt.positional.size() >= 3 ? opt.positional[2] : "");
            if (!clr_dev.empty()) {
                ResolvedVirtualDevice rv;
                std::string rerr;
                std::string rcode;
                int rrc = resolve_target_or_virtual(clr_dev, opt, sim_hub, rv, rerr, rcode, false);
                if (rrc != 0) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault"; err["device"] = clr_dev;
                    err["error"] = rerr; err["error_code"] = rcode;
                    print_result(err, opt.json_output, "ERROR: " + rerr);
                    return rrc;
                }
                if (!rv.is_named) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "fault clear --device expects a named virtual device, not a URI: " + clr_dev;
                    print_result(err, opt.json_output, "ERROR: fault clear --device expects a named virtual device");
                    return 2;
                }
                sim_hub->engine->faults().clear_rules();
                sim_hub->engine->faults().clear_activations();
                if (!persist_resolved_virtual(rv, sim_hub, true)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "Failed to save virtual state file: " + rv.state_path;
                    print_result(err, opt.json_output, "ERROR: failed to save virtual state file");
                    return 1;
                }
                pl::JsonValue out = pl::JsonValue::object();
                out["ok"] = true;
                out["command"] = "fault";
                out["action"] = "clear";
                out["device"] = rv.name;
                out["active_rules"] = 0;
                print_result(out, opt.json_output, "Cleared fault rules on virtual device " + rv.name);
                return 0;
            }
            if (opt.fault_state_path.empty()) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "fault";
                err["error"] = "fault clear requires --device <name> or --fault-state <path>";
                print_result(err, opt.json_output, "ERROR: fault clear requires --device <name> or --fault-state <path>");
                return 2;
            }
            sim_hub->engine->faults().clear_rules();
            sim_hub->engine->faults().clear_activations();
            if (!save_fault_state_file(opt.fault_state_path, sim_hub->engine->faults())) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "fault";
                err["error"] = "Failed to save fault state file: " + opt.fault_state_path;
                print_result(err, opt.json_output, "ERROR: failed to save fault state file");
                return 1;
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "fault";
            out["action"] = "clear";
            out["active_rules"] = 0;
            print_result(out, opt.json_output, "Cleared all fault rules and activations");
            return 0;
        }
        if (sub == "inject") {
            pl::FaultRule rule;
            const ScenarioSpec* spec = nullptr;
            std::string perr;
            if (!opt.fault_file_path.empty()) {
                std::string raw;
                if (!read_text_file(opt.fault_file_path, raw)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "Cannot read fault file: " + opt.fault_file_path;
                    print_result(err, opt.json_output, "ERROR: cannot read fault file");
                    return 2;
                }
                auto parsed = pl::parse_json(raw);
                if (!parsed || !parse_fault_rule_from_json_obj(*parsed, rule, spec, perr)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = parsed ? perr : ("Invalid JSON in fault file: " + opt.fault_file_path);
                    print_result(err, opt.json_output, "ERROR: " + err["error"].as_string());
                    return 2;
                }
            } else {
                if (opt.positional.size() < 3) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "Usage: pl-cli fault inject <scenario|kind> [--uri <sim-uri> --command <cmd> | --action <act>] [--fault-state <path>]";
                    print_result(err, opt.json_output, "ERROR: missing fault scenario or kind code");
                    return 2;
                }
                const std::string& tok = opt.positional[2];
                uint32_t kind_num = 0;
                if (parse_u32_strict(tok.c_str(), kind_num)) {
                    spec = find_scenario_by_kind(static_cast<pl::FaultKind>(kind_num));
                } else {
                    spec = find_scenario_by_name(tok);
                }
                if (!spec) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "Unknown fault scenario or kind code: " + tok;
                    print_result(err, opt.json_output, "ERROR: unknown fault scenario: " + tok);
                    return 2;
                }
                rule.kind = spec->kind;
                rule.target_device = "*";
                rule.target_transport = "*";
                rule.probability_ppm = 1000000u;
            }
            if (!opt.rule_id.empty()) rule.rule_id = opt.rule_id;
            if (opt.has_target_device) rule.target_device = opt.target_device;
            if (opt.has_target_transport) {
                if (!is_allowed_fault_transport(opt.target_transport)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "Invalid --target-transport: " + opt.target_transport;
                    print_result(err, opt.json_output, "ERROR: invalid --target-transport");
                    return 2;
                }
                rule.target_transport = opt.target_transport;
            }
            if (opt.has_probability_ppm) rule.probability_ppm = opt.probability_ppm;
            if (opt.has_delay_ms) rule.delay_ms = opt.delay_ms;
            if (opt.has_limit_bytes) rule.limit_bytes = opt.limit_bytes;
            if (opt.has_max_activations) rule.max_activations = opt.max_activations;

            std::string fault_target;
            bool attach_to_named = false;
            if (!opt.device_opt.empty()) {
                fault_target = opt.device_opt;
                attach_to_named = true;
            } else if (!opt.uri_opt.empty() && !looks_like_uri(opt.uri_opt)) {
                fault_target = opt.uri_opt;
                attach_to_named = (opt.command_opt.empty() && opt.action_opt.empty());
            } else if (opt.fault_file_path.empty() && opt.positional.size() >= 4) {
                fault_target = opt.positional[3];
                attach_to_named = true;
            } else if (!opt.fault_file_path.empty() && opt.positional.size() >= 3) {
                fault_target = opt.positional[2];
                attach_to_named = true;
            }

            std::string exec_uri = opt.uri_opt;
            ResolvedVirtualDevice rv;
            bool has_one_shot_target = false;
            if (!fault_target.empty()) {
                if (looks_like_uri(fault_target)) {
                    if (!is_virtual_uri(fault_target)) {
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "fault"; err["uri"] = fault_target;
                        err["error"] = "One-shot fault inject refuses non-virtual/physical URI: " + fault_target;
                        print_result(err, opt.json_output, "ERROR: fault inject refuses non-virtual URI: " + fault_target);
                        return 2;
                    }
                    exec_uri = fault_target;
                    has_one_shot_target = (!opt.command_opt.empty() || !opt.action_opt.empty() || !opt.uri_opt.empty());
                } else {
                    std::string rerr;
                    std::string rcode;
                    int rrc = resolve_target_or_virtual(fault_target, opt, sim_hub, rv, rerr, rcode, false);
                    if (rrc != 0) {
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "fault"; err["device"] = fault_target;
                        err["error"] = rerr; err["error_code"] = rcode;
                        print_result(err, opt.json_output, "ERROR: " + rerr);
                        return rrc;
                    }
                    exec_uri = rv.uri;
                    has_one_shot_target = (!opt.command_opt.empty() || !opt.action_opt.empty());
                }
            } else if (!exec_uri.empty()) {
                if (!is_virtual_uri(exec_uri)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault"; err["uri"] = exec_uri;
                    err["error"] = "One-shot fault inject refuses non-virtual/physical URI: " + exec_uri;
                    print_result(err, opt.json_output, "ERROR: fault inject refuses non-virtual URI: " + exec_uri);
                    return 2;
                }
                has_one_shot_target = true;
            }

            sim_hub->engine->faults().add_rule(rule);
            if (attach_to_named && rv.is_named) {
                if (!persist_resolved_virtual(rv, sim_hub, true)) {
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "fault";
                    err["error"] = "Failed to save virtual state file: " + rv.state_path;
                    print_result(err, opt.json_output, "ERROR: failed to save virtual state file");
                    return 1;
                }
            } else if (!save_fault_state_file(opt.fault_state_path, sim_hub->engine->faults())) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "fault";
                err["error"] = "Failed to save fault state file: " + opt.fault_state_path;
                print_result(err, opt.json_output, "ERROR: failed to save fault state file");
                return 1;
            }

            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "fault";
            out["action"] = "inject";
            out["scenario"] = spec ? spec->name : "";
            out["kind"] = static_cast<int64_t>(rule.kind);
            out["rule"] = rule.to_json();
            out["active_rules"] = static_cast<int64_t>(sim_hub->engine->faults().rules().size());
            if (rv.is_named) {
                out["device"] = rv.name;
                out["uri"] = rv.uri;
            }

            if (has_one_shot_target && !exec_uri.empty()) {
                out["uri"] = exec_uri;
                bool op_ok = false;
                std::string reply_str;
                std::string term_str;
                int64_t elapsed_ms = 0;
                std::string err_str;
                std::string err_code_str;

                auto dev = registry.create_from_uri(exec_uri);
                if (!dev) {
                    err_str = dev.error().message;
                    err_code_str = std::string(pl::error_code_name(dev.error().code));
                } else {
                    auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms));
                    if (!op) {
                        err_str = op.error().message;
                        err_code_str = std::string(pl::error_code_name(op.error().code));
                    } else if (!opt.action_opt.empty()) {
                        auto* mgmt = (*dev)->as_management();
                        if (!mgmt) {
                            err_str = "Target URI lacks management interface";
                            err_code_str = "UNSUPPORTED";
                        } else {
                            std::string qname = opt.action_opt;
                            pl::JsonValue qargs = pl::JsonValue::object();
                            if (opt.action_opt == "status") qname = "ble_prov_get_status";
                            else if (opt.action_opt == "scan") qname = "ble_prov_scan";
                            else if (opt.action_opt == "forget") qname = "ble_prov_forget_config";
                            else if (opt.action_opt == "wifi-status") qname = "status";
                            else if (opt.action_opt == "associate") {
                                qname = "associate";
                                qargs["ssid"] = opt.action_arg_opt.empty() ? "LabTestNet-5G" : opt.action_arg_opt;
                            } else if (opt.action_opt == "disassociate") {
                                qname = "disassociate";
                            }
                            auto qr = mgmt->query(qname, qargs, pl::Deadline::from_ms(opt.timeout_ms));
                            if (!qr) {
                                err_str = qr.error().message;
                                err_code_str = std::string(pl::error_code_name(qr.error().code));
                            } else {
                                op_ok = true;
                                reply_str = qr->dump();
                            }
                        }
                        (void)(*dev)->close();
                    } else if (!opt.command_opt.empty()) {
                        auto prof = profiles.get(opt.profile_id);
                        pl::ProfileSessionConfig scfg = prof ? prof->session : pl::ProfileSessionConfig{};
                        pl::DeviceSession session(**dev, scfg, &diag);
                        auto wall_start = std::chrono::steady_clock::now();
                        auto sr = session.send_command(opt.command_opt, true, pl::Deadline::from_ms(opt.timeout_ms));
                        auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wall_start).count();
                        (void)(*dev)->close();
                        elapsed_ms = static_cast<int64_t>(wall_ms);
                        if (!sr) {
                            err_str = sr.error().message;
                            err_code_str = std::string(pl::error_code_name(sr.error().code));
                        } else {
                            op_ok = true;
                            reply_str = sr->reply;
                            term_str = termination_name(sr->termination);
                            elapsed_ms = static_cast<int64_t>(std::max<int64_t>(sr->elapsed_ms, wall_ms));
                        }
                    } else {
                        (void)(*dev)->close();
                        op_ok = true;
                    }
                }
                (void)split_and_save_fault_states(rv, opt, sim_hub, attach_to_named && rv.is_named, !(attach_to_named && rv.is_named));
                out["operation_ok"] = op_ok;
                out["reply"] = reply_str;
                out["termination"] = term_str;
                out["elapsed_ms"] = elapsed_ms;
                out["error"] = err_str;
                out["error_code"] = err_code_str;
            }
            out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
            print_result(out, opt.json_output,
                         "Injected fault " + std::string(spec ? spec->name : "") +
                         " (kind=" + std::to_string(static_cast<int>(rule.kind)) + ")");
            return 0;
        }
        pl::JsonValue err = pl::JsonValue::object();
        err["ok"] = false; err["command"] = "fault";
        err["error"] = "Unknown fault subcommand: " + sub + " (expected: list | schema | inject | clear)";
        print_result(err, opt.json_output, "ERROR: unknown fault subcommand: " + sub);
        return 2;
    }

    if (cmd == "scenario" || cmd == "provision") {
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
        out["command"] = cmd;
        if (cmd == "scenario") {
            auto rep = pl::run_multi_interface_scenario(registry, sim_hub, "cli_reference_scenario");
            out = rep.to_json();
            out["ok"] = rep.all_non_skipped_passed();
        } else if (cmd == "provision") {
            if (opt.positional.size() < 3) { print_usage(); return 2; }
            const std::string& act = opt.positional[2];
            if (act == "associate" && opt.positional.size() < 4) {
                out["ok"] = false;
                out["error"] = "provision associate requires <ssid>";
                print_result(out, opt.json_output, "ERROR: provision associate requires <ssid>");
                return 2;
            }
            ResolvedVirtualDevice rv;
            std::string rerr;
            std::string rcode;
            int rrc = resolve_target_or_virtual(opt.positional[1], opt, sim_hub, rv, rerr, rcode);
            if (rrc != 0) {
                out["ok"] = false;
                out["error"] = rerr;
                out["error_code"] = rcode;
                print_result(out, opt.json_output, out.dump(2));
                return rrc;
            }
            auto dev = registry.create_from_uri(rv.uri);
            if (!dev) {
                out["ok"] = false;
                out["error"] = dev.error().message;
                out["error_code"] = std::string(pl::error_code_name(dev.error().code));
                out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                print_result(out, opt.json_output, out.dump(2));
                return 1;
            }
            auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms));
            if (!op) {
                (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);
                out["ok"] = false;
                out["error"] = op.error().message;
                out["error_code"] = std::string(pl::error_code_name(op.error().code));
                out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                print_result(out, opt.json_output, out.dump(2));
                return 1;
            }
            auto* mgmt = (*dev)->as_management();
            if (!mgmt) {
                (void)(*dev)->close();
                out["ok"] = false;
                out["error"] = "Failed to open management interface on target";
                out["error_code"] = "UNSUPPORTED";
                out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                print_result(out, opt.json_output, out.dump(2));
                return 1;
            }
            pl::JsonValue args = pl::JsonValue::object();
            std::string qname = "ble_prov_get_status";
            if (act == "scan") qname = "ble_prov_scan";
            else if (act == "forget") qname = "ble_prov_forget_config";
            else if (act == "wifi-status") qname = "status";
            else if (act == "associate") {
                qname = "associate";
                args["ssid"] = opt.positional[3];
            } else if (act == "disassociate") {
                qname = "disassociate";
            } else if (act == "set" && opt.positional.size() >= 4) {
                qname = "ble_prov_set_config";
                args["ssid"] = opt.positional[3];
                args["passphrase"] = opt.positional.size() >= 5 ? opt.positional[4] : "";
                args["security_type"] = 3;
            }
            auto r = mgmt->query(qname, args, pl::Deadline::from_ms(opt.timeout_ms));
            (void)(*dev)->close();
            (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);
            if (!r) {
                out["ok"] = false;
                out["error"] = r.error().message;
                out["error_code"] = std::string(pl::error_code_name(r.error().code));
                out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
            } else {
                out = *r;
                out["ok"] = true;
                out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
                /* Emit diagnostic & visible CLI warning on unauthenticated BLE JustWorks links */
                if (auto* w = out.find("unauthenticated_link_warning"); w && w->is_bool() && w->as_bool()) {
                    diag.emit(pl::DiagLevel::Warn, "ble.unauthenticated_pairing_warning", qname,
                              "BLE Wi-Fi provisioning used unauthenticated pairing (Security Level 2 / JustWorks); vulnerable to active MITM");
                    std::cerr << "WARNING [ble.unauthenticated_pairing_warning]: Provisioning over unauthenticated BLE link (JustWorks Level 2 — MITM risk).\n";
                }
            }
        }
        print_result(out, opt.json_output, out.dump(2));
        return out["ok"].as_bool() ? 0 : 1;
    }

    print_usage();
    return 2;
}
