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
#include <limits>
#include <list>
#include <map>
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
#include "pl/reply_framing.hpp"
#include "pl/scenario_runner.hpp"
#include "pl/session.hpp"
#include "pl/simulator.hpp"
#include "pl/tcp_server.hpp"

#include "net.hpp"
#include "any_order.hpp"
#include "ask_device.hpp"
#include "exchanges.hpp"
#include "learn_rules.hpp"
#include "proxy.hpp"
#include "terminal.hpp"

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
    bool idempotent{false};
    uint32_t pace_us{0};
    uint32_t timeout_ms{2000};
    bool has_timeout{false};
    std::string serve_tcp_addr;
    std::string serve_udp_addr;
    bool serve_pty{false};
    bool loop{false};
    bool until_stdin_ends{false};
    bool any_order{false};
    bool recorded_times{false};
    double speed{1.0};
    bool has_speed{false};
    std::string ask_device;
    bool accept_other_device{false};
    bool proxy{false};
    bool keep_credentials{false};
    bool accept_edited_bytes{false};
    bool hex{false};
    bool time{false};
    bool echo{false};
    std::string line_end{"crlf"};
    std::string record_path;
    pl::ReplyFraming reply_framing;
    bool has_probe{false};
    std::string probe_cidr;
    uint16_t probe_port{9100};
    uint32_t probe_max_hosts{32};
    uint32_t probe_timeout_ms{50};
    // Recording rule / diff options
    bool has_offset{false};
    uint32_t offset_opt{0};
    bool has_length{false};
    uint32_t length_opt{0};
    uint32_t min_length_opt{0}; // 0 if not given
    uint32_t max_length_opt{0};
    bool has_count_from{false};
    bool learn_opt{false};
    std::string output_opt;
    uint64_t count_from_opt{0};
    bool has_after{false};
    std::string after_opt;
    bool has_match{false};
    std::string match_opt;
    bool has_entry{false};
    uint64_t entry_opt{0};
    bool has_exchange{false};
    uint32_t exchange_opt{0};
    std::string direction_opt;
    std::string kind_opt;
    std::string case_opt;
    std::vector<std::string> values_opt;
    std::vector<std::string> values_hex_opt;
    std::string algorithm_opt;
    std::string encoding_opt;
    bool has_cover_offset{false};
    uint32_t cover_offset_opt{0};
    bool has_cover_length{false};
    uint32_t cover_length_opt{0};
    bool has_poly{false};
    uint32_t poly_opt{0};
    bool has_init{false};
    uint32_t init_opt{0};
    bool has_xor_out{false};
    uint32_t xor_out_opt{0};
    bool ref_in_opt{false};
    bool ref_out_opt{false};
    bool has_from_request{false};
    uint32_t from_request_opt{0};
    std::string fill_time_opt;
    bool suggest_opt{false};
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
    if (s[0] == '-' || s[0] == '+') return false;
    char* endp = nullptr;
    unsigned long long val = std::strtoull(s, &endp, 10);
    if (!endp || *endp != '\0' || val > 0xFFFFFFFFull) return false;
    out = static_cast<uint32_t>(val);
    return true;
}

static bool parse_u64_strict(const char* s, uint64_t& out) {
    if (!s || !*s) return false;
    if (s[0] == '-' || s[0] == '+') return false;
    char* endp = nullptr;
    unsigned long long val = std::strtoull(s, &endp, 10);
    if (!endp || *endp != '\0') return false;
    out = static_cast<uint64_t>(val);
    return true;
}

static bool parse_u32_hex_or_dec(const char* s, uint32_t& out) {
    if (!s || !*s) return false;
    if (s[0] == '-' || s[0] == '+') return false;
    int base = 10;
    const char* p = s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        p = s + 2;
        if (!*p) return false;
    }
    char* endp = nullptr;
    unsigned long long val = std::strtoull(p, &endp, base);
    if (!endp || *endp != '\0' || val > 0xFFFFFFFFull) return false;
    out = static_cast<uint32_t>(val);
    return true;
}

/*
 * The options that belong to some commands only. With another one they would do nothing, and nobody would be told. An option
 * that is not in here goes with every command.
 */
constexpr std::pair<std::string_view, std::string_view> kOnlyWith[] = {
    {"--probe --probe-port --probe-max-hosts --probe-timeout", "discover"},
    {"--peer --batch-hex --pace-us --no-reply --idempotent", "send"},
    {"--reply-length --reply-until --reply-frame --reply-length-at", "send, receive"},
    {"--hex", "send, receive, terminal"},
    {"--out-jsonl", "receive"},
    {"--line-end --echo --time --record", "terminal"},
    {"--commands --proxy", "record"},
    {"--idle-timeout-ms", "receive, record"},
    {"--tcp --udp --pty", "record, serve"},
    {"--keep-credentials", "terminal, record, serve"},
    {"--count", "receive, serve"},
    {"--loop --until-stdin-ends --any-order --ask --accept-other-device --recorded-times --speed --fault", "serve"},
    {"--probability-ppm --delay-ms --limit-bytes --max-activations", "serve, fault inject"},
    {"--fault-file --target-device --target-transport --rule-id --uri --command --action --action-arg", "fault inject"},
    {"--device", "fault list, fault inject, fault clear"},
    {"--name --serial --firmware --set --paper-out --cover-open", "virtual create"},
    {"--offset --entry --exchange --direction", "recording allow, recording forbid"},
    {"--length --min-length --max-length --after --match --kind --case --values --value --values-hex --value-hex --algorithm --encoding "
     "--cover-offset --cover-length --poly --init --xor-out --ref-in --ref-out --from-request --fill-time --count-from --learn --output",
     "recording allow"},
    {"--accept-edited-bytes", "recording seal"},
    {"--suggest", "recording diff"},
    {"--virtual-state", "inspect, connect, send, receive, monitor, terminal, download, provision, record, replay, serve, virtual, "
                        "fault list, fault inject, fault clear"},
    {"--fault-state", "inspect, connect, send, receive, monitor, terminal, download, provision, record, replay, serve, verify, benchmark, "
                      "scenario, fault list, fault inject, fault clear"},
};

/* The commands that have this option, or nothing if all do. */
static std::string_view commands_with(std::string_view option) {
    for (const auto& [options, commands] : kOnlyWith) {
        if ((" " + std::string(options) + " ").find(" " + std::string(option) + " ") != std::string::npos) return commands;
    }
    return {};
}

CliOptions parse_args(int argc, char** argv) {
    CliOptions opt;
    std::vector<std::string_view> given; // options, not what they take
    bool options_end = false;
    for (int i = 1; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (!options_end && a.starts_with("--")) given.push_back(a);
        if (options_end) { opt.positional.emplace_back(a); }
        else if (a == "--") { options_end = true; }
        else if (a == "--json") { opt.json_output = true; }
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
        } else if (a == "--any-order") {
            opt.any_order = true;
        } else if (a == "--recorded-times") {
            opt.recorded_times = true;
        } else if (a == "--speed") {
            const std::string value = i + 1 < argc ? argv[++i] : "";
            char* end = nullptr;
            opt.speed = std::strtod(value.c_str(), &end);
            opt.has_speed = true;
            if (value.empty() || *end != '\0' || !(opt.speed >= 0.01 && opt.speed <= 1000.0)) {
                opt.parse_error = true;
                opt.parse_error_msg = "--speed takes a number from 0.01 to 1000, not \"" + value + "\"";
                break;
            }
        } else if (a == "--ask") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing device argument for --ask"; break; }
            opt.ask_device = argv[++i];
        } else if (a == "--accept-other-device") {
            opt.accept_other_device = true;
        } else if (a == "--proxy") {
            opt.proxy = true;
        } else if (a == "--keep-credentials") {
            opt.keep_credentials = true;
        } else if (a == "--hex") {
            opt.hex = true;
        } else if (a == "--reply-length" || a == "--reply-until" || a == "--reply-frame" || a == "--reply-length-at") {
            opt.parse_error = true;
            if (i + 1 >= argc) { opt.parse_error_msg = "Missing argument for " + std::string(a); break; }
            auto framing = pl::ReplyFraming::parse(a, argv[++i]);
            if (!framing) { opt.parse_error_msg = framing.error().message; break; }
            if (opt.reply_framing) { opt.parse_error_msg = "A reply has only one end: give only one of --reply-length, --reply-until, --reply-frame and --reply-length-at"; break; }
            opt.reply_framing = std::move(*framing);
            opt.parse_error = false;
        } else if (a == "--time") {
            opt.time = true;
        } else if (a == "--echo") {
            opt.echo = true;
        } else if (a == "--line-end") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --line-end"; break; }
            opt.line_end = argv[++i];
        } else if (a == "--record") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --record"; break; }
            opt.record_path = argv[++i];
        } else if (a == "--accept-edited-bytes") {
            opt.accept_edited_bytes = true;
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
        } else if (a == "--offset") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.offset_opt)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --offset"; break;
            }
            opt.has_offset = true;
        } else if (a == "--length") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.length_opt) || opt.length_opt == 0) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --length (expected >= 1)"; break;
            }
            opt.has_length = true;
        } else if (a == "--after") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --after"; break; }
            opt.after_opt = argv[++i];
            opt.has_after = true;
        } else if (a == "--match") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --match"; break; }
            opt.match_opt = argv[++i];
            opt.has_match = true;
        } else if (a == "--entry") {
            if (i + 1 >= argc || !parse_u64_strict(argv[++i], opt.entry_opt) || opt.entry_opt == 0) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --entry"; break;
            }
            opt.has_entry = true;
        } else if (a == "--exchange") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.exchange_opt) || opt.exchange_opt == 0) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --exchange (expected >= 1)"; break;
            }
            opt.has_exchange = true;
        } else if (a == "--direction") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --direction"; break; }
            opt.direction_opt = argv[++i];
        } else if (a == "--kind") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --kind"; break; }
            opt.kind_opt = argv[++i];
        } else if (a == "--case") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --case"; break; }
            opt.case_opt = argv[++i];
        } else if (a == "--values") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --values"; break; }
            std::string_view sv(argv[++i]);
            size_t pos = 0;
            while (true) {
                size_t comma = sv.find(',', pos);
                if (comma == std::string_view::npos) {
                    opt.values_opt.emplace_back(sv.substr(pos));
                    break;
                }
                opt.values_opt.emplace_back(sv.substr(pos, comma - pos));
                pos = comma + 1;
            }
        } else if (a == "--value") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --value"; break; }
            opt.values_opt.emplace_back(argv[++i]);
        } else if (a == "--values-hex") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --values-hex"; break; }
            std::string_view sv(argv[++i]);
            size_t pos = 0;
            while (true) {
                size_t comma = sv.find(',', pos);
                if (comma == std::string_view::npos) {
                    opt.values_hex_opt.emplace_back(sv.substr(pos));
                    break;
                }
                opt.values_hex_opt.emplace_back(sv.substr(pos, comma - pos));
                pos = comma + 1;
            }
        } else if (a == "--value-hex") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --value-hex"; break; }
            opt.values_hex_opt.emplace_back(argv[++i]);
        } else if (a == "--algorithm") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --algorithm"; break; }
            opt.algorithm_opt = argv[++i];
        } else if (a == "--encoding") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --encoding"; break; }
            opt.encoding_opt = argv[++i];
        } else if (a == "--cover-offset") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.cover_offset_opt)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --cover-offset"; break;
            }
            opt.has_cover_offset = true;
        } else if (a == "--cover-length") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.cover_length_opt) || opt.cover_length_opt == 0) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --cover-length (expected >= 1)"; break;
            }
            opt.has_cover_length = true;
        } else if (a == "--poly") {
            if (i + 1 >= argc || !parse_u32_hex_or_dec(argv[++i], opt.poly_opt) || opt.poly_opt > 0xFFFFu) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --poly"; break;
            }
            opt.has_poly = true;
        } else if (a == "--init") {
            if (i + 1 >= argc || !parse_u32_hex_or_dec(argv[++i], opt.init_opt) || opt.init_opt > 0xFFFFu) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --init"; break;
            }
            opt.has_init = true;
        } else if (a == "--xor-out") {
            if (i + 1 >= argc || !parse_u32_hex_or_dec(argv[++i], opt.xor_out_opt) || opt.xor_out_opt > 0xFFFFu) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --xor-out"; break;
            }
            opt.has_xor_out = true;
        } else if (a == "--ref-in") {
            opt.ref_in_opt = true;
        } else if (a == "--ref-out") {
            opt.ref_out_opt = true;
        } else if (a == "--min-length" || a == "--max-length") {
            uint32_t& bound = a == "--min-length" ? opt.min_length_opt : opt.max_length_opt;
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], bound) || bound == 0) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for " + std::string(a) + " (expected >= 1)"; break;
            }
        } else if (a == "--count-from") {
            if (i + 1 >= argc || !parse_u64_strict(argv[++i], opt.count_from_opt) || opt.count_from_opt > 9999999999u) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --count-from (expected 0..9999999999)"; break;
            }
            opt.has_count_from = true;
        } else if (a == "--from-request") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.from_request_opt)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --from-request"; break;
            }
            opt.has_from_request = true;
        } else if (a == "--fill-time") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --fill-time"; break; }
            opt.fill_time_opt = argv[++i];
        } else if (a == "--learn") {
            opt.learn_opt = true;
        } else if (a == "--output") {
            if (i + 1 >= argc) { opt.parse_error = true; opt.parse_error_msg = "Missing argument for --output"; break; }
            opt.output_opt = argv[++i];
        } else if (a == "--suggest") {
            opt.suggest_opt = true;
        } else if (a == "--idempotent") {
            opt.idempotent = true;
        } else if (a.starts_with("--") && a != "--help") {
            opt.parse_error = true;
            opt.parse_error_msg = "Unknown option " + std::string(a) + " (a word that begins with -- and is not an option comes after a lone --)";
            break;
        } else { opt.positional.emplace_back(a); }
    }
    if (opt.parse_error || opt.positional.empty() || opt.positional.front() == "help" || opt.positional.front().starts_with("-")) return opt;
    const std::string& command = opt.positional.front();
    const std::string with_sub = opt.positional.size() > 1 ? command + " " + opt.positional[1] : command;
    for (const std::string_view option : given) {
        const std::string_view commands = commands_with(option);
        const std::string list = ", " + std::string(commands) + ",";
        if (commands.empty() || list.find(", " + command + ",") != std::string::npos || list.find(", " + with_sub + ",") != std::string::npos) continue;
        opt.parse_error = true;
        const bool has_subs = list.find(", " + command + " ") != std::string::npos;
        opt.parse_error_msg = std::string(option) + " is not an option of pl-cli " + (has_subs ? with_sub : command) + ", but of: " + std::string(commands);
        break;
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
              << "                               --no-reply ends after 0.2 s: use it for a command that the device does not answer.\n"
              << "        [--hex]                The command is a row of hexadecimal numbers, such as \"02 41 0D\", which are sent as they\n"
              << "                               are, without a line end, and the reply is shown in the same way\n"
              << "        [--reply-length <n> | --reply-until <hex> | --reply-frame slip|cobs | --reply-length-at <off>:<1..4>:<be|le>[:<more>]]\n"
              << "                               Where a reply ends, for a device that does not speak in lines: after n bytes, with these\n"
              << "                               bytes, with its frame, or after as many bytes as the field at this offset says (plus\n"
              << "                               <more>, which is negative if the field also counts what is before). Otherwise it ends\n"
              << "                               with a pause. A profile has the same names (reply_length ...) in its session\n"
              << "                               --idempotent: the command may be sent again if the connection breaks.\n"
              << "                               A command that begins with -- comes after a lone --\n"
              << "  receive <uri|name>           Read pending bytes from target stream or datagrams ([--count <n>] [--idle-timeout-ms <ms>] [--out-jsonl <file>])\n"
              << "                               From a stream with --reply-length and so on: one reply after another, one in each line\n"
              << "  monitor <uri|name> [ms]      Monitor unsolicited status lines\n"
              << "  terminal <uri|name>          Type to a device and see at once what it says, until Ctrl+]. Every key goes to the device\n"
              << "                               as it is, Ctrl+C included. If the input is not a console, its bytes are copied, and the\n"
              << "                               session ends when they are sent and the device has been silent for --timeout (2000 ms)\n"
              << "        [--line-end cr|lf|crlf|none]  What the Enter key sends (crlf)\n"
              << "        [--echo]               Show what is typed too, for a device that does not send it back\n"
              << "        [--hex] [--time]       Show bytes as hexadecimal numbers; put the time before each line\n"
              << "        [--record <file>]      Write the session down as record --proxy does, for serve; credentials are redacted\n"
              << "                               unless [--keep-credentials]\n"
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
              << "                               A tcp: device is told when the program has finished sending or has closed its port.\n"
              << "                               --pty opens a raw terminal without echo. macOS resets it whenever a program opens it,\n"
              << "                               and pl-cli makes it raw again within milliseconds if the program sets no mode;\n"
              << "                               what such a program sends before that has CR LF in place of LF\n"
              << "  replay <file> [uri|name]     Verify SHA-256 footer and replay a recorded session (byte for byte or under its rules)\n"
              << "  recording allow <file> ...   Let a field of a message change (--offset/--length, --after/--length, or --match; --kind any|digits|hex|values|checksum)\n"
              << "        [--exchange <n>] [--entry <seq>] [--direction tx|rx|both] [--from-request <off>] [--fill-time <fmt>]\n"
              << "        [--max-length <n>]     Let its length change too, from [--min-length <n>] (1) to <n> bytes. It ends at the byte that\n"
              << "                               follows it in the recording. digits and hex then need no --length\n"
              << "        [--count-from <n>]     serve puts a number into this field of a reply, <n> at first and one more for each request\n"
              << "  recording allow --learn <a> <b> [...]  Find the rules in two or more recordings of the same conversation, and print them;\n"
              << "                               [--output <file>] writes the first recording with them. If something differs that fits no\n"
              << "                               rule, it is named, and the exit code is 3\n"
              << "  recording show <file>        Print each message with its rules\n"
              << "  recording forbid <file> ...  Take back the rule at --offset <n> of --exchange <n> --direction tx|rx, or of --entry <seq>\n"
              << "  recording seal <file>        Validate hand-edited rules, set format_version, and recompute the SHA-256 footer. If recorded\n"
              << "                               bytes were changed too, it ends with exit code 3, unless [--accept-edited-bytes].\n"
              << "                               allow and seal put a new file in the place of the old one: if that fails, the old one\n"
              << "                               stays as it was. A symbolic link still works, another hard link keeps the old content\n"
              << "  recording diff <old> <new>   Compare two recordings under the old recording's rules ([--suggest] proposes rules; exit 0 equal, 3 different, 2 invalid)\n"
              << "  serve <file> --tcp|--udp <h:p>|--pty  Serve a verified recording over loopback/RFC5737 TCP/UDP or POSIX PTY (NDJSON lines under --json)\n"
              << "                               The PTY is raw as with record --proxy\n"
              << "        [--loop [--count <n>]] Answer one client after another, each from the start of the recording,\n"
              << "                               until Ctrl+C or for <n> clients; --timeout then limits each wait for more of a\n"
              << "                               request, or for the client to take more of a reply, not the whole session.\n"
              << "                               What the system has buffered counts as taken: if a client reads a large\n"
              << "                               reply slowly, --timeout has to be longer than the reading takes\n"
              << "        [--any-order]          Answer every request of the recording whenever it comes and as often as it comes,\n"
              << "                               until the client leaves or is quiet for --timeout. Over UDP every sender is a\n"
              << "                               client of its own. A request that is not in the recording ends the session\n"
              << "        [--recorded-times [--speed <n>]]\n"
              << "                               Let as much time pass before each reply as the device took in the recording, or n times\n"
              << "                               less. --fault comes on top of it\n"
              << "        [--ask <uri|name>]     With --any-order: send a request that is not in the recording to this device,\n"
              << "                               pass its reply on, and add both to the recording. It has to be the device of the\n"
              << "                               recording, unless --accept-other-device is given. Replies with credentials are\n"
              << "                               passed on and not added, unless --keep-credentials is given\n"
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

static std::string spaced_hex(std::string_view bytes) {
    std::string out;
    char text[4];
    for (const char c : bytes) {
        std::snprintf(text, sizeof(text), "%02X ", static_cast<unsigned>(static_cast<unsigned char>(c)));
        out += text;
    }
    if (!out.empty()) out.pop_back();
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
                                      std::vector<uint8_t>* beyond = nullptr,
                                      const std::vector<pl::FieldRule>* known_rules = nullptr,
                                      uint32_t idle_gap_ms = 50, int64_t* began_ns = nullptr) {
    std::vector<uint8_t> out;
    if (beyond) out.swap(*beyond);
    const auto limit = std::chrono::milliseconds(timeout_ms == 0 ? 1000u : timeout_ms);
    auto end = std::chrono::steady_clock::now() + limit;
    bool as_known = known != nullptr;
    size_t compared = 0;
    const bool has_rules = known_rules != nullptr && !known_rules->empty();
    const auto known_is_complete = [&]() {
        size_t known_end = known->size();
        bool whole = out.size() >= known_end;
        if (as_known && has_rules) {
            const auto cmp = pl::match_with_rules(*known, *known_rules, out);
            as_known = cmp.ok;
            whole = !cmp.incomplete;
            known_end = cmp.length;
        } else if (as_known) {
            const size_t common = std::min(out.size(), known_end);
            as_known = std::equal(out.begin() + static_cast<ptrdiff_t>(compared), out.begin() + static_cast<ptrdiff_t>(common),
                                  known->begin() + static_cast<ptrdiff_t>(compared));
            compared = common;
        }
        if (whole && !beyond && out.size() > known_end) as_known = false;
        if (!as_known || !whole) return false;
        if (beyond) beyond->assign(out.begin() + static_cast<ptrdiff_t>(known_end), out.end());
        out.resize(known_end);
        return true;
    };
    if (!out.empty() && known_is_complete()) return out;
    std::vector<uint8_t> chunk(65536u); // with small ones, a long reply is compared with its rules too often
    const uint32_t eol_pause_ms = idle_gap_ms == 0 ? 50u : idle_gap_ms;
    const uint32_t mid_pause_ms = std::max(eol_pause_ms, 100u);
    uint32_t pause_ms = mid_pause_ms;
    while (true) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= end) break;
        const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - now).count();
        const uint32_t slice_ms = std::min<uint32_t>(pause_ms, static_cast<uint32_t>(std::max<int64_t>(1, rem_ms)));
        auto rr = stream->read(std::as_writable_bytes(std::span(chunk)), pl::Deadline::from_ms(slice_ms));
        if (!rr) {
            if (rr.error().code == pl::ErrorCode::Timeout && (out.empty() || as_known)) continue;
            break;
        }
        if (*rr == 0) continue;
        if (began_ns && out.empty()) {
            *began_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        }
        out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(*rr));
        if (as_known && known_is_complete()) break;
        if (as_known) {
            end = std::chrono::steady_clock::now() + limit;
            continue;
        }
        pause_ms = out.back() == static_cast<uint8_t>('\n') ? eol_pause_ms : mid_pause_ms;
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

    /* Waits until all is printed. False if nobody has read for two seconds: the thread then hangs in its write. They are
     * waited in steps, so that a computer that stands still meanwhile takes one step from the reader and not all of them. */
    [[nodiscard]] bool finish() {
        std::unique_lock lk(mu_);
        for (int steps = 0; printed_ < accepted_ && steps < 20;) {
            const size_t before = printed_;
            steps = changed_.wait_for(lk, std::chrono::milliseconds(100), [&] { return printed_ != before; }) ? 0 : steps + 1;
        }
        return printed_ == accepted_;
    }

    /* While nobody reads, the results of clients are kept up to a limit; after that they are only counted. One alone is
     * always printed, however long it is. */
    void print(std::string line, bool may_drop) {
        {
            std::lock_guard lk(mu_);
            if (may_drop && waiting_bytes_ > 0 && waiting_bytes_ + line.size() > kMaxWaitingBytes) {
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

/* "3 pieces, after 0, 200 and 401 ms" */
static std::string described_pieces(const std::vector<pl::MessagePiece>& pieces) {
    constexpr size_t kMostShown = 8;
    std::string text = std::to_string(pieces.size()) + " pieces, after ";
    for (size_t i = 0; i < pieces.size(); ++i) {
        const bool last = i + 1u == pieces.size();
        if (i >= kMostShown && !last) continue;
        if (i > 0) text += i > kMostShown ? " ... " : last ? " and " : ", ";
        text += std::to_string((pieces[i].after_us + 500) / 1000);
    }
    return text + " ms";
}

static uint32_t format_version_of(const std::vector<pl::RecordedEntry>& entries) {
    uint32_t version = 1;
    for (const auto& e : entries) version = std::max(version, pl::format_version_for(e.rules));
    return version;
}

/* Text in quotes, anything else as hexadecimal digits. */
static std::string shown_bytes(std::span<const uint8_t> data) {
    constexpr size_t kMost = 80;
    const auto part = data.first(std::min(data.size(), kMost));
    std::string text;
    for (const uint8_t b : part) {
        if (b == '\r') text += "\\r";
        else if (b == '\n') text += "\\n";
        else if (b == '\t') text += "\\t";
        else if (b >= 0x20 && b < 0x7F) text.push_back(static_cast<char>(b));
        else return "0x" + bytes_to_hex_cli({part.begin(), part.end()}) + (data.size() > kMost ? "..." : "");
    }
    return "\"" + text + (data.size() > kMost ? "\"..." : "\"");
}

static std::string described_rule(const pl::FieldRule& r) {
    std::string text = r.describe();
    if (r.fill == pl::FillKind::Request) text += ", copied from the request at offset " + std::to_string(r.from_offset);
    if (r.fill == pl::FillKind::Time) text += ", filled with the time";
    if (r.fill == pl::FillKind::Counter) text += ", counted from " + std::to_string(r.count_from);
    return text;
}

static void attach_rule_mismatch(pl::JsonValue& err,
                                 std::string& msg,
                                 const pl::RuleCompareResult& cmp,
                                 std::string (*hex_fn)(const std::vector<uint8_t>&)) {
    err["incomplete"] = cmp.incomplete;
    if (cmp.failed_rule.has_value()) {
        err["rule"] = cmp.failed_rule->to_json();
        const std::string desc = cmp.failed_rule->describe();
        err["rule_description"] = desc;
        msg += " (rule: " + desc + ")";
    }
    if (!cmp.expected_checksum.empty()) {
        err["expected_checksum_hex"] = hex_fn(cmp.expected_checksum);
    }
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
        case pl::ReplyTermination::Complete: return "complete";
    }
    return "unknown";
}

/*
 * Sends a command as DeviceSession does, and does not wait for a reply.
 * What the device says in the next 200 ms is read and dropped: a TCP connection that is closed with unread data in it, or
 * while the other side is still sending, is reset, and the command can be lost with it. A server for serial ports, for
 * example, is then still answering the settings of the port.
 */
static pl::Result<size_t> send_without_reply(pl::IStream& stream, std::string_view wire, pl::Deadline deadline) {
    const auto bytes = std::as_bytes(std::span(wire));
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

static pl::JsonValue activations_to_json(const std::vector<pl::FaultActivation>& activations) {
    pl::JsonValue arr = pl::JsonValue::array();
    for (const auto& a : activations) {
        pl::JsonValue j = a.to_json();
        j["rule_id"] = strip_global_fault_prefix(a.rule_id);
        arr.push_back(std::move(j));
    }
    return arr;
}

static pl::JsonValue activations_to_json(const pl::FaultInjector& fi) { return activations_to_json(fi.activations()); }

/* What `serve --fault <name>` shows the client. Every fault acts on the reply to a request of the recording. */
struct ServeFaults {
    enum class Answer { Send, NoReply, Disconnect };
    struct Delivery {
        uint32_t delay_ms{0};
        size_t piece_bytes{0}; /* 0: the reply in one piece */
    };

    pl::FaultInjector injector;
    bool silent{false};
    size_t fired{0}; // for this client; the injector keeps the first 16,384 of them

    /* The next client meets a device that answers again. Limits on the number of faults go on counting. */
    void begin_client() {
        silent = false;
        fired = 0;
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
    [[nodiscard]] bool shown() const { return fired > 0; }

    /* Turns the recorded reply into what the client gets. */
    Answer answer(std::string_view transport, std::vector<uint8_t>& reply, Delivery& delivery) {
        pl::FaultRule rule;
        const auto fires = [&](pl::FaultKind kind) {
            const bool fires_now = injector.check_and_fire(kind, "*", transport, 0, &rule, "serve");
            fired += fires_now;
            return fires_now;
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
    out.clear();
    std::error_code no_size; // a pipe has none
    if (const auto size = std::filesystem::file_size(path, no_size); !no_size) out.reserve(static_cast<size_t>(size));
    char piece[65536];
    while (f.read(piece, sizeof(piece)) || f.gcount() > 0) out.append(piece, static_cast<size_t>(f.gcount()));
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
#ifdef _WIN32
    if (const int rc = run_console_keeper(argc, argv); rc >= 0) return rc;
#endif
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
    } else if (!profiles.get(opt.profile_id)) {
        std::string msg = "Unknown profile " + opt.profile_id + ". A profile of your own is given with --profile-file <path>; --profile takes one of these:";
        for (const auto& known : profiles.list()) msg += " " + known.profile_id;
        pl::JsonValue err = pl::JsonValue::object();
        err["ok"] = false;
        err["error"] = msg;
        print_result(err, opt.json_output, "ERROR: " + msg);
        return 2;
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
        std::string payload = cmd == "send" && opt.positional.size() >= 3 ? opt.positional[2] : "";
        if (opt.hex && !payload.empty()) {
            std::string digits = payload;
            std::erase(digits, ' ');
            std::vector<uint8_t> bytes;
            if (!hex_to_bytes_cli(digits, bytes) || bytes.empty()) {
                const std::string msg = "With --hex, the command is a row of hexadecimal numbers of two digits, such as \"02 41 0D\", not \"" + payload + "\"";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                err["error"] = msg;
                print_result(err, opt.json_output, "ERROR: " + msg);
                return 2;
            }
            payload.assign(bytes.begin(), bytes.end());
        }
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
        if (opt.reply_framing) scfg.reply_framing = opt.reply_framing;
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
                const std::string& payload_str = payload;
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
                if (opt.hex) {
                    out["reply_hex"] = bytes_to_hex_cli({reply_str.begin(), reply_str.end()});
                    reply_str = spaced_hex(reply_str);
                } else {
                    out["reply"] = reply_str;
                }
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
            const std::string& payload_str = payload;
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
            bool is_idemp = opt.idempotent;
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
                if (auto valid = pl::DeviceSession::validate_interpolated_field(payload_str); !opt.hex && !valid) return report_error(valid.error(), wall_ms_since_start());
                const std::string wire = opt.hex ? payload_str : payload_str + std::string(pl::line_ending_bytes(scfg.line_ending));
                auto sent = send_without_reply(*stream, wire, pl::Deadline::from_ms(opt.timeout_ms));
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
            auto res = opt.hex ? session.exchange(std::as_bytes(std::span(payload_str)), is_idemp, pl::Deadline::from_ms(opt.timeout_ms))
                               : session.send_command(payload_str, is_idemp, pl::Deadline::from_ms(opt.timeout_ms));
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
            if (opt.hex || scfg.reply_framing) out["reply_hex"] = bytes_to_hex_cli({res->reply.begin(), res->reply.end()});
            else out["reply"] = res->reply;
            out["termination"] = termination_name(res->termination);
            out["elapsed_ms"] = static_cast<int64_t>(std::max<int64_t>(res->elapsed_ms, wall_ms));
            out["fault_activations"] = activations_to_json(sim_hub->engine->faults());
            print_result(out, opt.json_output, opt.hex ? spaced_hex(res->reply) : res->reply);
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
                        print_result(out, opt.json_output, opt.hex ? spaced_hex(text) : text);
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
            if (scfg.reply_framing) {
                // One line for each reply, as soon as it is complete.
                const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(limit_ms);
                auto quiet_until = until;
                pl::ReplyFramer framer(scfg.reply_framing);
                std::vector<std::byte> buf(65536);
                uint32_t count = 0;
                std::string error;
                std::string code;
                while (count < opt.count_opt) {
                    auto reply = framer.next();
                    if (reply && *reply) {
                        pl::JsonValue line = pl::JsonValue::object();
                        line["event"] = "reply";
                        line["index"] = static_cast<int64_t>(count);
                        line["reply_hex"] = bytes_to_hex_cli({(*reply)->begin(), (*reply)->end()});
                        std::cout << (opt.json_output ? line.dump(-1) : opt.hex ? spaced_hex(**reply) : **reply) << "\n" << std::flush;
                        ++count;
                        if (opt.has_idle_timeout_ms) quiet_until = std::min(until, std::chrono::steady_clock::now() + std::chrono::milliseconds(opt.idle_timeout_ms));
                        continue;
                    }
                    const auto left = std::chrono::ceil<std::chrono::milliseconds>(quiet_until - std::chrono::steady_clock::now()).count();
                    if (reply && left <= 0) {
                        code = "TIMEOUT";
                        error = std::to_string(count) + " of " + std::to_string(opt.count_opt) + " replies have come in time";
                        if (!framer.waiting().empty()) error += ", and " + std::to_string(framer.waiting().size()) + " bytes of the next one";
                        break;
                    }
                    auto r = reply ? st->read(buf, pl::Deadline::from_ms(static_cast<uint32_t>(left))) : pl::Result<size_t>(std::unexpected(reply.error()));
                    if (r) {
                        framer.add(std::span(buf).first(*r));
                    } else if (r.error().code != pl::ErrorCode::Timeout) {
                        code = std::string(pl::error_code_name(r.error().code));
                        error = r.error().message;
                        break;
                    }
                }
                (void)(*dev)->close();
                pl::JsonValue out = pl::JsonValue::object();
                // After a pause that was asked for, less than --count is not an error.
                out["ok"] = error.empty() || (code == "TIMEOUT" && opt.has_idle_timeout_ms && count > 0);
                out["event"] = "done";
                out["count"] = static_cast<int64_t>(count);
                if (!error.empty()) {
                    out["error"] = error;
                    out["error_code"] = code;
                }
                if (opt.json_output) std::cout << out.dump(-1) << "\n";
                else if (!out["ok"].as_bool()) std::cerr << "ERROR: " << error << "\n";
                return out["ok"].as_bool() ? 0 : 1;
            }
            std::vector<std::byte> buf(4096);
            auto r = st->read(buf, pl::Deadline::from_ms(opt.timeout_ms));
            (void)(*dev)->close();
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = r.has_value();
            if (r) {
                std::string text(reinterpret_cast<const char*>(buf.data()), *r);
                out["bytes"] = static_cast<int64_t>(*r);
                out["text"] = text;
                out["payload_hex"] = bytes_to_hex_cli({text.begin(), text.end()});
                print_result(out, opt.json_output, opt.hex ? spaced_hex(text) : text);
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

    if (cmd == "terminal") {
        // The standard output belongs to the device.
        const auto report = [&](const pl::JsonValue& j, const std::string& text) {
            std::cerr << (opt.json_output ? j.dump(-1) : text) << std::endl;
        };
        const auto fail = [&](int exit_code, const std::string& message) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "terminal"; err["error"] = message;
            report(err, "ERROR: " + message);
            return exit_code;
        };
        if (opt.positional.size() != 2) {
            return fail(2, "Usage: pl-cli terminal <uri|name> [--line-end cr|lf|crlf|none] [--echo] [--hex] [--time] [--record <file>]");
        }
        TerminalOptions terminal;
        terminal.hex = opt.hex;
        terminal.time = opt.time;
        terminal.echo = opt.echo;
        terminal.timeout_ms = pl::Deadline::from_ms(opt.timeout_ms).duration_ms;
        if (opt.line_end == "cr") terminal.enter = "\r";
        else if (opt.line_end == "lf") terminal.enter = "\n";
        else if (opt.line_end == "crlf") terminal.enter = "\r\n";
        else if (opt.line_end == "none") terminal.enter.clear();
        else return fail(2, "--line-end takes cr, lf, crlf or none, not " + opt.line_end);

        ResolvedVirtualDevice rv;
        std::string rerr;
        std::string rcode;
        if (const int rrc = resolve_target_or_virtual(opt.positional[1], opt, sim_hub, rv, rerr, rcode); rrc != 0) return fail(rrc, rerr);
        auto dev = registry.create_from_uri(rv.uri);
        if (!dev) return fail(1, dev.error().message);
        if (const auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms)); !op) return fail(1, op.error().message);
        if (!(*dev)->as_stream()) {
            (void)(*dev)->close();
            return fail(4, rv.uri + " takes datagrams or commands of its own, not a stream of bytes. For a udp: device, use send and receive");
        }

        // An hour of typing must not be lost to a wrong path.
        std::error_code ignored;
        const bool existed = std::filesystem::exists(opt.record_path, ignored);
        if (!opt.record_path.empty() && !std::ofstream(opt.record_path, std::ios::binary | std::ios::app)) {
            (void)(*dev)->close();
            return fail(2, "Cannot write to " + opt.record_path);
        }
        finish_on_ctrl_c();
        const std::string label = rv.is_named ? rv.name + " (" + rv.uri + ")" : rv.uri;
        pl::JsonValue ready = pl::JsonValue::object();
        ready["ok"] = true; ready["command"] = "terminal"; ready["event"] = "ready"; ready["uri"] = rv.uri;

        SessionLog log;
        const TerminalEnd end = run_terminal(**dev, terminal, opt.record_path.empty() ? nullptr : &log,
                                             [&] { report(ready, "Connected to " + label + ". Ctrl+] ends the session."); });
        (void)(*dev)->close();
        (void)split_and_save_fault_states(rv, opt, sim_hub, true, true);

        pl::JsonValue out = pl::JsonValue::object();
        out["command"] = "terminal";
        out["event"] = "done";
        if (rv.is_named) out["device"] = rv.name;
        out["uri"] = rv.uri;
        out["ended_by"] = std::string(end.by);
        out["tx_bytes"] = static_cast<int64_t>(end.sent);
        out["rx_bytes"] = static_cast<int64_t>(end.received);
        std::string summary = "The session has ended (" + std::string(end.by) + "): " + std::to_string(end.sent) + " bytes to the device, " +
                              std::to_string(end.received) + " back";
        std::string error = end.error;
        std::string warning;
        if (!opt.record_path.empty()) {
            pl::TrafficRecorder recorder(SIZE_MAX);
            recorder.set_redact_credentials(!opt.keep_credentials);
            log.write_to(recorder, rv.is_named ? rv.name : rv.uri, rv.uri);
            if (recorder.size() == 0) {
                if (!existed) std::filesystem::remove(opt.record_path, ignored);
                warning = "Nothing was recorded: no traffic came";
            } else {
                pl::SessionMetadata meta;
                meta.format_version = 1;
                meta.target_uri = rv.is_named ? rv.name : rv.uri;
                meta.profile_id = opt.profile_id;
                meta.sdk_version = pl_sdk_version();
                if (const auto saved = recorder.export_verified_jsonl(opt.record_path, meta, nullptr, nullptr); !saved) {
                    if (!error.empty()) error += ". ";
                    error += saved.error().message;
                } else {
                    out["file"] = opt.record_path;
                    out["entries"] = static_cast<int64_t>(recorder.size());
                    summary += ". Recorded in " + opt.record_path;
                }
                const auto entries = recorder.filter();
                const auto redacted = std::ranges::count_if(entries, [](const pl::RecordedEntry& e) { return e.redacted; });
                out["redacted_entries"] = static_cast<int64_t>(redacted);
                if (redacted > 0) {
                    warning = std::to_string(redacted) + " entries held credentials and were redacted: `serve` will not recognise "
                              "or repeat them. Record with --keep-credentials to keep them in the file.";
                }
            }
            if (log.left_out() > 0) {
                if (!warning.empty()) warning += " ";
                warning += "The recording is full: the last " + std::to_string(log.left_out()) + " bytes are not in it.";
            }
        }
        out["ok"] = error.empty();
        if (!warning.empty()) {
            out["warning"] = warning;
            summary += "\nWARNING: " + warning;
        }
        if (!error.empty()) {
            out["error"] = error;
            summary = "ERROR: " + error + "\n" + summary;
        }
        report(out, summary);
        const int exit_code = error.empty() ? 0 : 1;
        if (end.hangs) std::_Exit(exit_code);
        return exit_code;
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
            int64_t rx_began_ns = 0; // if not known: now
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

                auto rec_prof = profiles.get(opt.profile_id);
                const uint32_t rec_idle_gap = (rec_prof && rec_prof->session.idle_gap_ms > 0) ? rec_prof->session.idle_gap_ms : 50u;
                rx = read_reply_bytes(stream, opt.timeout_ms, nullptr, nullptr, nullptr, rec_idle_gap, &rx_began_ns);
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
            recorder.record(corr, "pl-ref-lp1", uri, pl::RecordDirection::Rx, "rx", rx, rx_began_ns);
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

    if (cmd == "recording") {
        auto reject_usage = [&](const std::string& msg) -> int {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "recording";
            err["error"] = msg;
            print_result(err, opt.json_output, "ERROR: " + msg);
            return 2;
        };
        if (opt.positional.size() < 2) {
            return reject_usage("Usage: pl-cli recording <allow|forbid|show|seal|diff> ...");
        }
        for (size_t pi = 1; pi < opt.positional.size(); ++pi) {
            if (!opt.positional[pi].empty() && opt.positional[pi][0] == '-') {
                return reject_usage("Unknown option '" + opt.positional[pi] + "'");
            }
        }
        const std::string& sub = opt.positional[1];

        if (sub == "seal") {
            if (opt.positional.size() != 3) {
                return reject_usage("Usage: pl-cli recording seal <file> [--accept-edited-bytes]");
            }
            const std::string& path = opt.positional[2];
            std::string text;
            if (!read_text_file(path, text)) return reject_usage("Cannot open recording file: " + path);

            auto sealed = pl::TrafficRecorder::seal_verified_jsonl_text(text, opt.accept_edited_bytes);
            text = {};
            if (!sealed && sealed.error().code == pl::ErrorCode::Security) {
                const std::string msg = sealed.error().message +
                                        ". The file was not sealed. To keep the changed bytes, use --accept-edited-bytes";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "recording"; err["subcommand"] = "seal";
                err["file"] = path; err["error"] = msg;
                print_result(err, opt.json_output, "ERROR: " + msg);
                return 3;
            }
            if (!sealed) return reject_usage(sealed.error().message);
            std::vector<RecordedExchange> exchanges;
            if (std::string gerr; !group_exchanges(sealed->entries, is_udp_target_uri(sealed->meta.target_uri), exchanges, gerr)) {
                return reject_usage(gerr);
            }
            std::string e_sha, p_sha;
            if (auto wr = pl::TrafficRecorder::write_verified_jsonl(path, *sealed, &e_sha, &p_sha); !wr) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "recording"; err["subcommand"] = "seal";
                err["file"] = path; err["error"] = wr.error().message;
                print_result(err, opt.json_output, "ERROR: " + wr.error().message);
                return 1;
            }
            size_t rule_count = 0;
            for (const auto& e : sealed->entries) rule_count += e.rules.size();
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "recording";
            out["subcommand"] = "seal";
            out["file"] = path;
            out["format_version"] = static_cast<int64_t>(sealed->meta.format_version);
            out["entry_count"] = static_cast<int64_t>(sealed->entries.size());
            out["rule_count"] = static_cast<int64_t>(rule_count);
            out["entries_sha256"] = e_sha;
            out["payload_sha256"] = p_sha;
            print_result(out, opt.json_output,
                         "Sealed " + path + " (format_version=" + std::to_string(sealed->meta.format_version) +
                         ", entries=" + std::to_string(sealed->entries.size()) +
                         ", rules=" + std::to_string(rule_count) + ")");
            return 0;
        }

        /* Writes the recording and adds its format and digests to the result. False if that failed, and it has said so. */
        const auto write_recording = [&](const std::string& path, const pl::VerifiedSession& session, pl::JsonValue& out) {
            std::string e_sha, p_sha;
            if (auto wr = pl::TrafficRecorder::write_verified_jsonl(path, session, &e_sha, &p_sha); !wr) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "recording"; err["subcommand"] = sub;
                err["file"] = path; err["error"] = wr.error().message;
                print_result(err, opt.json_output, "ERROR: " + wr.error().message);
                return false;
            }
            out["format_version"] = static_cast<int64_t>(format_version_of(session.entries));
            out["entries_sha256"] = e_sha;
            out["payload_sha256"] = p_sha;
            return true;
        };

        if (sub == "allow" && opt.learn_opt) {
            const std::vector<std::string> files(opt.positional.begin() + 2, opt.positional.end());
            if (files.size() < 2) {
                return reject_usage("Usage: pl-cli recording allow --learn <a.jsonl> <b.jsonl> [more.jsonl ...] [--output <file>]");
            }
            std::vector<pl::VerifiedSession> recordings;
            for (const auto& file : files) {
                std::error_code ec;
                if (!opt.output_opt.empty() && std::filesystem::equivalent(file, opt.output_opt, ec)) {
                    return reject_usage("--output would replace the recording " + file);
                }
                auto loaded = pl::TrafficRecorder::import_verified_jsonl(file);
                if (!loaded) return reject_usage(file + ": " + loaded.error().message);
                recordings.push_back(std::move(*loaded));
            }
            const auto learned = learn_rules(recordings);
            if (!learned) return reject_usage(learned.error().message);

            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = learned->left.empty();
            out["command"] = "recording";
            out["subcommand"] = "allow";
            out["learned_from"] = static_cast<int64_t>(files.size());
            out["rules_added"] = static_cast<int64_t>(learned->rules.size());
            pl::JsonValue rules = pl::JsonValue::array();
            pl::JsonValue left = pl::JsonValue::array();
            std::string summary = learned->rules.empty() && learned->left.empty()
                ? "The " + std::to_string(files.size()) + " recordings are equal, and need no rule"
                : "Found " + std::to_string(learned->rules.size()) + " rule(s) in " + std::to_string(files.size()) + " recordings:";
            for (const auto& l : learned->rules) {
                pl::JsonValue j = pl::JsonValue::object();
                j["exchange"] = static_cast<int64_t>(l.exchange);
                j["direction"] = l.request ? "tx" : "rx";
                j["entry"] = static_cast<int64_t>(l.entry);
                j["rule"] = l.rule.to_json();
                j["first_hex"] = bytes_to_hex_cli(l.seen.first);
                j["other_hex"] = bytes_to_hex_cli(l.seen.other);
                rules.push_back(std::move(j));
                summary += "\n  exchange " + std::to_string(l.exchange) + (l.request ? " tx" : " rx") + ", entry " + std::to_string(l.entry) +
                           ": " + described_rule(l.rule) + " (" + shown_bytes(l.seen.first) + ", " + shown_bytes(l.seen.other) + ")";
            }
            if (!learned->left.empty()) summary += "\nNo rule for:";
            for (const auto& u : learned->left) {
                pl::JsonValue j = pl::JsonValue::object();
                j["exchange"] = static_cast<int64_t>(u.exchange);
                j["direction"] = u.request ? "tx" : "rx";
                j["offset"] = static_cast<int64_t>(u.offset);
                j["reason"] = u.why;
                j["first_hex"] = bytes_to_hex_cli(u.seen.first);
                j["other_hex"] = bytes_to_hex_cli(u.seen.other);
                left.push_back(std::move(j));
                summary += "\n  exchange " + std::to_string(u.exchange) + (u.request ? " tx" : " rx") + ", byte offset " + std::to_string(u.offset) +
                           ": " + u.why;
                if (u.seen.first != u.seen.other) summary += " (" + shown_bytes(u.seen.first) + ", " + shown_bytes(u.seen.other) + ")";
            }
            out["rules"] = std::move(rules);
            out["unexplained"] = std::move(left);
            if (!opt.output_opt.empty()) {
                if (!write_recording(opt.output_opt, recordings.front(), out)) return 1;
                out["file"] = opt.output_opt;
                summary += "\nWrote " + files.front() + " with these rules to " + opt.output_opt;
            } else if (!learned->rules.empty()) {
                summary += "\nNothing is written without --output <file>";
            }
            print_result(out, opt.json_output, summary);
            return learned->left.empty() ? 0 : 3;
        }

        if (sub == "show") {
            if (opt.positional.size() != 3) return reject_usage("Usage: pl-cli recording show <file>");
            const std::string& path = opt.positional[2];
            const auto loaded = pl::TrafficRecorder::import_verified_jsonl(path);
            if (!loaded) return reject_usage(loaded.error().message);
            std::vector<RecordedExchange> exchanges;
            if (std::string gerr; !group_exchanges(loaded->entries, is_udp_target_uri(loaded->meta.target_uri), exchanges, gerr)) {
                return reject_usage(gerr);
            }
            pl::JsonValue shown = pl::JsonValue::array();
            std::string summary = path + ": " + std::to_string(exchanges.size()) + " exchange(s), format " +
                                  std::to_string(loaded->meta.format_version) + ", recorded from " + loaded->meta.target_uri;
            size_t rule_count = 0;
            auto entry = loaded->entries.begin();
            for (size_t i = 0; i < exchanges.size(); ++i) {
                for (; entry != loaded->entries.end() && entry->seq <= exchanges[i].last_seq; ++entry) {
                    const bool request = entry->direction == pl::RecordDirection::Tx;
                    pl::JsonValue j = pl::JsonValue::object();
                    j["exchange"] = static_cast<int64_t>(i + 1);
                    j["direction"] = request ? "tx" : "rx";
                    j["entry"] = static_cast<int64_t>(entry->seq);
                    j["payload_hex"] = bytes_to_hex_cli(entry->payload);
                    j["redacted"] = entry->redacted;
                    pl::JsonValue rules = pl::JsonValue::array();
                    summary += "\n" + std::to_string(i + 1) + (request ? " tx" : " rx") + ", entry " + std::to_string(entry->seq) + ": " +
                               shown_bytes(entry->payload) + (entry->redacted ? " (credentials redacted)" : "");
                    for (const auto& r : entry->rules) {
                        rules.push_back(r.to_json());
                        summary += "\n      " + described_rule(r);
                        ++rule_count;
                    }
                    j["rules"] = std::move(rules);
                    pl::JsonValue pieces = pl::JsonValue::array();
                    for (const auto& piece : entry->pieces) {
                        pl::JsonValue both = pl::JsonValue::array();
                        both.push_back(static_cast<int64_t>(piece.bytes));
                        both.push_back(piece.after_us);
                        pieces.push_back(std::move(both));
                    }
                    if (!entry->pieces.empty()) summary += "\n      " + described_pieces(entry->pieces);
                    j["pieces"] = std::move(pieces);
                    shown.push_back(std::move(j));
                }
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "recording";
            out["subcommand"] = "show";
            out["file"] = path;
            out["format_version"] = static_cast<int64_t>(loaded->meta.format_version);
            out["target_uri"] = loaded->meta.target_uri;
            out["exchange_count"] = static_cast<int64_t>(exchanges.size());
            out["rule_count"] = static_cast<int64_t>(rule_count);
            out["entries"] = std::move(shown);
            print_result(out, opt.json_output, summary);
            return 0;
        }

        if (sub == "forbid") {
            const bool by_exchange = opt.has_exchange && (opt.direction_opt == "tx" || opt.direction_opt == "rx");
            if (opt.positional.size() != 3 || !opt.has_offset || by_exchange == opt.has_entry) {
                return reject_usage("Usage: pl-cli recording forbid <file> (--exchange <n> --direction tx|rx | --entry <seq>) --offset <n>");
            }
            const std::string& path = opt.positional[2];
            auto loaded = pl::TrafficRecorder::import_verified_jsonl(path);
            if (!loaded) return reject_usage(loaded.error().message);
            const bool datagrams = is_udp_target_uri(loaded->meta.target_uri);
            std::vector<RecordedExchange> exchanges;
            if (std::string gerr; !group_exchanges(loaded->entries, datagrams, exchanges, gerr)) return reject_usage(gerr);
            if (by_exchange && (opt.exchange_opt == 0 || opt.exchange_opt > exchanges.size())) {
                return reject_usage("The recording has " + std::to_string(exchanges.size()) + " exchange(s)");
            }
            const auto is_meant = [&](const pl::RecordedEntry& e) {
                if (opt.has_entry) return e.seq == opt.entry_opt;
                const uint64_t after = opt.exchange_opt > 1 ? exchanges[opt.exchange_opt - 2].last_seq : 0;
                return e.seq > after && e.seq <= exchanges[opt.exchange_opt - 1].last_seq &&
                       (e.direction == pl::RecordDirection::Tx) == (opt.direction_opt == "tx");
            };
            const auto starts_there = [&](const pl::FieldRule& r) { return r.offset == opt.offset_opt; };
            std::vector<pl::RecordedEntry*> found;
            for (auto& e : loaded->entries) {
                if (is_meant(e) && std::ranges::any_of(e.rules, starts_there)) found.push_back(&e);
            }
            if (found.empty()) {
                return reject_usage("No rule begins at offset " + std::to_string(opt.offset_opt) + " there; `pl-cli recording show` prints all rules");
            }
            if (found.size() > 1) return reject_usage("Several entries of that exchange have a rule at this offset; name one with --entry <seq>");
            pl::RecordedEntry& entry = *found.front();
            const auto rule = std::ranges::find_if(entry.rules, starts_there);
            const std::string removed = described_rule(*rule);
            entry.rules.erase(rule);
            exchanges.clear();
            if (std::string gerr; !group_exchanges(loaded->entries, datagrams, exchanges, gerr)) {
                return reject_usage("Another rule needs this one: " + gerr);
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "recording";
            out["subcommand"] = "forbid";
            out["file"] = path;
            out["entry"] = static_cast<int64_t>(entry.seq);
            out["removed"] = removed;
            if (!write_recording(path, *loaded, out)) return 1;
            print_result(out, opt.json_output, "Removed from entry " + std::to_string(entry.seq) + " of " + path + ": " + removed);
            return 0;
        }

        if (sub == "allow") {
            if (opt.positional.size() != 3) {
                return reject_usage("Usage: pl-cli recording allow <file> (--offset <n> --length <n> | --after <text> --length <n> | --match <text>) --kind <any|digits|hex|values|checksum> [--max-length <n>] ..., or allow --learn <a.jsonl> <b.jsonl>");
            }
            const std::string& path = opt.positional[2];
            auto loaded = pl::TrafficRecorder::import_verified_jsonl(path);
            if (!loaded) return reject_usage(loaded.error().message);

            const int loc_modes = (opt.has_offset ? 1 : 0) + (opt.has_after ? 1 : 0) + (opt.has_match ? 1 : 0);
            if (loc_modes != 1) {
                return reject_usage("Specify exactly one of --offset, --after, or --match");
            }
            const bool grows = opt.max_length_opt > 0;
            if (opt.min_length_opt > 0 && !grows) return reject_usage("--min-length requires --max-length <n>");
            // The digits from there on, as many as there are
            const bool whole_run = grows && !opt.has_length && !opt.has_match && (opt.kind_opt == "digits" || opt.kind_opt == "hex");
            if ((opt.has_offset || opt.has_after) && !opt.has_length && !whole_run) {
                return reject_usage("--offset and --after require --length <n>; only a field of digits or hex with --max-length does without");
            }
            if (opt.has_after && opt.after_opt.empty()) {
                return reject_usage("--after cannot be empty");
            }
            if (opt.has_match && opt.match_opt.empty()) {
                return reject_usage("--match cannot be empty");
            }
            if (opt.has_match && opt.has_length && opt.length_opt != opt.match_opt.size()) {
                return reject_usage("--length must match --match text length (use --after for bytes following a prefix)");
            }
            const size_t rule_len = opt.has_match ? opt.match_opt.size() : static_cast<size_t>(opt.length_opt);

            std::string dir_mode = opt.direction_opt;
            if (dir_mode.empty()) {
                if (opt.has_from_request || !opt.fill_time_opt.empty() || opt.has_count_from) dir_mode = "rx";
                else if (opt.has_entry || opt.has_after || opt.has_match) dir_mode = "both";
                else return reject_usage("--offset requires --direction tx|rx (or --entry <seq>)");
            }
            if (dir_mode != "tx" && dir_mode != "rx" && dir_mode != "both") {
                return reject_usage("Invalid --direction (expected tx, rx, or both)");
            }
            const int fills = (opt.has_from_request ? 1 : 0) + (opt.fill_time_opt.empty() ? 0 : 1) + (opt.has_count_from ? 1 : 0);
            if (fills > 0 && dir_mode == "tx") {
                return reject_usage("--from-request, --fill-time, and --count-from apply to rx (reply) entries only");
            }
            if (fills > 1) {
                return reject_usage("Specify at most one of --from-request, --fill-time, or --count-from");
            }

            std::string kind_s = opt.kind_opt;
            if (kind_s.empty()) {
                if (!opt.algorithm_opt.empty()) kind_s = "checksum";
                else if (!opt.values_opt.empty() || !opt.values_hex_opt.empty()) kind_s = "values";
                else return reject_usage("Missing --kind (any|digits|hex|values|checksum)");
            }

            pl::FieldRule tmpl;
            tmpl.length = rule_len;
            if (grows) {
                tmpl.min_length = std::max(opt.min_length_opt, 1u);
                tmpl.max_length = opt.max_length_opt;
            }
            if (kind_s == "any") tmpl.kind = pl::RuleKind::Any;
            else if (kind_s == "digits") tmpl.kind = pl::RuleKind::Digits;
            else if (kind_s == "hex") {
                tmpl.kind = pl::RuleKind::Hex;
                if (opt.case_opt.empty() || opt.case_opt == "any") tmpl.hex_case = pl::HexCase::Any;
                else if (opt.case_opt == "upper") tmpl.hex_case = pl::HexCase::Upper;
                else if (opt.case_opt == "lower") tmpl.hex_case = pl::HexCase::Lower;
                else return reject_usage("Invalid --case (expected any, upper, or lower)");
            } else if (kind_s == "values") {
                tmpl.kind = pl::RuleKind::Values;
                if (!opt.values_opt.empty() && !opt.values_hex_opt.empty()) {
                    return reject_usage("Specify either --values/--value or --values-hex/--value-hex, not both");
                }
                if (opt.values_opt.empty() && opt.values_hex_opt.empty()) {
                    return reject_usage("--kind values requires --values/--value or --values-hex/--value-hex");
                }
                if (!opt.values_hex_opt.empty()) {
                    tmpl.values_as_hex = true;
                    auto hex_to_vec = [](std::string_view hx, std::vector<uint8_t>& out_b) -> bool {
                        if ((hx.size() & 1u) != 0) return false;
                        auto nib = [](char c) -> int {
                            if (c >= '0' && c <= '9') return c - '0';
                            if (c >= 'a' && c <= 'f') return 10 + c - 'a';
                            if (c >= 'A' && c <= 'F') return 10 + c - 'A';
                            return -1;
                        };
                        out_b.clear();
                        out_b.reserve(hx.size() / 2);
                        for (size_t k = 0; k < hx.size(); k += 2) {
                            int hi = nib(hx[k]), lo = nib(hx[k + 1]);
                            if (hi < 0 || lo < 0) return false;
                            out_b.push_back(static_cast<uint8_t>((hi << 4) | lo));
                        }
                        return true;
                    };
                    for (const auto& hx : opt.values_hex_opt) {
                        std::vector<uint8_t> b;
                        if (!hex_to_vec(hx, b) || b.size() != rule_len) {
                            return reject_usage("Invalid hex or wrong byte length in --values-hex: " + hx);
                        }
                        tmpl.values.push_back(std::move(b));
                    }
                } else {
                    for (const auto& s : opt.values_opt) {
                        if (s.size() != rule_len) {
                            return reject_usage("Value '" + s + "' length does not match rule length " + std::to_string(rule_len));
                        }
                        tmpl.values.emplace_back(s.begin(), s.end());
                    }
                }
            } else if (kind_s == "checksum") {
                tmpl.kind = pl::RuleKind::Checksum;
                if (opt.algorithm_opt == "xor") {
                    tmpl.checksum_alg = pl::ChecksumAlgorithm::Xor;
                    tmpl.crc_poly = 0; tmpl.crc_init = 0;
                } else if (opt.algorithm_opt == "sum") {
                    tmpl.checksum_alg = pl::ChecksumAlgorithm::Sum;
                    tmpl.crc_poly = 0; tmpl.crc_init = 0;
                } else if (opt.algorithm_opt == "crc8") {
                    tmpl.checksum_alg = pl::ChecksumAlgorithm::Crc8;
                    tmpl.crc_poly = 0x07; tmpl.crc_init = 0x00;
                } else if (opt.algorithm_opt == "crc16") {
                    tmpl.checksum_alg = pl::ChecksumAlgorithm::Crc16;
                    tmpl.crc_poly = 0x1021; tmpl.crc_init = 0xFFFF;
                } else {
                    return reject_usage("--kind checksum requires --algorithm xor|sum|crc8|crc16");
                }
                if (opt.encoding_opt == "binary") tmpl.checksum_encoding = pl::ChecksumEncoding::Binary;
                else if (opt.encoding_opt == "be") tmpl.checksum_encoding = pl::ChecksumEncoding::Be;
                else if (opt.encoding_opt == "le") tmpl.checksum_encoding = pl::ChecksumEncoding::Le;
                else if (opt.encoding_opt == "hex_upper") tmpl.checksum_encoding = pl::ChecksumEncoding::HexUpper;
                else if (opt.encoding_opt == "hex_lower") tmpl.checksum_encoding = pl::ChecksumEncoding::HexLower;
                else return reject_usage("--kind checksum requires --encoding binary|be|le|hex_upper|hex_lower");

                const uint32_t max_p = (tmpl.checksum_alg == pl::ChecksumAlgorithm::Crc16) ? 0xFFFFu : 0xFFu;
                if (opt.has_init) {
                    if (opt.init_opt > max_p) return reject_usage("--init out of range for algorithm");
                    tmpl.crc_init = static_cast<uint16_t>(opt.init_opt);
                }
                if (tmpl.checksum_alg == pl::ChecksumAlgorithm::Crc8 || tmpl.checksum_alg == pl::ChecksumAlgorithm::Crc16) {
                    if (opt.has_poly) {
                        if (opt.poly_opt > max_p) return reject_usage("--poly out of range for algorithm");
                        tmpl.crc_poly = static_cast<uint16_t>(opt.poly_opt);
                    }
                    if (opt.has_xor_out) {
                        if (opt.xor_out_opt > max_p) return reject_usage("--xor-out out of range for algorithm");
                        tmpl.crc_xor_out = static_cast<uint16_t>(opt.xor_out_opt);
                    }
                    tmpl.crc_ref_in = opt.ref_in_opt;
                    tmpl.crc_ref_out = opt.ref_out_opt;
                }
            } else {
                return reject_usage("Unknown --kind '" + kind_s + "'");
            }

            if (opt.has_from_request) {
                if (tmpl.kind == pl::RuleKind::Checksum) return reject_usage("--from-request cannot be used with --kind checksum");
                tmpl.fill = pl::FillKind::Request;
                tmpl.from_offset = static_cast<size_t>(opt.from_request_opt);
            } else if (!opt.fill_time_opt.empty()) {
                if (tmpl.kind == pl::RuleKind::Checksum) return reject_usage("--fill-time cannot be used with --kind checksum");
                tmpl.fill = pl::FillKind::Time;
                if (opt.fill_time_opt == "iso8601_utc") tmpl.time_format = pl::TimeFormat::Iso8601Utc;
                else if (opt.fill_time_opt == "hms_utc") tmpl.time_format = pl::TimeFormat::HmsUtc;
                else if (opt.fill_time_opt == "ymd_utc") tmpl.time_format = pl::TimeFormat::YmdUtc;
                else if (opt.fill_time_opt == "ymdhms_compact") tmpl.time_format = pl::TimeFormat::YmdhmsCompact;
                else if (opt.fill_time_opt == "epoch_s_10") tmpl.time_format = pl::TimeFormat::EpochS10;
                else return reject_usage("Unknown --fill-time format '" + opt.fill_time_opt + "'");
                if (rule_len != pl::time_format_length(tmpl.time_format)) {
                    return reject_usage("Rule length " + std::to_string(rule_len) + " does not match --fill-time length " +
                                        std::to_string(pl::time_format_length(tmpl.time_format)));
                }
            } else if (opt.has_count_from) {
                if (tmpl.kind != pl::RuleKind::Digits) return reject_usage("--count-from requires --kind digits");
                tmpl.fill = pl::FillKind::Counter;
                tmpl.count_from = opt.count_from_opt;
            }
            const auto run_at = [&](std::span<const uint8_t> payload) {
                const auto belongs = [&](uint8_t b) {
                    return (b >= '0' && b <= '9') ||
                           (tmpl.kind == pl::RuleKind::Hex && ((tmpl.hex_case != pl::HexCase::Lower && b >= 'A' && b <= 'F') ||
                                                               (tmpl.hex_case != pl::HexCase::Upper && b >= 'a' && b <= 'f')));
                };
                return static_cast<size_t>(std::ranges::find_if_not(payload, belongs) - payload.begin());
            };

            // Compute exchange index (1-based) for each entry, matching group_exchanges rules.
            const bool datagrams = is_udp_target_uri(loaded->meta.target_uri);
            std::vector<size_t> entry_exchange(loaded->entries.size(), 0);
            size_t cur_ex = 0;
            bool cur_has_reply = false;
            for (size_t i = 0; i < loaded->entries.size(); ++i) {
                const auto dir = loaded->entries[i].direction;
                if (dir != pl::RecordDirection::Tx && dir != pl::RecordDirection::Rx) continue;
                const bool is_tx = (dir == pl::RecordDirection::Tx);
                if (cur_ex == 0 || (is_tx && (datagrams || cur_has_reply))) {
                    ++cur_ex;
                    cur_has_reply = false;
                }
                if (!is_tx) cur_has_reply = true;
                entry_exchange[i] = cur_ex;
            }

            size_t rules_added = 0;
            size_t entries_updated = 0;
            for (size_t i = 0; i < loaded->entries.size(); ++i) {
                auto& e = loaded->entries[i];
                if (e.direction != pl::RecordDirection::Tx && e.direction != pl::RecordDirection::Rx) continue;
                if (opt.has_entry && e.seq != opt.entry_opt) continue;
                if (opt.has_exchange && entry_exchange[i] != opt.exchange_opt) continue;
                if (dir_mode == "tx" && e.direction != pl::RecordDirection::Tx) continue;
                if (dir_mode == "rx" && e.direction != pl::RecordDirection::Rx) continue;

                std::vector<size_t> offsets;
                if (opt.has_offset) {
                    offsets.push_back(static_cast<size_t>(opt.offset_opt));
                } else {
                    std::string_view psv(reinterpret_cast<const char*>(e.payload.data()), e.payload.size());
                    const std::string& needle = opt.has_after ? opt.after_opt : opt.match_opt;
                    size_t pos = 0;
                    while (pos <= psv.size()) {
                        size_t found = psv.find(needle, pos);
                        if (found == std::string_view::npos) break;
                        const size_t target_off = opt.has_after ? (found + needle.size()) : found;
                        if (target_off <= e.payload.size() && rule_len <= e.payload.size() - target_off &&
                            (!whole_run || run_at(std::span(e.payload).subspan(target_off)) > 0)) {
                            offsets.push_back(target_off);
                        }
                        pos = found + needle.size();
                    }
                }
                if (offsets.empty()) continue;

                bool updated = false;
                for (size_t off : offsets) {
                    pl::FieldRule r = tmpl;
                    r.offset = off;
                    if (whole_run) {
                        r.length = off < e.payload.size() ? run_at(std::span(e.payload).subspan(off)) : 0u;
                        if (r.length == 0) {
                            return reject_usage("Entry seq " + std::to_string(e.seq) + " has no " + kind_s + " at offset " + std::to_string(off));
                        }
                    }
                    if (r.kind == pl::RuleKind::Checksum) {
                        r.cover_offset = opt.has_cover_offset ? static_cast<size_t>(opt.cover_offset_opt) : 0u;
                        if (opt.has_cover_length) {
                            r.cover_length = static_cast<size_t>(opt.cover_length_opt);
                        } else {
                            if (off <= r.cover_offset) {
                                return reject_usage("Checksum --cover-offset must precede rule offset when --cover-length is omitted");
                            }
                            r.cover_length = off - r.cover_offset;
                        }
                    }
                    e.rules.push_back(std::move(r));
                    ++rules_added;
                    updated = true;
                }
                if (updated) {
                    if (auto ok = pl::validate_entry_rules(e.payload, e.direction, e.rules); !ok) {
                        return reject_usage("Entry seq " + std::to_string(e.seq) + ": " + ok.error().message);
                    }
                    ++entries_updated;
                }
            }

            if (rules_added == 0) {
                return reject_usage("No matching entries found for recording allow");
            }

            std::vector<RecordedExchange> exchanges;
            if (std::string gerr; !group_exchanges(loaded->entries, datagrams, exchanges, gerr)) {
                return reject_usage(gerr);
            }

            const uint32_t format_version = format_version_of(loaded->entries);
            std::string e_sha, p_sha;
            if (auto wr = pl::TrafficRecorder::write_verified_jsonl(path, *loaded, &e_sha, &p_sha); !wr) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "recording"; err["subcommand"] = "allow";
                err["file"] = path; err["error"] = wr.error().message;
                print_result(err, opt.json_output, "ERROR: " + wr.error().message);
                return 1;
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "recording";
            out["subcommand"] = "allow";
            out["file"] = path;
            out["format_version"] = static_cast<int64_t>(format_version);
            out["rules_added"] = static_cast<int64_t>(rules_added);
            out["entries_updated"] = static_cast<int64_t>(entries_updated);
            out["entries_sha256"] = e_sha;
            out["payload_sha256"] = p_sha;
            print_result(out, opt.json_output,
                         "Added " + std::to_string(rules_added) + " rule(s) across " +
                         std::to_string(entries_updated) + " entry(s) in " + path + " (format_version=" + std::to_string(format_version) + ")");
            return 0;
        }

        if (sub == "diff") {
            if (opt.positional.size() != 4) {
                return reject_usage("Usage: pl-cli recording diff <old.jsonl> <new.jsonl> [--suggest]");
            }
            const std::string& old_path = opt.positional[2];
            const std::string& new_path = opt.positional[3];

            auto old_s = pl::TrafficRecorder::import_verified_jsonl(old_path);
            if (!old_s) return reject_usage("Old recording invalid: " + old_s.error().message);
            auto new_s = pl::TrafficRecorder::import_verified_jsonl(new_path);
            if (!new_s) return reject_usage("New recording invalid: " + new_s.error().message);

            std::vector<RecordedExchange> old_ex, new_ex;
            if (std::string gerr; !group_exchanges(old_s->entries, is_udp_target_uri(old_s->meta.target_uri), old_ex, gerr)) {
                return reject_usage("Old recording: " + gerr);
            }
            if (std::string gerr; !group_exchanges(new_s->entries, is_udp_target_uri(new_s->meta.target_uri), new_ex, gerr)) {
                return reject_usage("New recording: " + gerr);
            }

            const ExchangeAlignment alignment = align_exchanges(old_ex, new_ex);
            constexpr size_t kAbsent = ExchangeAlignment::kAbsent;

            pl::JsonValue diffs = pl::JsonValue::array();
            pl::JsonValue suggestions = pl::JsonValue::array();
            std::vector<std::string> human_lines;

            auto shell_quote_cli_arg = [](std::string_view s) -> std::string {
                auto is_safe = [](unsigned char c) {
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return true;
#ifdef _WIN32
                    return c == '_' || c == '.' || c == '/' || c == '\\' || c == ':' || c == '-' || c == '+' || c == '@';
#else
                    return c == '_' || c == '.' || c == '/' || c == ':' || c == '-' || c == '+' || c == '@';
#endif
                };
                if (!s.empty() && std::all_of(s.begin(), s.end(), [&](char ch) { return is_safe(static_cast<unsigned char>(ch)); })) {
                    return std::string(s);
                }
#ifdef _WIN32
                std::string out;
                out.push_back('"');
                size_t bs = 0;
                for (char ch : s) {
                    if (ch == '\\') {
                        ++bs;
                    } else if (ch == '"') {
                        out.append(bs * 2 + 1, '\\');
                        out.push_back('"');
                        bs = 0;
                    } else {
                        out.append(bs, '\\');
                        bs = 0;
                        out.push_back(ch);
                    }
                }
                out.append(bs * 2, '\\');
                out.push_back('"');
                return out;
#else
                std::string out;
                out.push_back('\'');
                for (char ch : s) {
                    if (ch == '\'') out += "'\\''";
                    else out.push_back(ch);
                }
                out.push_back('\'');
                return out;
#endif
            };
            const std::string quoted_old_path = shell_quote_cli_arg(old_path);

            auto suggest_spans = [&](size_t ex_num, const char* dir_str,
                                     const std::vector<uint8_t>& old_b,
                                     const std::vector<pl::FieldRule>& old_rules,
                                     const std::vector<RecordedExchange::SourceSlice>& slices,
                                     bool single_entry_in_dir,
                                     const std::vector<uint8_t>& live) {
                const auto new_b = pl::with_recorded_fields(old_b, old_rules, live);
                if (!opt.suggest_opt || old_b.size() != new_b.size()) return;
                auto covered = [&](size_t p) {
                    for (const auto& r : old_rules) {
                        if (p >= r.offset && p < r.offset + r.length) return true;
                    }
                    return false;
                };
                for (const auto& sl : slices) {
                    const size_t slice_end = sl.offset + sl.length;
                    size_t pos = sl.offset;
                    while (pos < slice_end) {
                        if (covered(pos) || old_b[pos] == new_b[pos]) { ++pos; continue; }
                        const size_t start = pos;
                        while (pos < slice_end && !covered(pos) && old_b[pos] != new_b[pos]) ++pos;
                        const size_t local_off = start - sl.offset;
                        const size_t len = pos - start;
                        bool all_digits = true;
                        bool all_hex = true;
                        for (size_t k = start; k < pos; ++k) {
                            auto chk = [&](uint8_t b) {
                                const bool d = (b >= '0' && b <= '9');
                                const bool h = d || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
                                if (!d) all_digits = false;
                                if (!h) all_hex = false;
                            };
                            chk(old_b[k]);
                            chk(new_b[k]);
                        }
                        const std::string skind = all_digits ? "digits" : (all_hex ? "hex" : "any");
                        const std::string selector = single_entry_in_dir
                            ? (" --exchange " + std::to_string(ex_num) + " --direction " + dir_str)
                            : (" --entry " + std::to_string(sl.seq));
                        const std::string suggest_cmd = "pl-cli recording allow " + quoted_old_path +
                            selector +
                            " --offset " + std::to_string(local_off) +
                            " --length " + std::to_string(len) +
                            " --kind " + skind;
                        pl::JsonValue sg = pl::JsonValue::object();
                        sg["exchange"] = static_cast<int64_t>(ex_num);
                        sg["entry"] = static_cast<int64_t>(sl.seq);
                        sg["direction"] = dir_str;
                        sg["offset"] = static_cast<int64_t>(local_off);
                        sg["length"] = static_cast<int64_t>(len);
                        sg["kind"] = skind;
                        sg["command"] = suggest_cmd;
                        suggestions.push_back(std::move(sg));
                    }
                }
            };

            for (const auto& [oi, ni] : alignment.pairs) {
                if (oi == kAbsent) {
                    pl::JsonValue d = pl::JsonValue::object();
                    d["kind"] = "added";
                    d["new_exchange"] = static_cast<int64_t>(ni + 1);
                    d["mismatch_byte_offset"] = int64_t{0};
                    d["request_hex"] = bytes_to_hex_cli(new_ex[ni].request);
                    diffs.push_back(std::move(d));
                    human_lines.push_back("  + exchange " + std::to_string(ni + 1) + " (new in " + new_path + ")");
                    continue;
                }
                if (ni == kAbsent) {
                    pl::JsonValue d = pl::JsonValue::object();
                    d["kind"] = "removed";
                    d["old_exchange"] = static_cast<int64_t>(oi + 1);
                    d["mismatch_byte_offset"] = int64_t{0};
                    d["request_hex"] = bytes_to_hex_cli(old_ex[oi].request);
                    diffs.push_back(std::move(d));
                    human_lines.push_back("  - exchange " + std::to_string(oi + 1) + " (gone from " + new_path + ")");
                    continue;
                }
                const auto& a = old_ex[oi];
                const auto& b = new_ex[ni];
                auto rcmp = pl::compare_with_rules(a.request, a.request_rules, b.request);
                if (!rcmp.ok) {
                    pl::JsonValue d = pl::JsonValue::object();
                    d["kind"] = "changed";
                    d["side"] = "request";
                    d["old_exchange"] = static_cast<int64_t>(oi + 1);
                    d["new_exchange"] = static_cast<int64_t>(ni + 1);
                    d["mismatch_exchange"] = static_cast<int64_t>(oi + 1);
                    d["mismatch_byte_offset"] = static_cast<int64_t>(rcmp.mismatch_offset);
                    d["expected_hex"] = bytes_to_hex_cli(a.request);
                    d["actual_hex"] = bytes_to_hex_cli(b.request);
                    std::string line = "  ~ exchange " + std::to_string(oi + 1) + " (new " + std::to_string(ni + 1) +
                                       ") request differs at byte offset " + std::to_string(rcmp.mismatch_offset);
                    attach_rule_mismatch(d, line, rcmp, bytes_to_hex_cli);
                    diffs.push_back(std::move(d));
                    human_lines.push_back(std::move(line));
                    suggest_spans(oi + 1, "tx", a.request, a.request_rules, a.request_slices,
                                  a.request_slices.size() == 1u, b.request);
                    continue;
                }
                const size_t max_r = std::max(a.replies.size(), b.replies.size());
                for (size_t r = 0; r < max_r; ++r) {
                    const std::vector<uint8_t> empty_b;
                    const std::vector<pl::FieldRule> empty_r;
                    const auto& ab = r < a.replies.size() ? a.replies[r] : empty_b;
                    const auto& ar = r < a.reply_rules.size() ? a.reply_rules[r] : empty_r;
                    const auto& bb = r < b.replies.size() ? b.replies[r] : empty_b;
                    const bool count_diff = (r >= a.replies.size() || r >= b.replies.size());
                    auto cmp = pl::compare_with_rules(ab, ar, bb);
                    if (count_diff || !cmp.ok) {
                        pl::JsonValue d = pl::JsonValue::object();
                        d["kind"] = "changed";
                        d["side"] = "reply";
                        d["old_exchange"] = static_cast<int64_t>(oi + 1);
                        d["new_exchange"] = static_cast<int64_t>(ni + 1);
                        d["mismatch_exchange"] = static_cast<int64_t>(oi + 1);
                        d["reply_index"] = static_cast<int64_t>(r);
                        d["mismatch_byte_offset"] = static_cast<int64_t>(count_diff ? 0 : cmp.mismatch_offset);
                        d["expected_hex"] = bytes_to_hex_cli(ab);
                        d["actual_hex"] = bytes_to_hex_cli(bb);
                        std::string line = "  ~ exchange " + std::to_string(oi + 1) +
                                           (oi != ni ? " (new " + std::to_string(ni + 1) + ")" : "") +
                                           " reply differs at byte offset " + std::to_string(count_diff ? 0 : cmp.mismatch_offset);
                        if (!count_diff) attach_rule_mismatch(d, line, cmp, bytes_to_hex_cli);
                        diffs.push_back(std::move(d));
                        human_lines.push_back(std::move(line));
                        if (!count_diff) {
                            const auto& rslices = a.reply_slices[r];
                            suggest_spans(oi + 1, "rx", ab, ar, rslices,
                                          a.replies.size() == 1u && rslices.size() == 1u, bb);
                        }
                    }
                }
            }

            const bool equal = diffs.as_array().empty();
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = equal;
            out["equal"] = equal;
            out["command"] = "recording";
            out["subcommand"] = "diff";
            out["old_file"] = old_path;
            out["new_file"] = new_path;
            out["old_exchanges"] = static_cast<int64_t>(old_ex.size());
            out["new_exchanges"] = static_cast<int64_t>(new_ex.size());
            out["positional_fallback"] = alignment.by_position;
            out["difference_count"] = static_cast<int64_t>(diffs.as_array().size());
            out["differences"] = std::move(diffs);
            if (opt.suggest_opt) out["suggested_rules"] = std::move(suggestions);

            std::string summary;
            if (equal) {
                summary = "Recordings are equal (" + std::to_string(old_ex.size()) + " exchanges)";
            } else {
                summary = "Recordings differ (" + std::to_string(human_lines.size()) + " difference(s)" +
                          (alignment.by_position ? ", compared by position because too much differs" : "") + "):";
                for (const auto& l : human_lines) summary += "\n" + l;
                if (opt.suggest_opt && !out["suggested_rules"].as_array().empty()) {
                    summary += "\nSuggested rules:";
                    for (const auto& sg : out["suggested_rules"].as_array()) {
                        summary += "\n  " + sg.find("command")->as_string();
                    }
                }
            }
            print_result(out, opt.json_output, summary);
            return equal ? 0 : 3;
        }

        return reject_usage("Unknown recording subcommand '" + sub + "' (expected allow, forbid, show, seal, or diff)");
    }

    if (cmd == "replay") {
        if (opt.positional.size() < 2) { print_usage(); return 2; }
        const std::string& in_path = opt.positional[1];
        auto loaded = pl::TrafficRecorder::import_verified_jsonl(in_path);
        if (!loaded) {
            pl::JsonValue err = pl::JsonValue::object();
            const bool tampered = loaded.error().code == pl::ErrorCode::Security;
            err["ok"] = false;
            err["command"] = "replay";
            err["file"] = in_path;
            err["tampered"] = tampered;
            err["error"] = loaded.error().message;
            print_result(err, opt.json_output, (tampered ? "ERROR [TAMPERED]: " : "ERROR: ") + loaded.error().message);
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
        size_t total_allowed_differences = 0;
        const auto mismatch = [&](size_t index, const std::vector<uint8_t>& reply, const std::vector<uint8_t>& live_rx,
                                  const pl::RuleCompareResult& cmp) {
            (void)(*dev)->close();
            const size_t first_diff_offset = cmp.mismatch_offset;
            const uint64_t last_seq = exchanges[index - 1].last_seq;
            std::string detail = "exchange " + std::to_string(index) +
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
            attach_rule_mismatch(err, detail, cmp, bytes_to_hex_cli);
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
        std::vector<uint8_t> last_reply; // of the device
        const auto surplus_after = [&](size_t index, const std::vector<uint8_t>& more) {
            auto live_rx = last_reply;
            live_rx.insert(live_rx.end(), more.begin(), more.end());
            pl::RuleCompareResult cmp;
            cmp.ok = false;
            cmp.incomplete = false;
            cmp.mismatch_offset = last_reply.size();
            return mismatch(index, exchanges[index - 1].replies.back(), live_rx, cmp);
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
            auto expected_rules = ex.reply_rules;
            // A reply that the recording does not hold shows up in front of the next one. After the last request nothing follows.
            const bool silence = expected.empty() && exchange_idx == exchanges.size();
            if (silence) {
                expected.emplace_back();
                expected_rules.emplace_back();
            }
            for (size_t ri = 0; ri < expected.size(); ++ri) {
                const auto& reply = expected[ri];
                const auto& rrules = expected_rules[ri];
                std::vector<uint8_t> live_rx;
                if (stream && silence && !early.empty()) {
                    live_rx = early;
                } else if (stream) {
                    live_rx = read_reply_bytes(stream, opt.timeout_ms, &reply, can_be_early && !silence ? &early : nullptr, &rrules);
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
                auto cmp = pl::compare_with_rules(reply, rrules, live_rx);
                if (!cmp.ok || (dgram && silence)) {
                    if (dgram && silence && cmp.ok) {
                        cmp.ok = false;
                        cmp.incomplete = false;
                        cmp.mismatch_offset = 0;
                    }
                    return mismatch(exchange_idx, reply, live_rx, cmp);
                }
                total_allowed_differences += cmp.allowed_differences;
                last_reply = std::move(live_rx);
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

        const bool byte_exact = (total_allowed_differences == 0);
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
        out["byte_exact"] = byte_exact;
        if (loaded->meta.format_version >= 2 || total_allowed_differences > 0) {
            out["allowed_differences"] = static_cast<int64_t>(total_allowed_differences);
        }
        out["entries_sha256"] = loaded->entries_sha256;
        out["payload_sha256"] = loaded->payload_sha256;
        print_result(out, opt.json_output,
                     byte_exact
                         ? ("Replay PASSED byte-for-byte (" + std::to_string(exchanges.size()) + " exchanges, " + std::to_string(rx_bytes) + " rx bytes)")
                         : ("Replay PASSED under rules (" + std::to_string(exchanges.size()) + " exchanges, " +
                            std::to_string(total_allowed_differences) + " allowed byte difference(s), " + std::to_string(rx_bytes) + " rx bytes)"));
        return 0;
    }

    if (cmd == "serve") {
        size_t client_no = 0; // the client being served, with --loop
        uint64_t requests_answered = 0; // over all clients, for counters
        LinePrinter loop_results;
        bool failure_told = false;
        auto emit_serve_result = [&](pl::JsonValue j, std::string_view human_summary) {
            std::string line(human_summary);
            const bool first_failure = !j["ok"].as_bool() && !std::exchange(failure_told, true);
            if (client_no > 0) {
                j["client"] = static_cast<int64_t>(client_no);
                line = "Client " + std::to_string(client_no) + ": " + line;
            }
            if (opt.json_output) line = j.dump(-1);
            if (opt.loop) {
                loop_results.print(std::move(line), client_no > 0 && !(opt.any_order && first_failure));
            } else {
                std::cout << line << "\n" << std::flush;
            }
        };

        if (opt.positional.size() < 2) {
            if (opt.json_output) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false;
                err["command"] = "serve";
                err["error"] = "Usage: pl-cli serve <recording> (--tcp <host:port> | --udp <host:port> | --pty) [--any-order] [--loop [--count <n>]]";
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
        if (const std::string msg = opt.has_speed && !opt.recorded_times                   ? "--speed needs --recorded-times"
                                    : !opt.ask_device.empty() && !opt.any_order            ? "--ask needs --any-order"
                                    : !opt.ask_device.empty() && !opt.serve_faults.empty() ? "--ask passes replies on as they are, and cannot be combined with --fault"
                                    : opt.accept_other_device && opt.ask_device.empty()    ? "--accept-other-device needs --ask"
                                                                                           : "";
            !msg.empty()) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "serve";
            err["error"] = msg;
            emit_serve_result(err, "ERROR: " + msg);
            return 2;
        }
        const std::string& in_path = opt.positional[1];
        const uint32_t serve_timeout_ms = opt.has_timeout ? opt.timeout_ms : 10000u;

        // 1. Validate the recording BEFORE opening any port or PTY.
        auto loaded = pl::TrafficRecorder::import_verified_jsonl(in_path);
        if (!loaded) {
            const bool tampered = loaded.error().code == pl::ErrorCode::Security;
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false;
            err["command"] = "serve";
            err["file"] = in_path;
            err["tampered"] = tampered;
            err["error"] = loaded.error().message;
            emit_serve_result(err, (tampered ? "ERROR [TAMPERED]: " : "ERROR: ") + loaded.error().message);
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
        // The exchanges have the bytes now. Only --ask needs them once more, to write the recording anew.
        for (auto& e : loaded->entries) {
            if (opt.ask_device.empty()) std::vector<uint8_t>{}.swap(e.payload);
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

        // The device for what the recording does not know. It is not opened before a client asks that.
        std::optional<AskedDevice> asked_device;
        if (!opt.ask_device.empty()) {
            const auto refuse = [&](int exit_code, const std::string& msg, const std::string& error_code) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                if (!error_code.empty()) err["error_code"] = error_code;
                err["error"] = msg;
                emit_serve_result(err, "ERROR: " + msg);
                return exit_code;
            };
            ResolvedVirtualDevice rv;
            std::string error;
            std::string error_code;
            if (const int rrc = resolve_target_or_virtual(opt.ask_device, opt, sim_hub, rv, error, error_code, false); rrc != 0) {
                return refuse(rrc, error, error_code);
            }
            const auto is_this_device = [&](const std::string& recorded) { return recorded == rv.uri || (rv.is_named && recorded == rv.name); };
            if (!opt.accept_other_device && !is_this_device(loaded->meta.target_uri) &&
                std::ranges::none_of(loaded->entries, is_this_device, &pl::RecordedEntry::transport)) {
                return refuse(2, "The recording was made with " + loaded->meta.target_uri + ", not with " + opt.ask_device +
                                     "; requests go to another device only with --accept-other-device", "OTHER_DEVICE");
            }
            auto device = registry.create_from_uri(rv.uri);
            if (!device) return refuse(1, device.error().message, "");
            const bool takes_stream = (*device)->as_stream() != nullptr;
            if (takes_stream == use_udp && (takes_stream || (*device)->as_datagram())) {
                return refuse(2, use_udp ? "The device takes a stream of bytes; use --tcp or --pty" : "The device takes datagrams; use --udp", "");
            }
            if (!std::ofstream(in_path, std::ios::binary | std::ios::app)) return refuse(2, "Cannot write to " + in_path + ", to which --ask adds", "");
            asked_device.emplace(registry, AskedDevice::Target{.id = rv.is_named ? rv.name : rv.uri,
                                                               .uri = rv.uri,
                                                               .datagrams = use_udp,
                                                               .greets = !use_udp && exchanges.front().request.empty(),
                                                               .timeout_ms = serve_timeout_ms});
        }

        // One client: the time limits the whole session. With --loop it starts again with every client, every exchange,
        // and whatever part of a request arrives or of a reply the client takes, so it limits each wait for the next part.
        // With --any-order too: nobody knows how many requests will come.
        // What the device itself takes for a late reply does not count.
        // What the system has buffered of a reply counts as taken.
        auto deadline_end = Clock::now() + std::chrono::milliseconds(serve_timeout_ms);
        const bool limits_each_wait = opt.loop || opt.any_order;
        auto renew_deadline = [&]() {
            if (limits_each_wait) deadline_end = Clock::now() + std::chrono::milliseconds(serve_timeout_ms);
            return deadline_end;
        };
        auto remaining_ms = [&]() -> int {
            auto now = Clock::now();
            if (now >= deadline_end || stop_requested()) return 0;
            return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline_end - now).count());
        };

        auto emit_ready = [&](const std::string& transport, const std::string& endpoint, uint16_t actual_port) {
            // Whoever reads that the device is ready may end it at once.
            if (opt.loop) {
                finish_on_ctrl_c();
                if (opt.until_stdin_ends) finish_when_stdin_ends();
#ifndef _WIN32
                // Whoever reads the results may leave before the device does.
                (void)std::signal(SIGPIPE, SIG_IGN);
#endif
            }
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
                if (opt.any_order) rdy["any_order"] = true;
                if (opt.recorded_times) {
                    rdy["recorded_times"] = true;
                    rdy["speed"] = opt.speed;
                }
                if (asked_device) rdy["ask"] = opt.ask_device;
                std::cout << rdy.dump(-1) << "\n" << std::flush;
            } else {
                std::cout << "SERVE_READY " << transport << "=" << endpoint
                          << " exchanges=" << exchanges.size() << (opt.loop ? " loop=on" : "")
                          << (opt.any_order ? " any_order=on" : "") << (opt.recorded_times ? " recorded_times=on" : "") << (asked_device ? " ask=" + opt.ask_device : "") << "\n" << std::flush;
            }
        };

        /* With --recorded-times: when the pieces of a reply of this size follow each other, and the first one the request. */
        const auto recorded_times = [&](const std::vector<RecordedPiece>& pieces, size_t recorded_size, size_t size) {
            struct Piece { size_t at; Clock::duration after; };
            std::vector<Piece> times;
            if (!opt.recorded_times) return times;
            for (const auto& piece : pieces) {
                // Where a field has grown, nobody knows which bytes came later.
                if (!times.empty() && size != recorded_size) break;
                times.push_back({piece.at, std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double, std::nano>(piece.after) / opt.speed)});
            }
            return times;
        };
        /* Holds a reply back. client_left(ms) waits that long, or less if the client leaves. False if it has left. */
        auto wait_before_reply = [&](Clock::duration delay, auto&& client_left, bool as_recorded = false) {
            // The device takes this time, not the client: where each wait has its limit it does not count, and never if
            // it is in the recording.
            const auto late = Clock::now() + delay;
            if (as_recorded && !limits_each_wait) deadline_end += std::max(delay, Clock::duration::zero());
            const auto until = limits_each_wait ? late : std::min(deadline_end, late);
            while (!stop_requested() && Clock::now() < until) {
                if (client_left(wait_slice_ms(until))) return false;
            }
            renew_deadline();
            return true;
        };
        /* A late reply over a socket cannot reach another client, so nothing needs to be watched. */
        auto only_wait = [](int wait_ms) {
#ifdef _WIN32
            std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
#else
            (void)::poll(nullptr, 0, wait_ms); // to save energy, macOS lets a sleep end up to 75 ms late, but not this
#endif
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
                          std::to_string(faults.fired) + " faults shown)";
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
        bool write_timed_out = false;
        bool device_removed = false;
        bool client_here = false;
        bool server_failed = false; // no other client can be served
        constexpr int kNoClient = -1;
        /* What only --any-order has. */
        std::optional<RequestBook> book;
        std::vector<bool> asked_by_anybody;
        std::optional<uint64_t> ignored_datagrams; // over UDP
        // What came before the end of the loop is judged, but no longer answered. A client that never stops sending does
        // not keep the device here.
        size_t looks_after_stop = 4096;
        const auto look_after_stop = [&]() { return opt.any_order && stop_requested() && looks_after_stop > 0 && looks_after_stop-- > 0; };
        // The system may still have to hand over what a client sent just before the end: all these looks together wait
        // that long for it.
        constexpr auto kOnItsWay = std::chrono::milliseconds(50);
        std::optional<Clock::time_point> stop_seen;
        const auto wait_after_stop_ms = [&]() {
            if (!stop_seen) stop_seen = Clock::now();
            return wait_slice_ms(*stop_seen + kOnItsWay);
        };
        struct AnyOrderClient {
            ClientMemory memory;
            size_t requests{0};
            size_t tx_bytes{0};
            size_t rx_bytes{0};
            size_t from_device{0};
            size_t added{0}; // to the recording
        };
        size_t all_from_device = 0;
        size_t all_added = 0;
        std::string ask_error; // why the device could not be asked
        /* With --ask: what is shown in place of a request that holds credentials, unless --keep-credentials was given. */
        const auto without_credentials = [&](std::span<const uint8_t> request, bool from_device) -> std::optional<std::vector<uint8_t>> {
            if (!asked_device || opt.keep_credentials) return std::nullopt;
            const std::string text(request.begin(), request.end());
            std::string shown = pl::DiagnosticsBus::redact_sensitive(text);
            if (shown == text) {
                if (!from_device || !asked_device->asked_with_credentials()) return std::nullopt;
                shown = "[REDACTED]"; // a part of them
            }
            return std::vector<uint8_t>(shown.begin(), shown.end());
        };
        if (opt.any_order) {
            book.emplace(exchanges, use_udp);
            for (auto& ex : exchanges) { // the book has their bytes
                std::vector<uint8_t>{}.swap(ex.request);
                std::vector<std::vector<uint8_t>>{}.swap(ex.replies);
            }
            asked_by_anybody.resize(book->requests().size());
            if (const auto two = book->ambiguous()) {
                const auto shown = [&](const RecordedAnswer& a) {
                    const auto redacted = without_credentials(a.request.bytes, false);
                    return std::to_string(a.exchange) + " " + shown_bytes(redacted ? *redacted : a.request.bytes) + (redacted ? " (credentials redacted)" : "");
                };
                const std::string msg = "The same request can fit exchange " + shown(*two->first) + " and exchange " + shown(*two->second) +
                                        ", and their rules do not tell which of them is meant";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                pl::JsonValue both = pl::JsonValue::array();
                both.push_back(static_cast<int64_t>(two->first->exchange));
                both.push_back(static_cast<int64_t>(two->second->exchange));
                err["ambiguous_exchanges"] = std::move(both);
                err["error"] = msg;
                emit_serve_result(err, "ERROR: " + msg);
                return 3;
            }
        }
        const auto unused_requests = [&](auto&& was_asked) {
            pl::JsonValue unused = pl::JsonValue::array();
            for (size_t i = 0; i < book->requests().size(); ++i) {
                if (was_asked(i)) continue;
                const RecordedAnswer& first = book->requests()[i].answers.front();
                pl::JsonValue j = pl::JsonValue::object();
                j["exchange"] = static_cast<int64_t>(first.exchange);
                const auto redacted = without_credentials(first.request.bytes, false);
                j["request_hex"] = bytes_to_hex_cli(redacted ? *redacted : first.request.bytes);
                if (redacted) j["redacted"] = true;
                unused.push_back(std::move(j));
            }
            return unused;
        };
        const auto prepare_message = [&](const RecordedMessage& message, const RecordedMessage& recorded, std::span<const uint8_t> received) {
            const int64_t now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            return pl::synthesize_reply(message.bytes, message.rules, {recorded.bytes, recorded.rules, received, requests_answered}, now_unix, false);
        };
        /* The client has left, or has been quiet for too long. */
        const auto emit_any_order_done = [&](const AnyOrderClient& client, const std::string& endpoint, const pl::JsonValue& activations, size_t fired, bool timed_out) -> int {
            const auto unused = unused_requests([&](size_t i) { return client.memory.has_asked(i); });
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["command"] = "serve";
            out["event"] = "done";
            out["file"] = in_path;
            out["transport"] = serve_transport;
            out["endpoint"] = endpoint;
            out["any_order"] = true;
            out["requests"] = static_cast<int64_t>(client.requests);
            out["unused_requests"] = unused;
            out["tx_bytes_received"] = static_cast<int64_t>(client.tx_bytes);
            out["rx_bytes_sent"] = static_cast<int64_t>(client.rx_bytes);
            out["entries_sha256"] = loaded->entries_sha256;
            out["payload_sha256"] = loaded->payload_sha256;
            if (timed_out) out["timed_out"] = true;
            if (ignored_datagrams) out["ignored_other_sender_datagrams"] = static_cast<int64_t>(*ignored_datagrams);
            if (asked_device) {
                out["from_device"] = static_cast<int64_t>(client.from_device);
                out["added_exchanges"] = static_cast<int64_t>(client.added);
            }
            std::string summary = "Serve PASSED (" + serve_transport + ", " + std::to_string(client.requests) + " requests, " +
                                  std::to_string(client.rx_bytes) + " reply bytes, " + std::to_string(unused.as_array().size()) + " of " +
                                  std::to_string(book->requests().size()) + " recorded requests did not come";
            if (faults.active()) {
                out["fault_activations"] = activations;
                summary += ", " + std::to_string(fired) + " faults shown";
            }
            if (asked_device) {
                summary += ", the device answered " + std::to_string(client.from_device) + ", " + std::to_string(client.added) + " exchanges added";
            }
            if (timed_out) summary += "; the client was quiet for " + std::to_string(serve_timeout_ms) + " ms";
            emit_serve_result(out, summary + ")");
            ++clients_complete;
            return 0;
        };
        /* The recording has no such request, or only its beginning has come. `why` says so in the second case. */
        const auto emit_unknown_request = [&](const RequestBook::Match& match, const std::vector<uint8_t>& received, const std::string& endpoint,
                                              const std::string& why, bool timed_out, const pl::JsonValue& activations) -> int {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
            err["transport"] = serve_transport; err["endpoint"] = endpoint;
            err["any_order"] = true;
            const auto shown = without_credentials(received, false);
            err["actual_hex"] = bytes_to_hex_cli(shown ? *shown : received);
            if (shown) err["redacted"] = true;
            std::string msg = (why.empty() ? "Unexpected request " : "Incomplete request ") + shown_bytes(shown ? *shown : received) +
                              (shown ? " (credentials redacted)" : "") + why;
            if (book->requests().empty()) {
                msg += ": the recording has none";
            } else {
                const RecordedAnswer& like = book->requests()[match.request].answers.front();
                const auto redacted = without_credentials(like.request.bytes, false);
                const std::vector<uint8_t>& recorded = redacted ? *redacted : like.request.bytes;
                msg += ": most like exchange " + std::to_string(like.exchange) + ", " + shown_bytes(recorded) +
                       (redacted ? " (credentials redacted)" : "") + ", up to byte offset " + std::to_string(match.why.mismatch_offset);
                err["mismatch_exchange"] = static_cast<int64_t>(like.exchange);
                err["mismatch_byte_offset"] = static_cast<int64_t>(match.why.mismatch_offset);
                err["expected_hex"] = bytes_to_hex_cli(recorded);
                if (redacted) { // the values of a rule can be credentials, too
                    err["redacted"] = true;
                    err["incomplete"] = match.why.incomplete;
                } else {
                    attach_rule_mismatch(err, msg, match.why, bytes_to_hex_cli);
                }
            }
            if (const std::string reason = std::exchange(ask_error, {}); !reason.empty()) {
                err["ask_error"] = reason;
                msg += "; " + opt.ask_device + " could not be asked: " + reason;
            }
            if (timed_out) err["timed_out"] = true;
            if (ignored_datagrams) err["ignored_other_sender_datagrams"] = static_cast<int64_t>(*ignored_datagrams);
            if (faults.active()) err["fault_activations"] = activations;
            err["error"] = msg;
            emit_serve_result(err, "ERROR: " + msg);
            return 3;
        };
        const auto emit_not_answered = [&](const std::string& msg, const std::string& endpoint, bool timed_out) -> int {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
            err["transport"] = serve_transport; err["endpoint"] = endpoint;
            err["any_order"] = true;
            err["timed_out"] = timed_out;
            if (ignored_datagrams) err["ignored_other_sender_datagrams"] = static_cast<int64_t>(*ignored_datagrams);
            err["error"] = msg;
            emit_serve_result(err, "ERROR: " + msg);
            return 1;
        };

        constexpr size_t kShownBytes = 256; // of an unexpected request
        /* With --ask: where the reply to a request comes from. */
        const auto tell_request = [&](std::span<const uint8_t> request, pl::JsonValue j, const std::string& how) {
            if (!asked_device) return;
            const auto redacted = without_credentials(request, j["source"].as_string() == "device");
            const std::span<const uint8_t> told = redacted ? std::span<const uint8_t>(*redacted) : request;
            const auto shown = told.first(std::min(told.size(), kShownBytes));
            j["ok"] = true;
            j["command"] = "serve";
            j["event"] = "request";
            j["request_hex"] = bytes_to_hex_cli({shown.begin(), shown.end()});
            j["request_bytes"] = static_cast<int64_t>(request.size());
            if (redacted) j["redacted"] = true;
            emit_serve_result(std::move(j), "Request " + shown_bytes(told) + (redacted ? " (credentials redacted)" : "") + ": " + how);
        };
        const auto tell_recorded = [&](std::span<const uint8_t> request, size_t exchange) {
            pl::JsonValue j = pl::JsonValue::object();
            j["source"] = "recording";
            j["exchange"] = static_cast<int64_t>(exchange);
            tell_request(request, std::move(j), "from the recording, exchange " + std::to_string(exchange));
        };
        /* The client has what the device said. Adds it to the recording, and says so. A result ends the session. */
        const auto learn_answer = [&](AnyOrderClient& client, std::span<const uint8_t> request, AskedDevice::Outcome outcome,
                                      const std::string& endpoint) -> std::optional<int> {
            pl::JsonValue j = pl::JsonValue::object();
            j["source"] = "device";
            j["answered"] = outcome == AskedDevice::Outcome::Answered;
            const auto not_added = [&](const std::string& reason) {
                j["added"] = false;
                j["reason"] = reason;
                tell_request(request, j, std::string(outcome == AskedDevice::Outcome::Answered ? "answered by" : "sent to") + " the device, not added: " + reason);
            };
            if (outcome != AskedDevice::Outcome::Answered) {
                not_added(asked_device->why());
                return std::nullopt;
            }
            ++client.from_device;
            ++all_from_device;
            if (asked_device->forgot_requests()) {
                not_added("too many requests before it had no reply");
                return std::nullopt;
            }
            const auto asked_before = std::ranges::count(loaded->entries, pl::RecordDirection::Tx, &pl::RecordedEntry::direction);
            auto entries = asked_device->entries(static_cast<size_t>(asked_before), opt.keep_credentials);
            if (std::ranges::any_of(entries, &pl::RecordedEntry::redacted)) {
                not_added("it holds credentials (--keep-credentials adds them)");
                return std::nullopt;
            }
            std::vector<RecordedExchange> one;
            std::string error;
            (void)group_exchanges(entries, use_udp, one, error); // without rules nothing can be wrong
            const auto behind = add_to_recording(in_path, *loaded, std::move(entries), use_udp, error);
            if (!behind) {
                not_added(error);
                return emit_not_answered("The client has the device's reply, but it could not be added to the recording: " + error, endpoint, false);
            }
            // Over UDP, a request without a reply before this one is an exchange of its own.
            const size_t first = exchanges.size() + (*behind > 0 ? 0u : 1u);
            exchanges.insert(exchanges.begin() + static_cast<ptrdiff_t>(first - 1u), one.begin(), one.end());
            const auto requests = book->add(one, first);
            const size_t number = first + one.size() - 1u;
            asked_by_anybody.resize(book->requests().size());
            for (const size_t r : requests) {
                (void)client.memory.ask(r);
                (void)client.memory.told();
                asked_by_anybody[r] = true;
            }
            ++requests_answered;
            client.added += one.size();
            all_added += one.size();
            j["added"] = true;
            j["exchange"] = static_cast<int64_t>(number);
            tell_request(request, j, "answered by the device, added as exchange " + std::to_string(number));
            return std::nullopt;
        };

        const auto finish_loop = [&](const std::string& endpoint, size_t clients, int worst) -> int {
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
            std::string summary = "Serve ENDED (" + serve_transport + ", " + std::to_string(clients) + " clients, " +
                                  std::to_string(clients_complete) + (opt.any_order ? " sent only what the recording knows)" : " got every reply)");
            if (opt.any_order) {
                out["any_order"] = true;
                out["unused_requests"] = unused_requests([&](size_t i) { return asked_by_anybody[i]; });
                if (ignored_datagrams) out["ignored_other_sender_datagrams"] = static_cast<int64_t>(*ignored_datagrams);
            }
            if (asked_device) {
                out["from_device"] = static_cast<int64_t>(all_from_device);
                out["added_exchanges"] = static_cast<int64_t>(all_added);
                summary += ", the device answered " + std::to_string(all_from_device) + ", " + std::to_string(all_added) + " exchanges added";
            }
            emit_serve_result(out, summary);
            // A write into a full pipe cannot be interrupted. The rest of the output is lost, the exit code is not.
            if (!loop_results.finish()) std::_Exit(worst);
            return worst;
        };
        /* Calls serve_client(last) for the one client, or with --loop for one after another. */
        auto serve_clients = [&](const std::string& endpoint, auto&& serve_client) -> int {
            if (!opt.loop) return serve_client(true);
            int worst = 0;
            size_t clients = 0;
            // In any order, also what has come before the end of the input is judged.
            while ((opt.any_order || !stop_requested()) && !server_failed && (!opt.has_count || clients < opt.count_opt)) {
                write_timed_out = device_removed = client_here = false;
                faults.begin_client();
                renew_deadline();
                client_no = clients + 1u;
                const int rc = serve_client(opt.has_count && client_no == opt.count_opt);
                client_no = 0;
                if (rc == kNoClient) break;
                ++clients;
                faults_shown += faults.fired;
                worst = std::max(worst, rc);
            }
            return finish_loop(endpoint, clients, worst);
        };

        enum class Delivered { Yes, SessionOver, NotTaken };
        /* Sends a reply over a stream, as --fault wants it. */
        const auto deliver = [&](std::vector<uint8_t> reply, const auto& times, const std::string& transport, auto&& read_some, auto&& write_all, auto&& client_left, size_t& rx_bytes) {
            auto due = Clock::now();
            size_t next = 0;
            /* Waits for the time of the piece that begins here. */
            const auto wait_as_recorded = [&](size_t off) {
                for (; next < times.size() && times[next].at <= off; ++next) {
                    due += times[next].after;
                    if (!wait_before_reply(due - Clock::now(), client_left, true)) return false;
                }
                return true;
            };
            ServeFaults::Delivery delivery;
            const auto action = faults.answer(transport, reply, delivery);
            if (action == ServeFaults::Answer::Disconnect) {
                device_removed = true;
                return Delivered::SessionOver;
            }
            if (action == ServeFaults::Answer::NoReply) {
                // The device keeps listening and says nothing until the client gives up.
                uint8_t ignored[256];
                while (read_some(ignored, sizeof(ignored), deadline_end) > 0) {}
                return Delivered::SessionOver;
            }
            if (!wait_as_recorded(0) || !wait_before_reply(std::chrono::milliseconds(delivery.delay_ms), client_left)) return Delivered::SessionOver;
            due += std::chrono::milliseconds(delivery.delay_ms);
            for (size_t off = 0, end = 0; off < reply.size(); off = end) {
                if (off > 0 && delivery.piece_bytes > 0 && !wait_before_reply(std::chrono::milliseconds(5), client_left)) return Delivered::SessionOver;
                if (!wait_as_recorded(off)) return Delivered::SessionOver;
                end = delivery.piece_bytes > 0 ? std::min(off + delivery.piece_bytes, reply.size()) : reply.size();
                if (next < times.size()) end = std::min(end, times[next].at);
                if (!write_all(reply.data() + off, end - off)) return Delivered::NotTaken;
            }
            rx_bytes += reply.size();
            return Delivered::Yes;
        };
        // Best-effort brief drain so error message shows full unexpected frame.
        // A terminal hands what is left of it to the next client, so with --loop it is read to its end.
        const auto read_rest = [&](std::vector<uint8_t>& received, const std::string& transport, auto&& read_some) {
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

        // So long a client may pause within a request whose beginning is a request of the recording, too.
        constexpr std::chrono::milliseconds kWithinRequest{300};
        // With --ask: so long what has come can still become a request of the recording.
        constexpr std::chrono::milliseconds kInPart{1000};
        /* Any request of the recording at any time, until the client leaves, or is quiet for --timeout. */
        const auto serve_in_any_order = [&](auto&& read_some, auto&& write_all, auto&& client_left, const std::string& endpoint) -> int {
            AnyOrderClient client{ClientMemory{*book}};
            const auto done = [&](bool timed_out) { return emit_any_order_done(client, endpoint, activations_to_json(faults.injector), faults.fired, timed_out); };
            std::vector<uint8_t> pending;
            bool client_gone = false; // seen while the device was asked, or while it paused
            /* What nobody has asked for comes at its time, or before the answer to what the client asks next. False if it has left. */
            const auto wait_unless_asked = [&](Clock::duration delay) {
                const auto until = Clock::now() + delay;
                while (pending.empty() && !stop_requested() && Clock::now() < until) {
                    uint8_t buf[4096];
                    const int n = read_some(buf, sizeof(buf), until);
                    if (n > 0) pending.assign(buf, buf + n);
                    client_gone = n == 0;
                    if (client_gone || (n < 0 && Clock::now() < until)) return false;
                }
                renew_deadline();
                return true;
            };
            /* Sends one message of the recording. A result ends the session. */
            const auto send = [&](const RecordedMessage& message, const RecordedMessage& recorded, std::span<const uint8_t> received,
                                  size_t exchange, bool asked) -> std::optional<int> {
                auto prepared = prepare_message(message, recorded, received);
                const std::string at = exchange > 0 ? " of exchange " + std::to_string(exchange) : " at the start";
                if (!prepared) return emit_not_answered("Failed to prepare the recorded reply" + at + ": " + prepared.error().message, endpoint, false);
                if (asked) ++requests_answered;
                Delivered sent = Delivered::Yes;
                if (stop_requested()) return std::nullopt; // nobody waits for it any more
                const auto times = recorded_times(message.pieces, message.bytes.size(), prepared->size());
                if (asked) {
                    sent = deliver(std::move(*prepared), times, serve_transport, read_some, write_all, client_left, client.rx_bytes);
                } else {
                    for (size_t i = 0, off = 0; off < prepared->size() && sent == Delivered::Yes; ++i) {
                        if (i < times.size() && !wait_unless_asked(times[i].after)) return std::nullopt;
                        const size_t end = i + 1 < times.size() ? times[i + 1].at : prepared->size();
                        if (write_all(prepared->data() + off, end - off)) client.rx_bytes += end - off;
                        else sent = Delivered::NotTaken;
                        off = end;
                    }
                }
                if (sent == Delivered::Yes) return std::nullopt;
                const bool timed_out = !stop_requested() && (write_timed_out || remaining_ms() <= 0);
                if (sent == Delivered::SessionOver || (!timed_out && faults.shown())) return done(false);
                return emit_not_answered((timed_out ? "Timed out writing the recorded reply" : "Failed to write the recorded reply") + at, endpoint, timed_out);
            };
            for (const auto& message : book->greeting()) {
                if (const auto ended = send(message, {}, {}, 0, false)) return *ended;
                ++requests_answered; // a counter in the file gives the same numbers without --any-order
            }

            constexpr size_t kMostPending = 1024u * 1024u;
            bool no_more = false; // of the request that has come
            /* Sends a request to the device, and its reply to the client. A result ends the session. */
            const auto ask_device = [&](const std::vector<uint8_t>& request, const RequestBook::Match& match) -> std::optional<int> {
                client.tx_bytes += request.size();
                ++client.requests;
                const auto who_waits = [&]() {
                    if (pending.empty()) return client_gone ? Waits::ForServer : Waits::Nobody;
                    return book->find(pending).found == RequestBook::Found::Unknown ? Waits::ForDevice : Waits::ForServer;
                };
                Waits waits = who_waits();
                bool taken = true;
                const Asker asker{
                    .give = [&](std::span<const uint8_t> data) {
                        renew_deadline();
                        taken = write_all(data.data(), data.size());
                        if (taken) client.rx_bytes += data.size();
                        return taken;
                    },
                    .waits = [&]() {
                        if (client_gone || pending.size() >= kMostPending) return waits;
                        uint8_t buf[4096];
                        const int n = read_some(buf, sizeof(buf), Clock::now() + std::chrono::milliseconds(1));
                        client_gone = n == 0;
                        if (n > 0) pending.insert(pending.end(), buf, buf + n);
                        if (n >= 0) waits = who_waits();
                        return waits;
                    }};
                const auto outcome = asked_device->ask(request, asker);
                renew_deadline();
                if (outcome == AskedDevice::Outcome::NotReached) {
                    ask_error = asked_device->why();
                    return emit_unknown_request(match, request, endpoint, "", false, activations_to_json(faults.injector));
                }
                if (const auto ended = learn_answer(client, request, outcome, endpoint)) return ended;
                if (taken || stop_requested()) return std::nullopt;
                return emit_not_answered(write_timed_out ? "Timed out writing the reply of the device" : "Failed to write the reply of the device", endpoint, write_timed_out);
            };
            while (true) {
                const auto match = pending.empty() ? RequestBook::Match{} : book->find(pending);
                const bool can_go_on = match.found == RequestBook::Found::WholeOrMore && !no_more;
                // With --ask, a request that is not in the recording has ended with its line, or when the client pauses.
                // Of a longer one the device gets what has come, and the rest as the next request.
                const bool can_ask = asked_device && !pending.empty() && !stop_requested();
                const bool to_ask = can_ask && match.found == RequestBook::Found::Unknown;
                const auto line = to_ask ? end_of_line(pending) : std::nullopt;
                const bool ends_later = to_ask && !line && !no_more && pending.size() < kMostPending;
                const bool in_part = match.found == RequestBook::Found::Part && !(can_ask && no_more);
                if (pending.empty() || in_part || can_go_on || ends_later) {
                    uint8_t buf[4096];
                    const auto pause = can_go_on || ends_later ? kWithinRequest : kInPart;
                    const bool ends_with_pause = can_go_on || can_ask;
                    const int n = client_gone ? 0 : read_some(buf, sizeof(buf), ends_with_pause ? std::min(deadline_end, Clock::now() + pause) : deadline_end);
                    if (n > 0) {
                        pending.insert(pending.end(), buf, buf + n);
                        // To look up a long request for each piece of it would take minutes: first comes what is there.
                        for (size_t enough = in_part && pending.size() >= 65536u ? 2u * pending.size() : 0u; pending.size() < enough && !client_gone;) {
                            const int more = read_some(buf, sizeof(buf), Clock::now() + std::chrono::milliseconds(1));
                            if (more < 0) break;
                            client_gone = more == 0;
                            pending.insert(pending.end(), buf, buf + more);
                        }
                        renew_deadline();
                        continue;
                    }
                    no_more = true;
                    if (can_go_on || ends_later || (can_ask && n < 0 && !stop_requested())) continue;
                    if (!client_here && stop_requested()) return kNoClient;
                    const bool timed_out = n < 0 && remaining_ms() <= 0 && !stop_requested();
                    if (!client_here) return emit_not_answered("Timed out waiting for a request", endpoint, timed_out);
                    if (pending.empty() || faults.shown()) return done(timed_out);
                    return emit_unknown_request(match, pending, endpoint,
                                                n == 0 ? " (client closed early)" : timed_out ? " (timed out waiting for the rest)"
                                                                            : stop_requested() ? " (stopped)" : " (read error)",
                                                timed_out, activations_to_json(faults.injector));
                }
                no_more = false;
                if (to_ask || (can_ask && match.found == RequestBook::Found::Part)) {
                    const auto end = pending.begin() + static_cast<ptrdiff_t>(line.value_or(pending.size()));
                    const std::vector<uint8_t> request(pending.begin(), end);
                    pending.erase(pending.begin(), end);
                    if (const auto ended = ask_device(request, match)) return *ended;
                    continue;
                }
                if (match.found == RequestBook::Found::Unknown) {
                    read_rest(pending, serve_transport, read_some);
                    if (!book->requests().empty()) return emit_unknown_request(book->find(pending), pending, endpoint, "", false, activations_to_json(faults.injector));
                    return emit_unknown_request(match, pending, endpoint, "", false, activations_to_json(faults.injector));
                }
                std::vector<uint8_t> received(pending.begin() + static_cast<ptrdiff_t>(match.length), pending.end());
                received.swap(pending); // a long request must not stay in memory twice
                received.resize(match.length);
                client.tx_bytes += received.size();
                ++client.requests;
                asked_by_anybody[match.request] = true;
                const RecordedAnswer& answer = client.memory.ask(match.request);
                tell_recorded(received, answer.exchange);
                for (const auto& reply : answer.replies) {
                    if (const auto ended = send(reply, answer.request, received, answer.exchange, true)) return *ended;
                }
                if (client.memory.told()) {
                    for (const auto& message : answer.unasked) {
                        if (const auto ended = send(message, answer.request, received, answer.exchange, false)) return *ended;
                    }
                }
                renew_deadline();
            }
        };
        /* after_last() returns what the client sends after the last exchange, as long as the device still listens. */
        auto serve_exchanges = [&](auto&& read_some, auto&& write_all, auto&& client_left, auto&& after_last, const std::string& transport, const std::string& endpoint) -> int {
            size_t tx_bytes = 0;
            size_t rx_bytes = 0;
            auto finish = [&](size_t served) {
                pl::JsonValue out = pl::JsonValue::object();
                return emit_done(out, endpoint, served, tx_bytes, rx_bytes);
            };
            std::vector<uint8_t> buf(65536u);
            for (size_t idx = 0; idx < exchanges.size(); ++idx) {
                renew_deadline();
                const size_t exchange_idx = idx + 1u;
                const auto& expected = exchanges[idx].request;
                const auto& req_rules = exchanges[idx].request_rules;
                std::vector<uint8_t> received;
                received.reserve(expected.size());

                // To compare a long request from its beginning for each piece of it would take minutes.
                auto check_received = [&, compared = size_t{0}]() mutable {
                    if (!req_rules.empty()) return pl::check_prefix_with_rules(expected, req_rules, received);
                    const size_t known = std::min(received.size(), expected.size());
                    const auto want = std::span(expected).first(known).subspan(compared);
                    const auto got = std::span(received).first(known).subspan(compared);
                    compared += static_cast<size_t>(std::ranges::mismatch(want, got).in1 - want.begin());
                    pl::RuleCompareResult cmp;
                    cmp.ok = compared == received.size();
                    if (cmp.ok) {
                        cmp.missing = expected.size() - compared;
                        cmp.incomplete = cmp.missing > 0;
                    } else {
                        cmp.mismatch_offset = compared;
                    }
                    return cmp;
                };
                size_t missing = pl::match_with_rules(expected, req_rules, {}).missing;
                std::optional<pl::FieldRule> open_field;
                size_t open_room = 0;
                while (missing > 0) {
                    const int wait_ms = remaining_ms();
                    if (!client_here && stop_requested()) return kNoClient;
                    if (wait_ms <= 0 && faults.shown()) return finish(idx);
                    if (wait_ms <= 0) {
                        const auto cmp = pl::compare_with_rules(expected, req_rules, received);
                        const size_t off = cmp.mismatch_offset;
                        std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                          ", byte offset " + std::to_string(off) +
                                          (stop_requested() ? " (stopped)" : " (timed out waiting for request)");
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = transport; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(off);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(received);
                        attach_rule_mismatch(err, msg, cmp, bytes_to_hex_cli);
                        if (!stop_requested()) err["timed_out"] = true;
                        err["error"] = msg;
                        emit_serve_result(err, "ERROR: " + msg);
                        return 3;
                    }
                    const int n = read_some(buf.data(), std::min(buf.size(), missing), deadline_end);
                    if (n <= 0 && !client_here && stop_requested()) return kNoClient;
                    if (n <= 0 && faults.shown()) return finish(idx);
                    if (n <= 0) {
                        const auto cmp = pl::compare_with_rules(expected, req_rules, received);
                        const size_t off = cmp.mismatch_offset;
                        const bool timed_out = remaining_ms() <= 0 && !stop_requested();
                        std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                          ", byte offset " + std::to_string(off) +
                                          (n == 0 ? " (client closed early)" : stop_requested() ? " (stopped)" : " (read error/timeout)");
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = transport; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(off);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(received);
                        attach_rule_mismatch(err, msg, cmp, bytes_to_hex_cli);
                        if (timed_out) err["timed_out"] = true;
                        err["error"] = msg;
                        emit_serve_result(err, "ERROR: " + msg);
                        return 3;
                    }
                    received.insert(received.end(), buf.begin(), buf.begin() + n);
                    // Of a field that grows only a few bytes are read at once, or a part of the next request would be
                    // among them. To compare the whole request each time would take seconds in a long field.
                    if (open_field && open_room >= static_cast<size_t>(n) && std::all_of(buf.begin(), buf.begin() + n, [&](uint8_t b) {
                            return pl::field_takes(*open_field, b, expected[open_field->offset + open_field->length]);
                        })) {
                        open_room -= static_cast<size_t>(n);
                        renew_deadline();
                        continue;
                    }
                    const auto cmp = check_received();
                    if (!cmp.ok) {
                        read_rest(received, transport, read_some);
                        std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                          ", byte offset " + std::to_string(cmp.mismatch_offset);
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = transport; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(cmp.mismatch_offset);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(received);
                        attach_rule_mismatch(err, msg, cmp, bytes_to_hex_cli);
                        err["error"] = msg;
                        return emit_mismatch(err, msg);
                    }
                    missing = cmp.missing;
                    open_field = cmp.open_field;
                    open_room = cmp.open_room;
                    renew_deadline();
                }
                tx_bytes += received.size();

                if (exchanges[idx].replies.empty()) continue;
                const int64_t now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                auto synth = pl::synthesize_reply(exchanges[idx].replies.front(), exchanges[idx].reply_rules.front(),
                                                  {expected, req_rules, received, requests_answered++}, now_unix, false);
                if (!synth) {
                    const std::string msg = "Failed to prepare recorded reply at exchange " + std::to_string(exchange_idx) + ": " + synth.error().message;
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                    err["transport"] = transport; err["endpoint"] = endpoint;
                    err["error"] = msg;
                    emit_serve_result(err, "ERROR: " + msg);
                    return 1;
                }
                const auto times = recorded_times(reply_pieces(exchanges[idx]).front(), exchanges[idx].replies.front().size(), synth->size());
                const Delivered sent = deliver(std::move(*synth), times, transport, read_some, write_all, client_left, rx_bytes);
                if (sent == Delivered::SessionOver) return finish(idx);
                if (sent == Delivered::NotTaken) {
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
            }
            // After a fault the client may try again, or give up in its own way.
            if (std::vector<uint8_t> more = after_last(); !more.empty() && !faults.shown()) {
                read_rest(more, transport, read_some);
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
            const auto take_datagram = [&]() -> RecvResult {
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
            auto receive_datagram = [&](Clock::time_point until) -> RecvResult {
                const Ready ready = wait_socket(sock, false, until);
                if (ready != Ready::Yes) return ready == Ready::No ? RecvResult::Nothing : RecvResult::PollFailed;
                return take_datagram();
            };
            const auto dgram_span = [&]() -> std::span<const uint8_t> {
                return std::span<const uint8_t>(dgram_buf.data(), static_cast<size_t>(dgram_len));
            };
            const auto datagram_is = [&](const std::vector<uint8_t>& payload) {
                return payload.size() == static_cast<size_t>(dgram_len) &&
                       std::equal(payload.begin(), payload.end(), dgram_buf.begin());
            };
            const auto datagram_matches = [&](size_t ex_i) {
                return pl::compare_with_rules(exchanges[ex_i].request, exchanges[ex_i].request_rules, dgram_span()).ok;
            };
            constexpr std::chrono::milliseconds kQuiet{1000};

            enum class SendResult { Ok, NotSent, TimedOut, Failed };
            const auto send_datagram = [&](const sockaddr_in& to, const std::vector<uint8_t>& reply) -> SendResult {
                while (true) {
                    const Ready ready = wait_socket(sock, true, deadline_end);
                    if (ready != Ready::Yes) return ready == Ready::No ? SendResult::TimedOut : SendResult::Failed;
                    const auto sn = ::sendto(sock, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()), 0,
                                             reinterpret_cast<const sockaddr*>(&to), sizeof(to));
                    if (sn < 0 && try_again(socket_error())) continue;
                    return sn >= 0 && static_cast<size_t>(sn) == reply.size() ? SendResult::Ok : SendResult::Failed;
                }
            };
            const auto recv_failed = [&](RecvResult got) -> int {
                server_failed = true;
                const std::string msg = got == RecvResult::PollFailed ? "UDP poll read error" : "UDP recvfrom() failed";
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                err["transport"] = "udp"; err["endpoint"] = endpoint;
                err["error"] = msg + (got == RecvResult::PollFailed ? "" : " (" + recv_error + ")");
                emit_serve_result(err, "ERROR: " + msg);
                return 1;
            };

            if (opt.any_order) {
                // Every sender is a client of its own, and they can take turns: a datagram tells whose it is.
                struct Sender {
                    sockaddr_in at{};
                    size_t number{0};
                    AnyOrderClient client;
                    bool silent{false};
                    std::vector<pl::FaultActivation> shown{}; // as many as an injector keeps
                    size_t fired{0};
                    Clock::time_point heard{};
                };
                std::list<Sender> senders; // the one that has been quiet for longest is the first
                std::map<std::pair<uint32_t, uint16_t>, std::list<Sender>::iterator> known;
                std::vector<uint8_t> next_dgram(asked_device ? dgram_buf.size() : 0u);
                const auto address = [](const sockaddr_in& a) { return std::pair{static_cast<uint32_t>(a.sin_addr.s_addr), static_cast<uint16_t>(a.sin_port)}; };
                const size_t most_clients = !opt.loop ? 1u : opt.has_count ? static_cast<size_t>(opt.count_opt) : std::numeric_limits<size_t>::max();
                ignored_datagrams = 0;
                size_t clients = 0;
                int worst = 0;

                const auto emit_as = [&](const Sender& sender, auto&& emit) {
                    if (opt.loop) client_no = sender.number;
                    worst = std::max(worst, emit());
                    client_no = 0;
                };
                const auto end_session = [&](Sender& sender) {
                    faults_shown += sender.fired;
                    const auto at = known.find(address(sender.at));
                    senders.erase(at->second);
                    known.erase(at);
                };
                /* Sends the messages. False if that ended the session. */
                const auto send_messages = [&](Sender& sender, const std::vector<RecordedMessage>& messages, const RecordedMessage& recorded,
                                               size_t exchange, bool asked, bool& all_sent) {
                    const std::string at = " of exchange " + std::to_string(exchange);
                    std::vector<std::vector<uint8_t>> prepared;
                    for (const auto& message : messages) {
                        auto reply = prepare_message(message, recorded, dgram_span());
                        if (!reply) {
                            emit_as(sender, [&] { return emit_not_answered("Failed to prepare the recorded reply" + at + ": " + reply.error().message, endpoint, false); });
                            return false;
                        }
                        prepared.push_back(std::move(*reply));
                    }
                    if (asked && !prepared.empty()) ++requests_answered;
                    auto due = Clock::now();
                    for (size_t r = 0; r < prepared.size(); ++r) {
                        auto& reply = prepared[r];
                        if (stop_requested()) return true; // nobody waits for it any more
                        const auto times = recorded_times(messages[r].pieces, messages[r].bytes.size(), reply.size());
                        ServeFaults::Delivery delivery;
                        const bool held_back = asked && faults.answer("udp", reply, delivery) != ServeFaults::Answer::Send;
                        due += (times.empty() ? Clock::duration::zero() : times.front().after) + std::chrono::milliseconds(delivery.delay_ms);
                        if (held_back) {
                            all_sent = false;
                            continue;
                        }
                        if (const auto before = Clock::now(); due > before) {
                            // What nobody has asked for comes at its time, or before the answer to what is asked next.
                            if (asked) (void)wait_before_reply(due - before, only_wait);
                            else if (wait_socket(sock, false, due) == Ready::Yes) due = Clock::now();
                            renew_deadline();
                            // The others were not quiet in this time: nobody listened to them.
                            for (auto& other : senders) other.heard += Clock::now() - before;
                        }
                        const SendResult sent = send_datagram(sender.at, reply);
                        if (sent != SendResult::Ok && !stop_requested()) {
                            const bool timed_out = sent == SendResult::TimedOut;
                            emit_as(sender, [&] { return emit_not_answered((timed_out ? "Timed out sending the recorded reply" : "Failed to send the recorded reply") + at, endpoint, timed_out); });
                            return false;
                        }
                        sender.client.rx_bytes += reply.size();
                    }
                    return true;
                };
                /* What the device does with the datagram that has come. False if it ended the session. */
                const auto take_request = [&](Sender& sender) {
                    const auto match = book->find(dgram_span());
                    if (match.found != RequestBook::Found::Whole && asked_device && !stop_requested()) {
                        const std::vector<uint8_t> request(dgram_span().begin(), dgram_span().end());
                        const auto before = Clock::now();
                        SendResult sent = SendResult::Ok;
                        const Asker asker{
                            .give = [&](std::span<const uint8_t> data) {
                                renew_deadline();
                                sent = send_datagram(sender.at, {data.begin(), data.end()});
                                if (sent == SendResult::Ok) sender.client.rx_bytes += data.size();
                                return sent == SendResult::Ok;
                            },
                            .waits = [&]() {
                                sockaddr_in from{};
                                socklen_t from_len = sizeof(from);
                                const auto n = ::recvfrom(sock, reinterpret_cast<char*>(next_dgram.data()), static_cast<int>(next_dgram.size()), MSG_PEEK,
                                                          reinterpret_cast<sockaddr*>(&from), &from_len);
                                if (n < 0) {
                                    const int error = socket_error();
                                    return try_again(error) || other_side_gone(error) ? Waits::Nobody : Waits::ForServer;
                                }
                                const auto next = std::span<const uint8_t>(next_dgram).first(static_cast<size_t>(n));
                                const bool to_device = address(from) == address(sender.at) && book->find(next).found != RequestBook::Found::Whole;
                                return to_device ? Waits::ForDevice : Waits::ForServer;
                            }};
                        const auto outcome = asked_device->ask(request, asker);
                        // The others were not quiet in this time: nobody listened to them.
                        for (auto& other : senders) other.heard += Clock::now() - before;
                        renew_deadline();
                        if (outcome != AskedDevice::Outcome::NotReached) {
                            sender.client.tx_bytes += request.size();
                            ++sender.client.requests;
                            std::optional<int> ended;
                            emit_as(sender, [&] {
                                ended = learn_answer(sender.client, request, outcome, endpoint);
                                if (!ended && sent != SendResult::Ok && !stop_requested()) {
                                    ended = emit_not_answered("Failed to send the reply of the device", endpoint, sent == SendResult::TimedOut);
                                }
                                return ended.value_or(0);
                            });
                            return !ended;
                        }
                        ask_error = asked_device->why();
                    }
                    if (match.found != RequestBook::Found::Whole) {
                        const auto shown = static_cast<ptrdiff_t>(std::min(static_cast<size_t>(dgram_len), kShownBytes));
                        emit_as(sender, [&] {
                            return emit_unknown_request(match, {dgram_buf.begin(), dgram_buf.begin() + shown}, endpoint, "", false,
                                                        activations_to_json(faults.injector));
                        });
                        return false;
                    }
                    sender.client.tx_bytes += static_cast<size_t>(dgram_len);
                    ++sender.client.requests;
                    asked_by_anybody[match.request] = true;
                    const RecordedAnswer& answer = sender.client.memory.ask(match.request);
                    emit_as(sender, [&] {
                        tell_recorded(dgram_span(), answer.exchange);
                        return 0;
                    });
                    bool all_sent = true;
                    if (!send_messages(sender, answer.replies, answer.request, answer.exchange, true, all_sent)) return false;
                    // A client that has missed a part of it asks again.
                    if (!all_sent || !sender.client.memory.told()) return true;
                    return send_messages(sender, answer.unasked, answer.request, answer.exchange, false, all_sent);
                };

                while (!server_failed && (clients < most_clients || !senders.empty())) {
                    const bool stopped = stop_requested();
                    if (stopped) (void)poll_socket(sock, false, wait_after_stop_ms());
                    RecvResult got = take_datagram();
                    if (got == RecvResult::Nothing && stopped) break;
                    const auto now = Clock::now();
                    // Also while others keep sending, and before a datagram of the quiet one itself begins its next session.
                    bool some_ended = false;
                    while (!stop_requested() && !senders.empty() && now >= senders.front().heard + std::chrono::milliseconds(serve_timeout_ms)) {
                        Sender& quiet = senders.front();
                        emit_as(quiet, [&] { return emit_any_order_done(quiet.client, endpoint, activations_to_json(quiet.shown), quiet.fired, true); });
                        end_session(quiet);
                        some_ended = true;
                    }
                    if (got == RecvResult::Nothing) {
                        if (some_ended) continue;
                        if (senders.empty() && !opt.loop && now >= deadline_end) {
                            worst = emit_not_answered("Timed out waiting for a datagram of a client", endpoint, true);
                            break;
                        }
                        const auto until = !senders.empty() ? senders.front().heard + std::chrono::milliseconds(serve_timeout_ms)
                                           : opt.loop       ? Clock::time_point::max()
                                                            : deadline_end;
                        if (wait_socket(sock, false, until) == Ready::Error) got = RecvResult::PollFailed;
                        else continue;
                    }
                    if (got != RecvResult::Datagram) {
                        worst = std::max(worst, recv_failed(got));
                        break;
                    }
                    if (stop_requested() && !look_after_stop()) break;
                    auto at = known.find(address(src));
                    if (at == known.end()) {
                        if (clients == most_clients) {
                            ++*ignored_datagrams;
                            continue;
                        }
                        senders.push_back({.at = src, .number = ++clients, .client = {ClientMemory{*book}}});
                        at = known.emplace(address(src), std::prev(senders.end())).first;
                    }
                    Sender& sender = *at->second;
                    faults.begin_client();
                    faults.silent = sender.silent;
                    renew_deadline();
                    const bool goes_on = take_request(sender);
                    sender.silent = faults.silent;
                    sender.fired += faults.fired;
                    constexpr size_t kMostShown = 16384;
                    auto fresh = faults.injector.activations();
                    fresh.resize(std::min(fresh.size(), kMostShown - sender.shown.size()));
                    std::ranges::move(fresh, std::back_inserter(sender.shown));
                    if (!goes_on) {
                        end_session(sender);
                        continue;
                    }
                    sender.heard = Clock::now();
                    senders.splice(senders.end(), senders, at->second);
                }
                while (!senders.empty()) {
                    Sender& sender = senders.front();
                    emit_as(sender, [&] { return emit_any_order_done(sender.client, endpoint, activations_to_json(sender.shown), sender.fired, false); });
                    end_session(sender);
                }
                return opt.loop ? finish_loop(endpoint, clients, worst) : worst;
            }

            return serve_clients(endpoint, [&](bool last) -> int {
                sockaddr_in locked_peer{};
                auto last_heard = Clock::now();
                uint64_t ignored_other_sender = 0;
                uint64_t repeated_requests = 0;
                std::vector<uint8_t> unmatched_first;
                bool has_last_answered_request = false;
                std::vector<uint8_t> last_answered_request;
                std::vector<std::vector<uint8_t>> last_answered_replies;
                size_t tx_bytes = 0;
                size_t rx_bytes = 0;
                std::vector<bool> answered(exchanges.size()); // exchanges whose reply has been sent
                const auto from_peer = [&]() {
                    return src.sin_addr.s_addr == locked_peer.sin_addr.s_addr && src.sin_port == locked_peer.sin_port;
                };
                const auto starts_next_client = [&]() { return !last && datagram_matches(0); };

                auto send_prepared_replies = [&](size_t idx, const std::vector<std::vector<uint8_t>>& prepared) -> SendResult {
                    bool all_sent = true;
                    size_t bytes = 0;
                    const auto pieces = reply_pieces(exchanges[idx]);
                    auto due = Clock::now();
                    for (size_t r = 0; r < prepared.size(); ++r) {
                        std::vector<uint8_t> reply = prepared[r];
                        if (const auto times = recorded_times(pieces[r], 0, 0); !times.empty()) {
                            due += times.front().after;
                            (void)wait_before_reply(due - Clock::now(), only_wait, true);
                        }
                        ServeFaults::Delivery delivery;
                        if (faults.answer("udp", reply, delivery) != ServeFaults::Answer::Send) {
                            all_sent = false;
                            continue;
                        }
                        (void)wait_before_reply(std::chrono::milliseconds(delivery.delay_ms), only_wait);
                        due += std::chrono::milliseconds(delivery.delay_ms);
                        if (const SendResult sent = send_datagram(locked_peer, reply); sent != SendResult::Ok) return sent;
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
                std::string not_prepared;
                auto answer_exchange = [&](size_t idx, std::span<const uint8_t> live_request) -> SendResult {
                    const int64_t now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
                    std::vector<std::vector<uint8_t>> prepared;
                    prepared.reserve(exchanges[idx].replies.size());
                    for (size_t r = 0; r < exchanges[idx].replies.size(); ++r) {
                        auto synth = pl::synthesize_reply(exchanges[idx].replies[r], exchanges[idx].reply_rules[r],
                                                          {exchanges[idx].request, exchanges[idx].request_rules, live_request, requests_answered},
                                                          now_unix, false);
                        if (!synth) {
                            not_prepared = ": " + synth.error().message;
                            return SendResult::Failed;
                        }
                        prepared.push_back(std::move(*synth));
                    }
                    if (!prepared.empty()) ++requests_answered;
                    has_last_answered_request = true;
                    last_answered_request.assign(live_request.begin(), live_request.end());
                    last_answered_replies = prepared;
                    return send_prepared_replies(idx, last_answered_replies);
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
                    const std::string msg = (timed_out               ? "Timed out sending recorded UDP reply at exchange "
                                             : not_prepared.empty() ? "Failed to send recorded UDP reply at exchange "
                                                                    : "Failed to prepare recorded reply at exchange ") +
                                            std::to_string(exchange_idx) + not_prepared;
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
                    const auto cmp = pl::compare_with_rules(expected, exchanges[idx].request_rules, unmatched_first);
                    std::string msg = "Unexpected request at exchange " + std::to_string(idx + 1u) +
                                      ", byte offset " + std::to_string(cmp.mismatch_offset) + " (" + why + ")";
                    pl::JsonValue err = pl::JsonValue::object();
                    err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                    err["transport"] = "udp"; err["endpoint"] = endpoint;
                    err["mismatch_exchange"] = static_cast<int64_t>(idx + 1u);
                    err["mismatch_byte_offset"] = static_cast<int64_t>(cmp.mismatch_offset);
                    err["expected_hex"] = bytes_to_hex_cli(expected);
                    err["actual_hex"] = bytes_to_hex_cli(unmatched_first);
                    attach_rule_mismatch(err, msg, cmp, bytes_to_hex_cli);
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
                        if (got != RecvResult::Datagram) return recv_failed(got);
                        if (!client_here) {
                            // The client is the first sender whose datagram matches the recording's first request.
                            if (nobody_yet) renew_deadline();
                            if (!datagram_matches(0)) {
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
                        } else if (idx > 0 && has_last_answered_request && datagram_is(last_answered_request) && !datagram_is(expected)) {
                            // Exact bytes of the last answered request count as a repetition before any rule is tried,
                            // unless the next recorded request has those exact bytes too.
                            const SendResult again = send_prepared_replies(idx - 1, last_answered_replies);
                            last_heard = Clock::now();
                            if (again == SendResult::TimedOut || again == SendResult::Failed) return send_failed(again, idx);
                            if (again == SendResult::Ok) ++repeated_requests;
                            continue;
                        }
                        last_heard = Clock::now();
                        break;
                    }

                    const size_t recv_sz = static_cast<size_t>(dgram_len);
                    const auto cmp = pl::compare_with_rules(expected, exchanges[idx].request_rules, dgram_span());
                    if (!cmp.ok) {
                        std::vector<uint8_t> actual(dgram_buf.begin(), dgram_buf.begin() + static_cast<ptrdiff_t>(recv_sz));
                        std::string msg = "Unexpected request at exchange " + std::to_string(exchange_idx) +
                                          ", byte offset " + std::to_string(cmp.mismatch_offset);
                        // The client may have started again from the beginning.
                        next_client_called = starts_next_client();
                        if (next_client_called && faults.shown()) return finish();
                        pl::JsonValue err = pl::JsonValue::object();
                        err["ok"] = false; err["command"] = "serve"; err["file"] = in_path;
                        err["transport"] = "udp"; err["endpoint"] = endpoint;
                        err["mismatch_exchange"] = static_cast<int64_t>(exchange_idx);
                        err["mismatch_byte_offset"] = static_cast<int64_t>(cmp.mismatch_offset);
                        err["expected_hex"] = bytes_to_hex_cli(expected);
                        err["actual_hex"] = bytes_to_hex_cli(actual);
                        attach_rule_mismatch(err, msg, cmp, bytes_to_hex_cli);
                        err["ignored_other_sender_datagrams"] = static_cast<int64_t>(ignored_other_sender);
                        err["error"] = msg;
                        return emit_mismatch(err, msg);
                    }
                    tx_bytes += recv_sz;

                    const SendResult sent = answer_exchange(idx, dgram_span());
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
                    const bool repeated = from_peer() && has_last_answered_request && datagram_is(last_answered_request);
                    if (!repeated && starts_next_client()) {
                        next_client_called = true;
                        break;
                    }
                    if (repeated) {
                        const SendResult again = send_prepared_replies(exchanges.size() - 1u, last_answered_replies);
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
                Ready came = accept_client(srv, opt.loop ? Clock::time_point::max() : deadline_end, cli);
                if (came == Ready::No && look_after_stop()) {
                    (void)poll_socket(srv, false, wait_after_stop_ms());
                    came = accept_now(srv, cli);
                }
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
                // The pieces of a reply leave at once.
                if (faults.active() || opt.recorded_times) set_option(cli, IPPROTO_TCP, TCP_NODELAY, int{1});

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
                const auto read_some = [&](uint8_t* buf, size_t max_len, Clock::time_point until) {
                    if (const int n = receive_some(cli, buf, max_len, until); n >= 0 || !look_after_stop()) return n;
                    (void)poll_socket(cli, false, wait_after_stop_ms());
                    return receive_now(cli, buf, max_len);
                };
                const auto write_all = [&](const uint8_t* data, size_t len) -> bool {
                    const Sent sent = send_all(cli, data, len, deadline_end, renew_deadline);
                    write_timed_out = sent == Sent::TimedOut;
                    return sent == Sent::All;
                };
                const int rc = opt.any_order ? serve_in_any_order(read_some, write_all, only_wait, endpoint)
                                             : serve_exchanges(read_some, write_all, only_wait, finish_connection, "tcp", endpoint);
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
        VisitorInput input{port_watch, mfd, [&](std::span<const uint8_t> data) {
            using Beginning = VisitorInput::Beginning;
            for (const size_t size = data.size(); opt.any_order;) {
                if (data.empty()) return Beginning::Yes;
                const auto match = book->find(data);
                if (match.found == RequestBook::Found::Unknown) return Beginning::No;
                if (match.found == RequestBook::Found::Part) return data.size() == size ? Beginning::InPart : Beginning::Yes;
                data = data.subspan(match.length);
            }
            for (size_t i = 0; i < exchanges.size(); ++i) {
                const auto cmp = pl::match_with_rules(exchanges[i].request, exchanges[i].request_rules, data);
                if (!cmp.ok) return Beginning::No;
                if (cmp.incomplete && i == 0) return Beginning::InPart;
                data = data.subspan(cmp.length);
            }
            return data.empty() ? Beginning::Yes : Beginning::No;
        }};
        const auto next_is_here = [&]() { return opt.loop && input.next_is_here(); };
        bool unread_replies = false;
        // The client has closed the port. What it did not read is lost, as on a real port, and must not reach the next one.
        const auto forget_unread_replies = [&]() {
            if (!opt.loop || !std::exchange(unread_replies, false)) return;
            port_watch.not_a_visit(mfd, [&] {
                if (const int slave = ::open(slave_path.c_str(), O_RDONLY | O_NOCTTY | O_NONBLOCK); slave >= 0) {
                    drop_unread(slave);
                    ::close(slave);
                }
            });
        };
        std::vector<uint8_t> arrived; // with --loop: what the client being served has sent and the device has not taken yet
        // Neither must the requests that it sent and that were not answered.
        const auto forget_unanswered_requests = [&]() {
            if (!opt.loop) return;
            arrived.clear();
            (void)input.read();
            (void)input.rest();
        };
        return serve_clients(slave_path, [&](bool last) -> int {
            // Keep the PTY master open until the client closes the slave (or the session deadline
            // expires) so unread final reply bytes in the kernel PTY buffer are not discarded.
            // With --loop it stays open for the next client anyway.
            // Returns what the client sends instead; after a fault that is ignored.
            bool closed = false;
            const auto wait_for_close = [&]() {
                std::vector<uint8_t> more = std::exchange(arrived, {});
                if (more.empty() && opt.loop) more = input.rest();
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
            // With --loop: what has been read of the client being served, or of the next one if there is none.
            const auto take_arrived = [&](uint8_t* buf, size_t max_len) -> int {
                const bool nobody_yet = !client_here;
                if (opt.loop && arrived.empty()) {
                    if (nobody_yet && next_is_here()) forget_unread_replies();
                    arrived = nobody_yet ? input.next() : input.rest();
                }
                if (arrived.empty()) return 0;
                if (nobody_yet) renew_deadline();
                const size_t n = std::min(max_len, arrived.size());
                std::copy_n(arrived.begin(), n, buf);
                arrived.erase(arrived.begin(), arrived.begin() + static_cast<ptrdiff_t>(n));
                client_here = true;
                unread_replies = true;
                return static_cast<int>(n);
            };
            const auto read_some = [&](uint8_t* buf, size_t max_len, Clock::time_point until) -> int {
                while (!stop_requested()) {
                    // With --loop the next client may come at any time. Only its first bytes tell that it asks something.
                    const bool nobody_yet = !client_here;
                    if (const int n = take_arrived(buf, max_len); n > 0) return n;
                    if (!nobody_yet && next_is_here()) {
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
                    if (opt.loop && (input.read() || (!nobody_yet && next_is_here()))) continue;
                    if (!opt.loop && r > 0 && (pfd.revents & POLLIN)) {
                        const ssize_t n = ::read(mfd, buf, max_len);
                        if (n > 0) {
                            if (nobody_yet) renew_deadline();
                            client_here = true;
                            return static_cast<int>(n);
                        }
                        if (n == 0) return 0;
                        if (!try_again(errno) && !(errno == EIO && nobody_yet)) return -1;
                    } else if (r > 0 && !nobody_yet && (!(pfd.revents & POLLIN) || input.at_end())) {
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
                if (look_after_stop()) {
                    if (arrived.empty()) {
                        struct pollfd pfd{mfd, POLLIN, 0};
                        (void)::poll(&pfd, 1, wait_after_stop_ms());
                        (void)input.read();
                    }
                    if (const int n = take_arrived(buf, max_len); n > 0) return n;
                }
                return -1;
            };
            const auto write_all = [&](const uint8_t* data, size_t len) -> bool {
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
            };
            const auto client_left = [&](int wait_ms) {
                struct pollfd pfd{mfd, POLLHUP, 0};
                const int r = port_watch.wait(pfd, wait_ms);
                if (client_here && (next_is_here() || (r > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))))) {
                    forget_unanswered_requests();
                    forget_unread_replies();
                    return true;
                }
                if (r > 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                return false;
            };
            const int rc = opt.any_order
                ? serve_in_any_order(read_some, write_all, client_left, slave_path)
                : serve_exchanges(read_some, write_all, client_left,
                                  [&]() { return last ? wait_for_close() : std::vector<uint8_t>{}; }, "pty", slave_path);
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
