#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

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

/*
 * PeripheralLink CLI (`pl-cli`).
 * Exit codes:
 *   0 = OK
 *   1 = General / runtime / I/O error
 *   2 = Usage / argument / schema error
 *   3 = Verification / conformance failure
 *   4 = Unsupported / blocked on host
 */

namespace {

struct CliOptions {
    bool json_output{false};
    std::string profile_id{"pl-ref-lp1"};
    std::string profile_file;
    std::string plugin_path;
    uint32_t timeout_ms{2000};
    bool has_probe{false};
    std::string probe_cidr;
    uint16_t probe_port{9100};
    uint32_t probe_max_hosts{32};
    uint32_t probe_timeout_ms{50};
    bool parse_error{false};
    std::string parse_error_msg;
    std::vector<std::string> positional;
};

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
        } else if (a == "--timeout") {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], opt.timeout_ms)) {
                opt.parse_error = true; opt.parse_error_msg = "Invalid or missing argument for --timeout"; break;
            }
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
    std::cout << "PeripheralLink CLI v0.1.1\n"
              << "Usage: pl-cli [--json] [--profile <id>] [--profile-file <path>] [--plugin <lib>] [--timeout <ms>] <command> [args...]\n\n"
              << "Commands:\n"
              << "  list                         List registered transport providers & schemas\n"
              << "  discover [--probe <cidr>]    Discover physical & virtual devices (optional bounded active TCP probe: loopback/RFC5737/RFC1918, /24../32, <=254 hosts)\n"
              << "    [--probe-port <p>] [--probe-max-hosts <n>] [--probe-timeout <ms>]\n"
              << "  inspect <uri|provider_kind>  Inspect provider schema or device descriptor\n"
              << "  connect <uri>                Connect to target URI and report capabilities\n"
              << "  send <uri> <command>         Send a PLDL/line command and print reply\n"
              << "  receive <uri>                Read pending bytes from target stream\n"
              << "  monitor <uri> [ms]           Monitor unsolicited status lines\n"
              << "  download <uri> <file>        Paced 1 KB chunked binary download\n"
              << "  provision <uri> <action>     BLE Wi-Fi Provisioning (status|scan|set|forget)\n"
              << "  simulate [port] [ms] [ip]    Run Reference Label Printer loopback/test-subnet TCP server\n"
              << "  virtual <list|create|remove> Manage virtual devices\n"
              << "  fault <inject|list>          Inject or list deterministic simulator faults\n"
              << "  scenario run                 Execute multi-interface reference scenario\n"
              << "  record <file>                Record a reference session to JSONL/PCAPNG/btsnoop\n"
              << "  replay <file>                Replay and validate a recorded JSONL session\n"
              << "  benchmark [iters]            Run reproducible request/response latency benchmark\n"
              << "  verify                       Run Provider Conformance Kit across registered providers\n"
              << "  doctor                       Check host capabilities, profiles, and diagnostics\n";
}

} // namespace

int main(int argc, char** argv) {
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
    pl::ProviderRegistry registry(diag);
    pl::ProfileStore profiles;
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
        auto dev = registry.create_from_uri(target);
        if (!dev) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = dev.error().message;
            print_result(err, opt.json_output, "ERROR: " + dev.error().message);
            return 1;
        }
        pl::JsonValue out = (*dev)->identity().to_json();
        print_result(out, opt.json_output, out.dump(2));
        return 0;
    }

    if (cmd == "connect" || cmd == "send" || cmd == "receive" || cmd == "monitor") {
        if (opt.positional.size() < 2) { print_usage(); return 2; }
        const std::string& uri = opt.positional[1];
        auto dev = registry.create_from_uri(uri);
        if (!dev) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = dev.error().message;
            print_result(err, opt.json_output, "ERROR: " + dev.error().message);
            return 1;
        }
        auto op = (*dev)->open(pl::Deadline::from_ms(opt.timeout_ms));
        if (!op) {
            pl::JsonValue err = pl::JsonValue::object();
            err["ok"] = false; err["error"] = op.error().message;
            print_result(err, opt.json_output, "ERROR: " + op.error().message);
            return 1;
        }
        auto prof = profiles.get(opt.profile_id);
        pl::ProfileSessionConfig scfg = prof ? prof->session : pl::ProfileSessionConfig{};
        pl::DeviceSession session(**dev, scfg, &diag);

        if (cmd == "connect") {
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["uri"] = uri;
            out["state"] = std::string(pl::connection_state_name((*dev)->state()));
            out["identity"] = (*dev)->identity().to_json();
            print_result(out, opt.json_output, "Connected to " + uri + " (" + std::string(pl::connection_state_name((*dev)->state())) + ")");
            (void)(*dev)->close();
            return 0;
        }
        if (cmd == "send") {
            if (opt.positional.size() < 3) { print_usage(); return 2; }
            /* Default idempotent=false so non-idempotent commands are never assumed safe to retry */
            bool is_idemp = (opt.positional.size() >= 4 && opt.positional[3] == "--idempotent");
            auto res = session.send_command(opt.positional[2], is_idemp, pl::Deadline::from_ms(opt.timeout_ms));
            (void)(*dev)->close();
            if (!res) {
                pl::JsonValue err = pl::JsonValue::object();
                err["ok"] = false; err["error"] = res.error().message;
                print_result(err, opt.json_output, "ERROR: " + res.error().message);
                return 1;
            }
            pl::JsonValue out = pl::JsonValue::object();
            out["ok"] = true;
            out["reply"] = res->reply;
            out["elapsed_ms"] = static_cast<int64_t>(res->elapsed_ms);
            print_result(out, opt.json_output, res->reply);
            return 0;
        }
        if (cmd == "receive") {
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
        auto dev = registry.create_from_uri(opt.positional[1]);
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
        if (!res) return 1;
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = true;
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

        /* Also verify dynamically loaded --plugin providers (e.g., rfc2217) */
        if (registry.find_by_kind("rfc2217").has_value()) {
            auto r_rfc = pl::run_provider_conformance(registry, "rfc2217", "sim-rfc2217:192.0.2.10:2217@115200,8N1,none", "rfc2217:");
            suites.push_back(r_rfc.to_json());
            if (!r_rfc.all_passed()) all_ok = false;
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

    /* Subcommands: scenario & provision are active; virtual/fault/record/replay are pre-1.0 stubs */
    if (cmd == "virtual" || cmd == "fault" || cmd == "record" || cmd == "replay") {
        pl::JsonValue out = pl::JsonValue::object();
        out["ok"] = false;
        out["status"] = "not_implemented";
        out["command"] = cmd;
        out["error"] = "Subcommand '" + cmd + "' is not yet implemented in pl-cli v0.1.1";
        print_result(out, opt.json_output, "Not implemented: pl-cli " + cmd);
        return 3;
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
            auto dev = registry.create_from_uri(opt.positional[1]);
            if (!dev || !(*dev)->open(pl::Deadline::from_ms(opt.timeout_ms)) || !(*dev)->as_management()) {
                out["ok"] = false; out["error"] = "Failed to open BLE provisioning target";
                print_result(out, opt.json_output, out.dump(2));
                return 1;
            }
            const std::string& act = opt.positional[2];
            pl::JsonValue args = pl::JsonValue::object();
            std::string qname = "ble_prov_get_status";
            if (act == "scan") qname = "ble_prov_scan";
            else if (act == "forget") qname = "ble_prov_forget_config";
            else if (act == "set" && opt.positional.size() >= 4) {
                qname = "ble_prov_set_config";
                args["ssid"] = opt.positional[3];
                args["passphrase"] = opt.positional.size() >= 5 ? opt.positional[4] : "";
                args["security_type"] = 3;
            }
            auto r = (*dev)->as_management()->query(qname, args, pl::Deadline::from_ms(opt.timeout_ms));
            (void)(*dev)->close();
            if (!r) { out["ok"] = false; out["error"] = r.error().message; }
            else {
                out = *r;
                out["ok"] = true;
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
