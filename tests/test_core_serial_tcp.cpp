#include <cassert>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <span>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "pl/c_api.h"
#include "pl/capabilities.hpp"
#include "pl/conformance_kit.hpp"
#include "pl/connection_policy.hpp"
#include "pl/diagnostics.hpp"
#include "pl/json.hpp"
#include "pl/profile.hpp"
#include "pl/providers.hpp"
#include "pl/recorder.hpp"
#include "pl/recording_limits.hpp"
#include "pl/reference_printer.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"
#include "pl/simulator.hpp"
#include "pl/tcp_server.hpp"
#include "../src/cli/piece_times.hpp"

namespace {

int g_fail = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
        ++g_fail; \
    } \
} while (0)

void test_json_and_schema_bounds() {
    /* Valid JSON roundtrip */
    auto parsed = pl::parse_json(R"({"a":1,"b":[true,false,null,"hi\n"],"c":3.5})");
    CHECK(parsed.has_value());
    CHECK((*parsed)["a"].as_int() == 1);
    CHECK((*parsed)["b"].as_array().size() == 4);

    /* Nesting depth bound prevents stack overflow */
    std::string deep(200, '[');
    deep.append(200, ']');
    auto too_deep = pl::parse_json(deep, pl::JsonLimits{32, 65536, 4096});
    CHECK(!too_deep.has_value() && too_deep.error().code == pl::ErrorCode::ResourceLimit);

    /* JSON Schema validation */
    auto schema = pl::parse_json(R"({
        "type":"object",
        "required":["port","baud"],
        "properties":{
            "port":{"type":"string","minLength":1},
            "baud":{"type":"integer","minimum":50,"maximum":12000000}
        }
    })");
    auto good = pl::parse_json(R"({"port":"COM3","baud":115200})");
    auto bad  = pl::parse_json(R"({"port":"","baud":10})");
    CHECK(schema && good && bad);
    CHECK(pl::validate_json_schema(*schema, *good).valid);
    CHECK(!pl::validate_json_schema(*schema, *bad).valid);
}

void test_external_profile_loading() {
    pl::ProfileStore store;
    store.register_builtin_profiles();
    std::string prof_dir = std::string(PL_SOURCE_DIR) + "/profiles";
    auto id_ref = store.load_profile_file(prof_dir + "/reference-label-printer.json");
    CHECK(id_ref.has_value() && *id_ref == "pl-ref-lp1");
    auto ref_p = store.get("pl-ref-lp1");
    CHECK(ref_p.has_value() && !ref_p->is_generic);
    CHECK(ref_p->identification.usb_vid_pids.size() == 1 &&
          ref_p->identification.usb_vid_pids[0].first == 0x1209u &&
          ref_p->identification.usb_vid_pids[0].second == 0x0001u);
    CHECK(ref_p->serial_sweep_candidates.size() == 5 && ref_p->default_tcp_port == 9100);
    CHECK(ref_p->session.probe_reply_pattern == "PL-REF-LP1" && ref_p->http_mapping.enabled);

    auto id_ser = store.load_profile_file(prof_dir + "/generic-serial.json");
    CHECK(id_ser.has_value() && *id_ser == "generic-serial");
    auto ser_p = store.get("generic-serial");
    CHECK(ser_p.has_value() && ser_p->is_generic && ser_p->default_serial.baud_rate == 9600 &&
          ser_p->serial_sweep_candidates.size() == 5);

    auto id_tcp = store.load_profile_file(prof_dir + "/generic-raw-tcp.json");
    CHECK(id_tcp.has_value() && *id_tcp == "generic-raw-tcp");
    auto tcp_p = store.get("generic-raw-tcp");
    CHECK(tcp_p.has_value() && tcp_p->is_generic && tcp_p->default_tcp_port == 9100);

    auto id_usb = store.load_profile_file(prof_dir + "/generic-usb-printer.json");
    CHECK(id_usb.has_value() && *id_usb == "generic-usb-printer");
    auto usb_p = store.get("generic-usb-printer");
    CHECK(usb_p.has_value() && usb_p->is_generic && !usb_p->identification.usb_classes.empty() &&
          usb_p->identification.usb_classes[0] == 7u);

    /* Load an external custom profile from temp directory outside repo (Section 4.5) */
    auto ext_path = std::filesystem::temp_directory_path() / "pl_external_custom_profile.json";
    {
        std::ofstream f(ext_path);
        f << R"({"schema_version":"1.0.0","profile_id":"ext-custom-test","name":"External Custom Device","link_defaults":{"default_tcp_port":9200},"session":{"line_ending":"LF","probe_command":"@ID?","probe_reply_pattern":"PL-REF"}})";
    }
    auto ext_id = store.load_profile_file(ext_path.string());
    std::filesystem::remove(ext_path);
    CHECK(ext_id.has_value() && *ext_id == "ext-custom-test");
    auto got = store.get("ext-custom-test");
    CHECK(got.has_value() && got->default_tcp_port == 9200 && got->session.line_ending == pl::LineEnding::LF);
}

void test_os_free_connection_policy() {
    struct MockOps : pl::IConnectionOps {
        bool serial{true};
        bool bt{false};
        bool write_only{false};
        int transient_failures_left{0};
        uint32_t target_baud{19200};
        bool silent_device{false};
        bool is_open{false};
        uint32_t current_baud{0};
        std::vector<uint32_t> tried_bauds;

        bool is_serial() const noexcept override { return serial; }
        bool is_bluetooth_serial() const noexcept override { return bt; }
        bool is_write_only_sink() const noexcept override { return write_only; }

        pl::VoidResult try_open(const std::optional<pl::SerialSettings>& s, pl::Deadline) override {
            if (transient_failures_left > 0) {
                --transient_failures_left;
                return std::unexpected(pl::Error::make(pl::ErrorCode::Busy, "Transient busy"));
            }
            is_open = true;
            current_baud = s ? s->baud_rate : 0;
            tried_bauds.push_back(current_baud);
            return {};
        }
        void close_handle() override { is_open = false; }
        pl::Result<std::string> run_readonly_probe(std::string_view, uint32_t) override {
            if (silent_device) return std::unexpected(pl::Error::make(pl::ErrorCode::Timeout, "No reply"));
            if (!serial || current_baud == target_baud) return std::string("PL-REF-LP1 FW=1.0.0");
            return std::unexpected(pl::Error::make(pl::ErrorCode::Timeout, "Garbled wrong baud"));
        }
        void sleep_ms(uint32_t) override {}
    };

    pl::ProfileStore store;
    store.register_builtin_profiles();
    auto prof = *store.get("pl-ref-lp1");
    pl::ConnectionPolicy pol;
    pl::ConnectionPolicyConfig cfg;

    /* 1. Serial sweep finds 19200 when caller asked for 115200 */
    {
        MockOps ops;
        ops.target_baud = 19200;
        auto out = pol.execute(ops, prof, pl::SerialSettings{115200, 8, 1, 'N', "none"}, cfg, pl::Deadline::from_ms(5000));
        CHECK(out.connected && out.verified && out.final_state == pl::ConnectionState::Connected);
        CHECK(out.active_settings.find("19200") != std::string::npos);
    }

    /* 2. Transient busy retried with capped backoff and succeeds */
    {
        MockOps ops;
        ops.target_baud = 115200;
        ops.transient_failures_left = 2;
        auto out = pol.execute(ops, prof, pl::SerialSettings{115200, 8, 1, 'N', "none"}, cfg, pl::Deadline::from_ms(5000));
        CHECK(out.connected && out.verified && out.attempts.size() == 3);
    }

    /* 3. Send-only silent device falls back cleanly at requested settings (ConnectedUnverified) */
    {
        MockOps ops;
        ops.silent_device = true;
        auto out = pol.execute(ops, prof, pl::SerialSettings{9600, 8, 1, 'N', "none"}, cfg, pl::Deadline::from_ms(5000));
        CHECK(out.connected && !out.verified && out.final_state == pl::ConnectionState::ConnectedUnverified);
        CHECK(out.active_settings.find("9600") != std::string::npos);
    }

    /* 4. Bluetooth serial skips baud sweep (Section 3.2) */
    {
        MockOps ops;
        ops.bt = true;
        ops.silent_device = true;
        auto out = pol.execute(ops, prof, pl::SerialSettings{115200, 8, 1, 'N', "none"}, cfg, pl::Deadline::from_ms(5000));
        CHECK(out.connected && !out.verified);
        CHECK(ops.tried_bauds.size() == 2); /* Primary + send-only fallback only; ZERO sweep candidates! */
    }

    /* 5. Write-only sink connects immediately without probing */
    {
        MockOps ops;
        ops.serial = false;
        ops.write_only = true;
        auto out = pol.execute(ops, prof, std::nullopt, cfg, pl::Deadline::from_ms(5000));
        CHECK(out.connected && out.write_only && !out.verified);
    }
}

void test_session_traits_and_shared_state() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4242);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_serial_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());

    /* Start REAL OS loopback TCP server hosting the SAME ReferenceLabelPrinter instance (V2) */
    pl::ReferenceTcpServer tcp_srv(hub->reference_printer);
    auto bound_port = tcp_srv.start(0, "127.0.0.1");
    CHECK(bound_port.has_value() && *bound_port > 0);

    /* Open V1 Serial AND Real OS V2 Loopback TCP pointing to the exact same printer state */
    auto ser_dev = reg.create_from_uri("sim-serial:ref-lp1@115200,8N1,none");
    auto tcp_dev = reg.create_from_uri("tcp:127.0.0.1:" + std::to_string(*bound_port));
    CHECK(ser_dev && tcp_dev);
    CHECK((*ser_dev)->open(pl::Deadline::from_ms(2000)).has_value());
    CHECK((*tcp_dev)->open(pl::Deadline::from_ms(2000)).has_value());

    pl::ProfileSessionConfig scfg;
    scfg.idle_gap_ms = 25;
    scfg.reply_hard_cap_ms = 1000;
    scfg.echo_enabled = true;

    /* Enable echo + unsolicited events + reboot new serial traits on printer */
    auto traits = hub->reference_printer->traits();
    traits.session_echo_commands = true;
    traits.session_unsolicited_events = true;
    traits.fw_reboot_new_serial = true;
    hub->reference_printer->set_traits(traits);
    hub->reference_printer->push_unsolicited_event("PAPER_LOW LEVEL=10");

    pl::DeviceSession ser_sess(**ser_dev, scfg, &diag);
    pl::DeviceSession tcp_sess(**tcp_dev, scfg, &diag);

    /* 1. Mutate variable over V1 Serial -> verify echo stripped + unsolicited routed -> read over V2 real OS TCP! */
    auto r1 = ser_sess.send_command("@SET media.darkness=22", false, pl::Deadline::from_ms(2000));
    CHECK(r1.has_value());
    CHECK(r1->echo_stripped);
    CHECK(r1->reply == "OK media.darkness=22");
    CHECK(!r1->unsolicited_captured.empty() && r1->unsolicited_captured[0].find("PAPER_LOW") != std::string::npos);

    auto r2 = tcp_sess.send_command("@GET media.darkness", true, pl::Deadline::from_ms(2000));
    CHECK(r2.has_value());
    CHECK(r2->reply == "media.darkness=22");

    /* 2. Control-character injection rejected (Section 9.5) */
    auto inj = ser_sess.send_command("@SET x=1\r\n@RESET", false, pl::Deadline::from_ms(1000));
    CHECK(!inj.has_value() && inj.error().code == pl::ErrorCode::Security);

    /* 3. Full 8-bit binary transparency (0x00..0xFF) stored via Serial and verified via TCP */
    std::vector<std::byte> all256(256);
    for (int i = 0; i < 256; ++i) all256[static_cast<size_t>(i)] = static_cast<std::byte>(i);
    auto r_put = ser_sess.send_command_with_binary("@PUT bin256 256", all256, pl::Deadline::from_ms(2000));
    CHECK(r_put.has_value() && r_put->reply.find("OK STORED bin256 256") != std::string::npos);
    auto stored = hub->reference_printer->get_object("bin256");
    CHECK(stored.has_value() && stored->data.size() == 256 && stored->data[0] == 0x00 && stored->data[255] == 0xFF);

    /* 4. Paced 1 KB chunked bulk firmware download (3500 bytes -> 4 chunks) + reboot serial rotation */
    std::vector<uint8_t> fw(3500);
    for (size_t i = 0; i < fw.size(); ++i) fw[i] = static_cast<uint8_t>((i * 37u) & 0xFFu);
    uint32_t fw_crc = pl::ReferenceLabelPrinter::crc32_ieee(fw);
    char fw_cmd[64];
    std::snprintf(fw_cmd, sizeof(fw_cmd), "@FWBEGIN %zu %08X", fw.size(), fw_crc);
    pl::BulkDownloadOptions bopts;
    bopts.chunk_bytes = 1024;
    bopts.expect_reboot = true;
    bopts.reboot_wait_ms = 10;
    bopts.on_reconnect = [&](std::string_view, pl::Deadline dl) -> pl::Result<pl::DevicePtr> {
        auto nd = reg.create_from_uri("sim-serial:ref-lp1@115200,8N1,none");
        if (!nd) return std::unexpected(nd.error());
        auto o = (*nd)->open(dl);
        if (!o) return std::unexpected(o.error());
        return nd;
    };
    auto bres = ser_sess.bulk_download(fw_cmd, std::span<const std::byte>(reinterpret_cast<const std::byte*>(fw.data()), fw.size()),
                                       bopts, pl::Deadline::from_ms(5000));
    CHECK(bres.has_value());
    CHECK(bres->bytes_sent == 3500 && bres->chunks_sent == 4);
    CHECK(bres->reconnected_after_reboot);
    CHECK(bres->previous_serial == "PLREF-000001");
    CHECK(bres->current_serial == "PLREF-000002");
    CHECK(hub->reference_printer->firmware_version() == "1.1.0");

    /* 5. Floating CTS deadlock diagnosed without hanging (Section 3.2) */
    traits = hub->reference_printer->traits();
    traits.serial_floating_cts_deadlock = true;
    hub->reference_printer->set_traits(traits);
    auto rts_dev = reg.create_from_uri("sim-serial:ref-lp1@115200,8N1,rtscts");
    CHECK(rts_dev && (*rts_dev)->open(pl::Deadline::from_ms(1000)).has_value());
    const char* ping = "@ID?\r\n";
    auto dead = (*rts_dev)->as_stream()->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(ping), 6), pl::Deadline::from_ms(500));
    CHECK(!dead.has_value() && dead.error().code == pl::ErrorCode::FlowDeadlock);

    /* 6. Single-connection TCP busy trait (Section 3.4) */
    traits.tcp_single_connection_only = true;
    hub->reference_printer->set_traits(traits);
    auto t1 = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
    auto t2 = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
    CHECK(t1 && t2 && (*t1)->open(pl::Deadline::from_ms(500)).has_value());
    auto t2o = (*t2)->open(pl::Deadline::from_ms(500));
    CHECK(!t2o.has_value() && t2o.error().code == pl::ErrorCode::Busy);
    (void)(*t1)->close();
    CHECK((*t2)->open(pl::Deadline::from_ms(500)).has_value());

    (void)(*ser_dev)->close();
    (void)(*tcp_dev)->close();
    tcp_srv.stop();
}

void test_available_bytes_over_real_tcp() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4242);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());
    pl::ReferenceTcpServer server(hub->reference_printer);
    const auto port = server.start(0, "127.0.0.1");
    CHECK(port.has_value());
    auto dev = reg.create_from_uri("tcp:127.0.0.1:" + std::to_string(*port));
    CHECK(dev && (*dev)->open(pl::Deadline::from_ms(2000)).has_value());
    auto* stream = (*dev)->as_stream();
    CHECK(stream != nullptr);
    CHECK(stream->available_bytes().value_or(1) == 0);
    const std::string query = "@GET media.darkness\r\n";
    CHECK(stream->write(std::as_bytes(std::span(query)), pl::Deadline::from_ms(2000)).value_or(0) == query.size());
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    size_t waiting = 0;
    while ((waiting = stream->available_bytes().value_or(0)) == 0 && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK(waiting > 0);
    std::vector<std::byte> reply(4096);
    CHECK(stream->read(reply, pl::Deadline::from_ms(2000)).value_or(0) >= waiting);
    (void)(*dev)->close();
    server.stop();
}

void test_simulator_determinism_and_faults() {
    auto run_sim = [](uint64_t seed) {
        pl::SimulationEngine eng(seed, pl::SimTimeMode::Virtual);
        std::vector<std::string> trace;
        eng.schedule_at(100, 2, "b", [&]() { trace.push_back("100:b:" + std::to_string(eng.rng().next_u32_bound(1000))); });
        eng.schedule_at(100, 1, "a", [&]() { trace.push_back("100:a:" + std::to_string(eng.rng().next_u32_bound(1000))); });
        eng.schedule_at(100, 2, "c", [&]() { trace.push_back("100:c:" + std::to_string(eng.rng().next_u32_bound(1000))); });
        eng.advance_by_ns(200);
        return trace;
    };
    auto t1 = run_sim(99999);
    auto t2 = run_sim(99999);
    CHECK(t1 == t2 && t1.size() == 3);
    CHECK(t1[0].starts_with("100:a:"));
    CHECK(t1[1].starts_with("100:b:"));
    CHECK(t1[2].starts_with("100:c:"));

    /* Sandbox script rejects filesystem/subprocess/network primitives */
    pl::SimulationEngine eng(1);
    auto ok_scr = eng.eval_sandbox_script("set x=42\nif x==42 return OK_${x}", {});
    CHECK(ok_scr.has_value() && *ok_scr == "OK_42");
    auto bad_scr = eng.eval_sandbox_script("os.execute('whoami')", {});
    CHECK(!bad_scr.has_value() && bad_scr.error().code == pl::ErrorCode::Security);

    /* PacketLoss beneath TCP causes delay, NEVER missing application bytes (Section 10.4) */
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(77);
    pl::FaultRule loss;
    loss.rule_id = "tcp-loss-delay";
    loss.target_transport = "tcp";
    loss.kind = pl::FaultKind::PacketLoss;
    loss.probability_ppm = 1000000;
    loss.delay_ms = 15;
    loss.max_activations = 1;
    hub->engine->faults().add_rule(loss);

    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());
    auto dev = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
    CHECK(dev && (*dev)->open(pl::Deadline::from_ms(1000)).has_value());
    pl::DeviceSession sess(**dev, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500});
    auto rep = sess.send_command("@ID?", true, pl::Deadline::from_ms(1000));
    CHECK(rep.has_value() && rep->reply.find("PL-REF-LP1") != std::string::npos);
    CHECK(hub->engine->faults().activations().size() == 1);
}

/* Format 3: fields whose length changes, and counters */
static void test_growing_fields() {
    const auto bytes = [](std::string_view s) { return std::vector<uint8_t>(s.begin(), s.end()); };
    const auto growing = [](size_t offset, size_t length, size_t min, size_t max, pl::RuleKind kind = pl::RuleKind::Digits) {
        pl::FieldRule r;
        r.offset = offset; r.length = length; r.min_length = min; r.max_length = max; r.kind = kind;
        return r;
    };
    const auto crc_over = [](size_t length) {
        pl::FieldRule r;
        r.offset = length; r.length = 4; r.kind = pl::RuleKind::Checksum;
        r.checksum_alg = pl::ChecksumAlgorithm::Crc16; r.checksum_encoding = pl::ChecksumEncoding::HexUpper;
        r.cover_offset = 0; r.cover_length = length;
        return r;
    };
    const auto with_crc = [&](const std::string& text) {
        auto message = bytes(text);
        const auto crc = pl::encode_checksum(crc_over(text.size()), message);
        message.insert(message.end(), crc.begin(), crc.end());
        message.push_back('\r'); message.push_back('\n');
        return message;
    };

    const auto recorded = with_crc("JOBS=9 C=");
    const std::vector<pl::FieldRule> rules = {crc_over(9), growing(5, 1, 1, 4)}; // in any order
    CHECK(pl::validate_entry_rules(recorded, pl::RecordDirection::Rx, rules).has_value());
    CHECK(pl::format_version_for(rules) == 3u && pl::format_version_for(std::span(rules).first(1)) == 2u && pl::format_version_for({}) == 1u);
    for (const char* text : {"JOBS=9 C=", "JOBS=0 C=", "JOBS=10 C=", "JOBS=1024 C="}) {
        const auto live = with_crc(text);
        const auto whole = pl::compare_with_rules(recorded, rules, live);
        CHECK(whole.ok && !whole.incomplete && whole.length == live.size() && whole.missing == 0);
        size_t missing = pl::match_with_rules(recorded, rules, {}).missing;
        CHECK(missing == recorded.size());
        for (size_t k = 1; k <= live.size(); ++k) {
            const auto part = pl::check_prefix_with_rules(recorded, rules, std::span(live).first(k));
            CHECK(part.ok && part.incomplete == (k < live.size()) && k + part.missing <= live.size() && part.missing + 1 >= missing);
            const bool in_field = k > 5 && k <= live.size() - 9;
            CHECK(part.open_field.has_value() == in_field && part.open_room == (in_field ? 9 - k : 0));
            missing = part.missing;
        }
        // What follows does not belong to the message.
        auto more = live;
        more.push_back('J');
        CHECK(pl::match_with_rules(recorded, rules, more).ok && pl::match_with_rules(recorded, rules, more).length == live.size());
        CHECK(!pl::compare_with_rules(recorded, rules, more).ok && pl::compare_with_rules(recorded, rules, more).mismatch_offset == live.size());
        CHECK(pl::with_recorded_fields(recorded, rules, live).size() == recorded.size());
    }

    auto wrong_crc = with_crc("JOBS=1024 C=");
    wrong_crc[13] = wrong_crc[13] == '0' ? '1' : '0';
    const auto crc_cmp = pl::compare_with_rules(recorded, rules, wrong_crc);
    CHECK(!crc_cmp.ok && crc_cmp.failed_rule && crc_cmp.failed_rule->kind == pl::RuleKind::Checksum && crc_cmp.mismatch_offset == 13);
    CHECK(crc_cmp.failed_rule->offset == 9); // the rule as it is in the recording
    const auto too_long = pl::compare_with_rules(recorded, rules, with_crc("JOBS=12345 C="));
    CHECK(!too_long.ok && !too_long.incomplete && too_long.mismatch_offset == 9 && too_long.failed_rule && too_long.failed_rule->grows());
    const auto no_digit = pl::compare_with_rules(recorded, rules, with_crc("JOBS= C="));
    CHECK(!no_digit.ok && !no_digit.incomplete && no_digit.mismatch_offset == 5 && no_digit.failed_rule);
    const auto no_delimiter = pl::compare_with_rules(recorded, rules, with_crc("JOBS=12;C="));
    CHECK(!no_delimiter.ok && no_delimiter.mismatch_offset == 7 && no_delimiter.failed_rule);
    const auto cut_off = pl::compare_with_rules(recorded, rules, bytes("JOBS=12"));
    CHECK(!cut_off.ok && cut_off.incomplete && cut_off.mismatch_offset == 7 && cut_off.failed_rule && cut_off.failed_rule->grows());

    // Rules that cannot say where a message ends
    const auto refused = [&](std::string_view text, std::vector<pl::FieldRule> r) {
        return !pl::validate_entry_rules(bytes(text), pl::RecordDirection::Rx, r).has_value();
    };
    CHECK(refused("JOBS=9", {growing(5, 1, 1, 4)}));                                     // nothing after it
    CHECK(refused("JOBS=99;", {growing(5, 1, 1, 4)}));                                   // a digit after it
    CHECK(refused("ID=1FA;", {growing(3, 1, 1, 4, pl::RuleKind::Hex)}));                 // a hexadecimal digit after it
    CHECK(refused("N=a;b;", {growing(2, 3, 1, 4, pl::RuleKind::Any)}));                  // the delimiter is in it
    CHECK(!refused("N=ab;", {growing(2, 2, 1, 4, pl::RuleKind::Any)}));
    CHECK(refused("JOBS=9;", {growing(5, 1, 2, 4)}) && refused("JOBS=9;", {growing(5, 1, 0, 4)}));
    CHECK(refused("JOBS=99;", {growing(5, 2, 1, 1)}) && refused("JOBS=9;", {growing(5, 1, 1, 65537)}));
    auto delimiter = growing(6, 1, 0, 0);
    delimiter.kind = pl::RuleKind::Any;
    CHECK(refused("JOBS=9;", {growing(5, 1, 1, 4), delimiter}));
    auto half_covered = crc_over(9);
    half_covered.cover_offset = 6; half_covered.cover_length = 3;
    CHECK(refused("JOBS=99 C=0000", {growing(5, 2, 1, 4), [&] { auto r = half_covered; r.offset = 10; return r; }()}));

    // A copy takes the length of the moment.
    const auto request = bytes("GET 9 X=5\r\n");
    const std::vector<pl::FieldRule> request_rules = {growing(4, 1, 1, 4), growing(8, 1, 1, 10)};
    auto copy = growing(2, 1, 1, 4);
    copy.fill = pl::FillKind::Request; copy.from_offset = 4;
    const std::vector<pl::FieldRule> reply_rules = {copy, crc_over(6)};
    const auto live_request = bytes("GET 1234 X=77\r\n");
    const auto reply = pl::synthesize_reply(with_crc("N=9 C="), reply_rules, {request, request_rules, live_request}, 0);
    CHECK(reply.has_value() && *reply == with_crc("N=1234 C="));
    copy.from_offset = 8;
    const auto later = pl::synthesize_reply(with_crc("N=5 C="), std::vector{copy, crc_over(6)}, {request, request_rules, live_request}, 0);
    CHECK(later.has_value() && *later == with_crc("N=77 C="));
    const auto too_long_copy = pl::synthesize_reply(with_crc("N=5 C="), std::vector{copy, crc_over(6)},
                                                    {request, request_rules, bytes("GET 1 X=12345\r\n")}, 0);
    CHECK(!too_long_copy.has_value());
    auto fixed_copy = copy;
    fixed_copy.min_length = fixed_copy.max_length = 0;
    CHECK(!pl::validate_request_copies(request.size(), request_rules, std::vector{fixed_copy}).has_value());
    auto part_copy = copy;
    part_copy.from_offset = 3; part_copy.length = 1;
    CHECK(pl::validate_request_copies(request.size(), request_rules, std::vector{part_copy}).has_value());
    part_copy.length = 2; // begins before the field and ends within it, if that is two long
    CHECK(!pl::validate_request_copies(12, std::vector{growing(4, 2, 1, 4)}, std::vector{part_copy}).has_value());

    // Counters
    auto counter = growing(5, 1, 1, 4);
    counter.fill = pl::FillKind::Counter; counter.count_from = 9;
    const auto counted = [&](const pl::FieldRule& rule, std::string_view text, uint64_t before) {
        const auto r = pl::synthesize_reply(bytes(text), std::vector{rule}, {bytes("?"), {}, bytes("?"), before}, 0);
        return r ? std::string(r->begin(), r->end()) : "refused";
    };
    CHECK(counted(counter, "JOBS=9;", 0) == "JOBS=9;" && counted(counter, "JOBS=9;", 1) == "JOBS=10;");
    CHECK(counted(counter, "JOBS=9;", 9990) == "JOBS=9999;" && counted(counter, "JOBS=9;", 9991) == "JOBS=0;");
    auto fixed_counter = counter;
    fixed_counter.length = 3; fixed_counter.min_length = fixed_counter.max_length = 0;
    CHECK(counted(fixed_counter, "JOBS=009;", 1) == "JOBS=010;" && counted(fixed_counter, "JOBS=009;", 991) == "JOBS=000;");
    counter.count_from = 12345;
    CHECK(counted(counter, "JOBS=9;", 0) == "refused");
    counter.count_from = 9;
    CHECK(!pl::validate_entry_rules(bytes("JOBS=9;"), pl::RecordDirection::Tx, std::vector{counter}).has_value());

    // The file
    pl::VerifiedSession session;
    session.meta = pl::SessionMetadata{1, "tcp:127.0.0.1:9100", "printer", 0, "0.16.0"};
    session.entries.resize(2);
    session.entries[0].seq = 1; session.entries[0].direction = pl::RecordDirection::Tx; session.entries[0].payload = bytes("?\n");
    session.entries[1].seq = 2; session.entries[1].direction = pl::RecordDirection::Rx; session.entries[1].payload = recorded;
    session.entries[1].rules = {counter, crc_over(9)};
    const auto file = std::filesystem::temp_directory_path() / "pl_test_fmt3.jsonl";
    CHECK(pl::TrafficRecorder::write_verified_jsonl(file.string(), session).has_value());
    std::ifstream in(file, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    std::filesystem::remove(file);
    const auto loaded = pl::TrafficRecorder::import_verified_jsonl_text(text);
    CHECK(loaded.has_value() && loaded->meta.format_version == 3 && loaded->entries[1].rules.size() == 2);
    CHECK(loaded->entries[1].rules[0].max_length == 4 && loaded->entries[1].rules[0].count_from == 9);
    const auto edited = [&](std::string_view from, std::string_view to) {
        std::string changed = text;
        const auto found = changed.find(from);
        CHECK(found != std::string::npos);
        changed.replace(found, from.size(), to);
        return changed;
    };
    const auto sealed = pl::TrafficRecorder::seal_verified_jsonl_text(edited("\"format_version\":3", "\"format_version\":2"));
    CHECK(sealed.has_value() && sealed->meta.format_version == 3);
    CHECK(!pl::TrafficRecorder::seal_verified_jsonl_text(edited("\"format_version\":3", "\"format_version\":4")).has_value());
    CHECK(!pl::TrafficRecorder::seal_verified_jsonl_text(edited("\"min_length\":1,", "")).has_value());
    CHECK(!pl::TrafficRecorder::seal_verified_jsonl_text(edited("\"count_from\":9", "\"count_from\":10000000000")).has_value());
    CHECK(!pl::TrafficRecorder::seal_verified_jsonl_text(edited("\"count_from\":9,", "")).has_value());
}

/* When each piece of a reply came */
void test_pieces() {
    pl::cli::PieceTimes times;
    times.add(0, 5);
    times.add(4, 1'000'000);
    times.add(1, 1'009'999); // with the first ones
    times.add(2, 1'010'000);
    times.add(3, 900'000); // a clock that goes back
    times.add(5, 1'300'000);
    CHECK((times.pieces() == std::vector<pl::MessagePiece>{{5, 0}, {5, 10'000}, {5, 300'000}}));
    pl::cli::PieceTimes later;
    CHECK(later.pieces().empty());
    later.add(7, 1'500'000);
    CHECK(later.pieces().empty()); // all at once
    times.add(later);
    CHECK(times.pieces().size() == 4 && times.pieces().back() == (pl::MessagePiece{7, 500'000}));

    // A device that never stops talking
    pl::cli::PieceTimes many;
    size_t bytes = 0;
    for (int64_t i = 0; i < 100'000; ++i) {
        many.add(3, i * 10'000);
        bytes += 3;
        CHECK(many.pieces().size() <= pl::kMaxMessagePieces);
    }
    const auto pieces = many.pieces();
    size_t together = 0;
    for (const auto& piece : pieces) together += piece.bytes;
    CHECK(together == bytes && pieces.size() > pl::kMaxMessagePieces / 4);

    pl::VerifiedSession session;
    session.meta.target_uri = "tcp:127.0.0.1:9100";
    session.entries.resize(2);
    session.entries[0].seq = 1; session.entries[0].direction = pl::RecordDirection::Tx; session.entries[0].payload = {'?'};
    session.entries[1].seq = 2; session.entries[1].direction = pl::RecordDirection::Rx; session.entries[1].payload.assign(bytes, 'x');
    const auto file = (std::filesystem::temp_directory_path() / "pl_test_pieces.jsonl").string();
    const auto written = [&] { return pl::TrafficRecorder::write_verified_jsonl(file, session).has_value(); };
    const auto loaded = [&] { return pl::TrafficRecorder::import_verified_jsonl(file); };
    CHECK(written() && loaded()->entries[1].pieces.empty());
    CHECK(pl::RecordedEntry(session.entries[1]).to_json().find("pieces") == nullptr); // as before
    session.entries[1].pieces = pieces;
    CHECK(written() && loaded()->entries[1].pieces == pieces && loaded()->meta.format_version == 1);
    const auto again = pl::RecordedEntry::from_json(session.entries[1].to_json());
    CHECK(again.has_value() && again->pieces == pieces);
    session.entries[1].rules = {pl::FieldRule{.offset = 0, .length = 1, .kind = pl::RuleKind::Any, .values = {}}};
    CHECK(written() && loaded()->entries[1].pieces == pieces && loaded()->meta.format_version == 2);
    for (const auto& wrong : std::vector<std::vector<pl::MessagePiece>>{
             {{bytes - 1, 0}}, {{bytes, 0}, {1, 5}}, {{bytes, 1}}, {{1, 0}, {1, 9}, {bytes - 2, 8}}, {{0, 0}, {bytes, 1}}, {{1, 0}, {bytes - 1, INT64_MAX}},
             {{SIZE_MAX, 0}, {bytes + 1, 1}}, std::vector<pl::MessagePiece>(pl::kMaxMessagePieces + 1, {1, 0})}) {
        session.entries[1].pieces = wrong;
        CHECK(!written());
    }
    session.entries[1].pieces.clear();
    session.entries[0].pieces = {{1, 0}}; // of a request
    CHECK(!written());
    std::filesystem::remove(file);

    // Where credentials are taken out, nobody knows any more which bytes came when.
    const std::string secret = "user=a password=hunter2\r\n";
    for (const bool keep : {false, true}) {
        pl::TrafficRecorder recorder(4);
        recorder.set_redact_credentials(!keep);
        recorder.record("c", "d", "t", pl::RecordDirection::Rx, "rx", {reinterpret_cast<const uint8_t*>(secret.data()), secret.size()}, 1,
                        {{5, 0}, {secret.size() - 5, 20'000}});
        CHECK(recorder.filter().front().pieces.size() == (keep ? 2u : 0u));
    }
}

/* One message can be half of a full recording, and no longer fits into what any other JSON may have. */
void test_long_recordings() {
    const auto sha = [](const std::string& text) {
        return pl::TrafficRecorder::sha256_hex({reinterpret_cast<const uint8_t*>(text.data()), text.size()});
    };
    // Around the end of a block, where the length no longer fits behind the data.
    const std::pair<size_t, std::string_view> known[] = {
        {55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
        {56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
        {63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"},
        {64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
        {65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"},
        {119, "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"},
        {120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"},
        {1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
    };
    for (const auto& [size, hex] : known) CHECK(sha(std::string(size, 'a')) == hex);

    const auto file = (std::filesystem::temp_directory_path() / "pl_test_long.jsonl").string();
    const auto content = [&] {
        std::ifstream in(file, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };
    pl::VerifiedSession session;
    session.meta = pl::SessionMetadata{1, "tcp:127.0.0.1:9100", "scale", 0, "0.15.0"};
    session.entries.resize(3);
    for (uint64_t i = 0; i < 3; ++i) session.entries[i].seq = i + 1;
    session.entries[0].payload = {'A', '?'};
    session.entries[0].summary = "\"payload_hex\":\"00\" \\ \x01\t\n\xC3\xA4"; // the payload belongs behind the key, not into this
    session.entries[1].direction = session.entries[2].direction = pl::RecordDirection::Rx;
    for (size_t i = 0; i < 9u * 1024u * 1024u; ++i) session.entries[1].payload.push_back(static_cast<uint8_t>(i * i >> 7));
    CHECK(pl::TrafficRecorder::write_verified_jsonl(file, session).has_value());
    const auto loaded = pl::TrafficRecorder::import_verified_jsonl(file);
    CHECK(loaded.has_value() && loaded->entries.size() == 3);
    const std::string written = content();
    std::string lines;
    for (size_t i = 0; loaded && i < 3; ++i) {
        CHECK(loaded->entries[i].payload == session.entries[i].payload && loaded->entries[i].summary == session.entries[i].summary);
        lines += session.entries[i].to_json().dump() + "\n";
    }
    CHECK(written.find(lines) != std::string::npos); // each entry is written as its own JSON

    pl::TrafficRecorder other;
    CHECK(other.import_jsonl(file).has_value());
    CHECK(other.filter()[2].payload == session.entries[1].payload);

    // Only a wrong checksum is a question of security.
    const auto code_after = [&](std::string_view from, std::string_view to) {
        std::string changed = written;
        const size_t at = changed.rfind(from);
        CHECK(at != std::string::npos);
        changed.replace(at, from.size(), to);
        const auto result = pl::TrafficRecorder::import_verified_jsonl_text(changed);
        return result ? pl::ErrorCode::Ok : result.error().code;
    };
    CHECK(code_after("\"payload_hex\":\"413f\"", "\"payload_hex\":\"423f\"") == pl::ErrorCode::Security);
    CHECK(code_after("\"payload_sha256\":\"", "\"payload_sha256\":\"0") == pl::ErrorCode::Protocol);
    CHECK(code_after("\"entry_count\":3", "\"entry_count\":4") == pl::ErrorCode::Protocol);
    CHECK(pl::TrafficRecorder::import_verified_jsonl(file + ".missing").error().code == pl::ErrorCode::NotFound);

    // Any other JSON keeps its limit, and nothing is written that is too long to be read.
    CHECK(pl::parse_json("\"" + std::string(pl::JsonLimits{}.max_bytes, 'a') + "\"").error().code == pl::ErrorCode::ResourceLimit);
    std::filesystem::remove(file);
    session.entries[1].payload.assign(pl::kMaxMessageBytes + 1, 0);
    const auto refused = pl::TrafficRecorder::write_verified_jsonl(file, session);
    CHECK(!refused && refused.error().code == pl::ErrorCode::ResourceLimit && !std::filesystem::exists(file));

    // What a message grows by when credentials are taken out. A single one at its end adds ten bytes at most.
    for (const std::string_view each : {"psk=,", "PSK=&", "psk= ", "PASS ,", "token=,", "\"psk\":\"\"", "\"psk\":\"psk=\"", "psk=\"\"psk\""}) {
        std::string text;
        for (int i = 0; i < 1000; ++i) text += each;
        const std::string redacted = pl::DiagnosticsBus::redact_sensitive(text);
        CHECK(redacted != text && redacted.size() <= pl::kMaxRedactionGrowth * text.size() + 10);
    }
    for (const std::string_view none : {"", "p", "psk", "psk:", "a passenger", "\"psk", "tokens = 3", "PASS", "authorization"}) {
        CHECK(pl::DiagnosticsBus::redact_sensitive(none) == none);
    }
    CHECK(pl::DiagnosticsBus::redact_sensitive("x\nAuthORIZATION: Basic abc") == "x\nAuthORIZATION: [REDACTED]");
}

void test_recorder_pcapng_btsnoop_and_redaction() {
    pl::TrafficRecorder rec(100);
    std::string secret_payload = "USER testuser\r\nPASS supersecret123\r\n";
    rec.record("corr-1", "dev-1", "tcp", pl::RecordDirection::Tx, "FTP auth passphrase=mysecret",
               std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_payload.data()), secret_payload.size()));
    std::vector<uint8_t> hci_pkt = {0x01, 0x03, 0x0C, 0x00}; /* HCI_Reset */
    rec.record("corr-2", "bt-1", "bluetooth", pl::RecordDirection::Tx, "HCI Reset", hci_pkt);

    auto entries = rec.filter();
    CHECK(entries.size() == 2);
    CHECK(entries[0].redacted);
    CHECK(entries[0].summary.find("mysecret") == std::string::npos);
    std::string p0(entries[0].payload.begin(), entries[0].payload.end());
    CHECK(p0.find("supersecret123") == std::string::npos);

    auto tmp = std::filesystem::temp_directory_path();
    auto jsonl = tmp / "pl_test_rec.jsonl";
    auto pcap  = tmp / "pl_test_rec.pcapng";
    auto bts   = tmp / "pl_test_rec.btsnoop";

    CHECK(rec.export_jsonl(jsonl.string()).has_value());
    CHECK(rec.export_pcapng(pcap.string(), 1, "tcp").has_value());
    CHECK(rec.export_btsnoop(bts.string(), "bluetooth").has_value());

    /* Verify PCAPNG magic 0x0A0D0D0A and btsnoop magic "btsnoop\0" */
    {
        std::ifstream pf(pcap, std::ios::binary);
        uint8_t hdr[12] = {};
        pf.read(reinterpret_cast<char*>(hdr), 12);
        CHECK(hdr[0] == 0x0A && hdr[1] == 0x0D && hdr[2] == 0x0D && hdr[3] == 0x0A);
        CHECK(hdr[8] == 0x4D && hdr[9] == 0x3C && hdr[10] == 0x2B && hdr[11] == 0x1A);
    }
    {
        std::ifstream bf(bts, std::ios::binary);
        char hdr[16] = {};
        bf.read(hdr, 16);
        CHECK(std::memcmp(hdr, "btsnoop\0", 8) == 0);
        CHECK(hdr[11] == 1 && static_cast<uint8_t>(hdr[14]) == 0x03 && static_cast<uint8_t>(hdr[15]) == 0xEA); /* 1002 H4 */
    }
    pl::TrafficRecorder replayed(100);
    auto imp = replayed.import_jsonl(jsonl.string());
    CHECK(imp.has_value() && *imp == 2);

    std::filesystem::remove(jsonl);
    std::filesystem::remove(pcap);
    std::filesystem::remove(bts);

    /* FIPS 180-4 SHA-256 known-answer vectors */
    auto sha_str = [](std::string_view sv) {
        return pl::TrafficRecorder::sha256_hex(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sv.data()), sv.size()));
    };
    CHECK(sha_str("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(sha_str("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(sha_str("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* Verified JSONL round-trip + tamper checks */
    pl::TrafficRecorder vrec(32);
    const std::string tmsg = "@ID?\r\n";
    const std::string rmsg = "PL-REF-LP1\r\n";
    vrec.record("c1", "dev1", "sim-tcp:192.0.2.10:9100", pl::RecordDirection::Tx, "tx",
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(tmsg.data()), tmsg.size()));
    vrec.record("c1", "dev1", "sim-tcp:192.0.2.10:9100", pl::RecordDirection::Rx, "rx",
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rmsg.data()), rmsg.size()));
    auto vjsonl = tmp / "pl_test_verified.jsonl";
    pl::SessionMetadata meta{1, "sim-tcp:192.0.2.10:9100", "pl-ref-lp1", 42, "0.16.0"};
    std::string e_sha, p_sha;
    CHECK(vrec.export_verified_jsonl(vjsonl.string(), meta, &e_sha, &p_sha).has_value());
    CHECK(e_sha.size() == 64 && p_sha.size() == 64);
    auto vimp = pl::TrafficRecorder::import_verified_jsonl(vjsonl.string());
    CHECK(vimp.has_value() && vimp->entries.size() == 2 && vimp->entries_sha256 == e_sha && vimp->payload_sha256 == p_sha);
    {
        std::ifstream in(vjsonl, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        in.close();
        /* Mutate header seed */
        auto pos = content.find("\"sim_seed\":42");
        CHECK(pos != std::string::npos);
        if (pos != std::string::npos) {
            std::string bad_hdr = content;
            bad_hdr[pos + 11] = '9';
            std::ofstream out(vjsonl, std::ios::binary | std::ios::trunc);
            out << bad_hdr;
            out.close();
            CHECK(!pl::TrafficRecorder::import_verified_jsonl(vjsonl.string()).has_value());
        }
        /* Append trailing garbage */
        {
            std::ofstream out(vjsonl, std::ios::binary | std::ios::trunc);
            out << content << "{}\n";
            out.close();
            CHECK(!pl::TrafficRecorder::import_verified_jsonl(vjsonl.string()).has_value());
        }
    }
    std::filesystem::remove(vjsonl);

    /* Published CRC-8 and CRC-16 check values for ASCII "123456789" */
    const std::string check_str = "123456789";
    const std::span<const uint8_t> check_bytes(reinterpret_cast<const uint8_t*>(check_str.data()), check_str.size());
    CHECK(pl::compute_crc8(check_bytes, 0x07, 0x00, false, false, 0x00) == 0xF4u);   // CRC-8/SMBUS
    CHECK(pl::compute_crc8(check_bytes, 0x31, 0x00, true, true, 0x00) == 0xA1u);     // CRC-8/MAXIM-DOW
    CHECK(pl::compute_crc16(check_bytes, 0x1021, 0xFFFF, false, false, 0x0000) == 0x29B1u); // CRC-16/CCITT-FALSE
    CHECK(pl::compute_crc16(check_bytes, 0x8005, 0xFFFF, true, true, 0x0000) == 0x4B37u);   // CRC-16/MODBUS
    CHECK(pl::compute_crc16(check_bytes, 0x1021, 0xFFFF, true, true, 0xFFFF) == 0x906Eu);   // CRC-16/IBM-SDLC
    CHECK(pl::compute_crc16(check_bytes, 0x1021, 0x0000, false, false, 0x0000) == 0x31C3u); // CRC-16/XMODEM
    CHECK(pl::compute_crc16(check_bytes, 0x8005, 0x0000, true, true, 0x0000) == 0xBB3Du);   // CRC-16/ARC
    CHECK(pl::compute_xor(check_bytes, 0x00) == 0x31u);
    CHECK(pl::compute_sum8(check_bytes, 0x00) == 0xDDu);

    /* Format 2 rules: round-trip, seal, strict schema rejection, streaming compare & reply synthesis */
    {
        pl::VerifiedSession s2;
        s2.meta = pl::SessionMetadata{2, "tcp:127.0.0.1:9100", "scale", 0, "0.16.0"};
        const std::string req_s = "SEQ=0001 W? C=0000\r\n";
        const std::string rep_s = "SEQ=0001 T=00:00:00 W=012.50 C=0000\r\n";

        pl::RecordedEntry tx_e;
        tx_e.seq = 1; tx_e.timestamp_ns = 1000; tx_e.correlation_id = "c1";
        tx_e.device_id = "scale"; tx_e.transport = "tcp:127.0.0.1:9100";
        tx_e.direction = pl::RecordDirection::Tx; tx_e.summary = "tx";
        tx_e.payload.assign(req_s.begin(), req_s.end());

        pl::FieldRule tx_seq;
        tx_seq.offset = 4; tx_seq.length = 4; tx_seq.kind = pl::RuleKind::Digits;
        pl::FieldRule tx_crc;
        tx_crc.offset = 14; tx_crc.length = 4; tx_crc.kind = pl::RuleKind::Checksum;
        tx_crc.checksum_alg = pl::ChecksumAlgorithm::Crc16;
        tx_crc.checksum_encoding = pl::ChecksumEncoding::HexUpper;
        tx_crc.cover_offset = 0; tx_crc.cover_length = 14;
        tx_e.rules = {tx_seq, tx_crc};
        auto tx_c = pl::encode_checksum(tx_crc, tx_e.payload);
        std::copy(tx_c.begin(), tx_c.end(), tx_e.payload.begin() + 14);

        pl::RecordedEntry rx_e;
        rx_e.seq = 2; rx_e.timestamp_ns = 2000; rx_e.correlation_id = "c1";
        rx_e.device_id = "scale"; rx_e.transport = "tcp:127.0.0.1:9100";
        rx_e.direction = pl::RecordDirection::Rx; rx_e.summary = "rx";
        rx_e.payload.assign(rep_s.begin(), rep_s.end());

        pl::FieldRule rx_seq;
        rx_seq.offset = 4; rx_seq.length = 4; rx_seq.kind = pl::RuleKind::Digits;
        rx_seq.fill = pl::FillKind::Request; rx_seq.from_offset = 4;
        pl::FieldRule rx_time;
        rx_time.offset = 11; rx_time.length = 8; rx_time.kind = pl::RuleKind::Any;
        rx_time.fill = pl::FillKind::Time; rx_time.time_format = pl::TimeFormat::HmsUtc;
        pl::FieldRule rx_wt;
        rx_wt.offset = 22; rx_wt.length = 6; rx_wt.kind = pl::RuleKind::Any;
        pl::FieldRule rx_crc;
        rx_crc.offset = 31; rx_crc.length = 4; rx_crc.kind = pl::RuleKind::Checksum;
        rx_crc.checksum_alg = pl::ChecksumAlgorithm::Crc16;
        rx_crc.checksum_encoding = pl::ChecksumEncoding::HexUpper;
        rx_crc.cover_offset = 0; rx_crc.cover_length = 31;
        rx_e.rules = {rx_seq, rx_time, rx_wt, rx_crc};
        auto rx_c = pl::encode_checksum(rx_crc, rx_e.payload);
        std::copy(rx_c.begin(), rx_c.end(), rx_e.payload.begin() + 31);

        s2.entries = {tx_e, rx_e};
        auto f2 = tmp / "pl_test_fmt2.jsonl";
        CHECK(pl::TrafficRecorder::write_verified_jsonl(f2.string(), s2).has_value());
        auto loaded2 = pl::TrafficRecorder::import_verified_jsonl(f2.string());
        CHECK(loaded2.has_value() && loaded2->meta.format_version == 2 && loaded2->entries.size() == 2);
        CHECK(loaded2->entries[0].rules.size() == 2 && loaded2->entries[1].rules.size() == 4);

        // Live request with new sequence number and matching CRC-16 passes byte-by-byte and full compare
        std::vector<uint8_t> live_req(req_s.begin(), req_s.end());
        live_req[4] = '0'; live_req[5] = '0'; live_req[6] = '4'; live_req[7] = '2';
        auto live_crc = pl::encode_checksum(tx_crc, live_req);
        std::copy(live_crc.begin(), live_crc.end(), live_req.begin() + 14);
        for (size_t k = 1; k <= live_req.size(); ++k) {
            auto pr = pl::check_prefix_with_rules(tx_e.payload, tx_e.rules, std::span(live_req).subspan(0, k));
            CHECK(pr.ok);
        }
        auto cr = pl::compare_with_rules(tx_e.payload, tx_e.rules, live_req);
        CHECK(cr.ok && !cr.incomplete && cr.allowed_differences > 0);

        // Corrupted checksum fails on checksum rule; short prefix reports incomplete=true
        auto bad_crc_req = live_req;
        bad_crc_req[14] = (bad_crc_req[14] == '0') ? '1' : '0';
        auto bad_cr = pl::compare_with_rules(tx_e.payload, tx_e.rules, bad_crc_req);
        CHECK(!bad_cr.ok && !bad_cr.incomplete && bad_cr.failed_rule.has_value() &&
              bad_cr.failed_rule->kind == pl::RuleKind::Checksum);
        auto short_cr = pl::compare_with_rules(tx_e.payload, tx_e.rules, std::span(live_req).subspan(0, 8));
        CHECK(!short_cr.ok && short_cr.incomplete && short_cr.mismatch_offset == 8);

        // RuleKind::Values rejects a non-matching sub-prefix immediately without waiting for the rest of the field
        {
            const std::string val_exp = "ST=OK  \r\n";
            const std::vector<uint8_t> exp_b(val_exp.begin(), val_exp.end());
            pl::FieldRule vr;
            vr.offset = 3; vr.length = 4; vr.kind = pl::RuleKind::Values;
            vr.values = {{'O', 'K', ' ', ' '}, {'B', 'U', 'S', 'Y'}};
            const std::vector<pl::FieldRule> vrules = {vr};
            const std::string ok_pref = "ST=B";
            const std::string bad_pref = "ST=BX";
            auto ok_p = pl::check_prefix_with_rules(exp_b, vrules, std::span(reinterpret_cast<const uint8_t*>(ok_pref.data()), ok_pref.size()));
            CHECK(ok_p.ok && ok_p.incomplete);
            auto bad_p = pl::check_prefix_with_rules(exp_b, vrules, std::span(reinterpret_cast<const uint8_t*>(bad_pref.data()), bad_pref.size()));
            CHECK(!bad_p.ok && bad_p.mismatch_offset == 3 && bad_p.failed_rule.has_value() && bad_p.failed_rule->kind == pl::RuleKind::Values);
            // Large Values field compares in linear time (once per check_prefix_with_rules invocation)
            std::vector<uint8_t> big_exp(65536, static_cast<uint8_t>('A'));
            std::vector<uint8_t> big_alt(65536, static_cast<uint8_t>('B'));
            pl::FieldRule big_vr;
            big_vr.offset = 0; big_vr.length = big_exp.size(); big_vr.kind = pl::RuleKind::Values;
            big_vr.values = {big_exp, big_alt};
            const std::vector<pl::FieldRule> big_rules = {big_vr};
            auto big_ok = pl::compare_with_rules(big_exp, big_rules, big_alt);
            CHECK(big_ok.ok && big_ok.allowed_differences == big_exp.size());
        }

        // Synthesize reply fills sequence from request, UTC time, and recomputes CRC-16
        auto synth = pl::synthesize_reply(rx_e.payload, rx_e.rules, {tx_e.payload, tx_e.rules, live_req}, 3661); // 01:01:01
        CHECK(synth.has_value());
        std::string synth_s(synth->begin(), synth->end());
        CHECK(synth_s.substr(0, 20) == "SEQ=0042 T=01:01:01 ");
        auto rep_cr = pl::compare_with_rules(rx_e.payload, rx_e.rules, *synth);
        CHECK(rep_cr.ok && rep_cr.allowed_differences > 0);

        // Unknown field in format 2 and rules in format 1 must be refused
        std::ifstream fin(f2, std::ios::binary);
        std::string raw2((std::istreambuf_iterator<char>(fin)), std::istreambuf_iterator<char>());
        fin.close();
        auto p_ver = raw2.find("\"format_version\":2");
        CHECK(p_ver != std::string::npos);
        std::string bad_v1 = raw2;
        bad_v1[p_ver + 17] = '1';
        CHECK(!pl::TrafficRecorder::import_verified_jsonl_text(bad_v1).has_value());
        // Sealing a hand-edited format 1 file with rules upgrades it cleanly to format 2
        auto sealed = pl::TrafficRecorder::seal_verified_jsonl_text(bad_v1);
        CHECK(sealed.has_value() && sealed->meta.format_version == 2);
        // Changed bytes are not sealed without being asked to
        std::string edited = raw2;
        const auto p_hex = edited.find("\"payload_hex\":\"53");
        CHECK(p_hex != std::string::npos);
        edited[p_hex + 15] = '4';
        const auto refused = pl::TrafficRecorder::seal_verified_jsonl_text(edited);
        CHECK(!refused.has_value() && refused.error().code == pl::ErrorCode::Security);
        CHECK(pl::TrafficRecorder::seal_verified_jsonl_text(edited, true).has_value());
        // Unknown key in rule is refused even by seal
        std::string bad_key = raw2;
        auto p_kind = bad_key.find("\"kind\":\"digits\"");
        CHECK(p_kind != std::string::npos);
        bad_key.insert(p_kind, "\"bogus_field\":1,");
        CHECK(!pl::TrafficRecorder::seal_verified_jsonl_text(bad_key).has_value());
        std::filesystem::remove(f2);
    }
    test_growing_fields();
    test_pieces();
}

void test_conformance_kit_and_c_abi() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(1234);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_serial_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());

    auto rep_ser = pl::run_provider_conformance(reg, "serial", "sim-serial:ref-lp1@115200,8N1,none", "serial:");
    CHECK(rep_ser.all_passed());
    auto rep_eth = pl::run_provider_conformance(reg, "ethernet", "sim-tcp:192.0.2.10:9100", "tcp:[bad");
    CHECK(rep_eth.all_passed());

    /* Multi-binding deduplication (Section 3.1 & 9.3) */
    pl::DeviceIdentity b1, b2;
    b1.logical_device_id = "u1"; b1.topology_key = "usb:1:2"; b1.usb_vid = 0x1209; b1.usb_pid = 1;
    b1.bindings.push_back({"usb", "usbprint-path", "usbprint", {"device", "stream"}, pl::FidelityLevel::V4, false, 10});
    b2.logical_device_id = "u2"; b2.topology_key = "usb:1:2"; b2.usb_vid = 0x1209; b2.usb_pid = 1;
    b2.bindings.push_back({"printqueue", "RefPrinter", "spooler-raw", {"device", "write_only_sink"}, pl::FidelityLevel::V3, false, 50});
    auto dedup = pl::deduplicate_devices({b1, b2});
    CHECK(dedup.size() == 1 && dedup[0].bindings.size() == 2);

    /* C ABI round-trip + null-safety & two-call buffer sizing */
    pl_context_t ctx = nullptr;
    CHECK(pl_context_create(nullptr) == PL_ERR_INVALID_ARG);
    CHECK(pl_context_create(&ctx) == PL_OK);
    CHECK(pl_abi_version() == PL_C_ABI_VERSION);
    pl_device_t dev = nullptr;
    CHECK(pl_connect_uri(ctx, nullptr, 1000, &dev) == PL_ERR_INVALID_ARG);
    CHECK(pl_connect_uri(ctx, "sim-tcp:192.0.2.10:9100", 1000, &dev) == PL_OK);
    pl_session_t sess = nullptr;
    CHECK(pl_session_create(ctx, dev, "pl-ref-lp1", &sess) == PL_OK);
    /* Two-call sizing with out == nullptr returns PL_ERR_BUFFER_TOO_SMALL and required length */
    size_t need = 0;
    CHECK(pl_discover_json(ctx, nullptr, nullptr, &need) == PL_ERR_BUFFER_TOO_SMALL && need > 16);
    std::string disc_buf(need, '\0');
    CHECK(pl_discover_json(ctx, nullptr, disc_buf.data(), &need) == PL_OK);
    char reply[512] = {};
    size_t rlen = sizeof(reply);
    CHECK(pl_session_command(sess, "@ID?", true, reply, &rlen, 1000) == PL_OK);
    CHECK(std::string_view(reply).find("PL-REF-LP1") != std::string_view::npos);
    pl_session_destroy(sess);
    pl_device_close(dev);
    pl_context_destroy(ctx);
}

void test_audit_hardening_regressions() {
    /* Redact JSON "passphrase" and Authorization Bearer headers */
    {
        std::string r1 = pl::DiagnosticsBus::redact_sensitive(R"({"ssid":"Lab","passphrase":"my-secret-pw","token":"abc123"})");
        CHECK(r1.find("my-secret-pw") == std::string::npos);
        CHECK(r1.find("abc123") == std::string::npos);
        std::string r2 = pl::DiagnosticsBus::redact_sensitive("Authorization: Bearer super_secret_jwt_value\r\n");
        CHECK(r2.find("super_secret_jwt_value") == std::string::npos);
    }

    /* URI envelope validation rejects control chars, spaces, traversal, >2048B, malformed %XX */
    {
        CHECK(pl::validate_uri_envelope("sim-tcp:192.0.2.10:9100").has_value());
        CHECK(!pl::validate_uri_envelope("sim-tcp:192.0.2.10:9100 bad").has_value());
        CHECK(!pl::validate_uri_envelope("sim-tcp:192.0.2.10:9100%0D%0A").has_value());
        CHECK(!pl::validate_uri_envelope("sim-tcp:192.0.2.10:9100/../etc").has_value());
        CHECK(!pl::validate_uri_envelope("sim-tcp:192.0.2.10:9100%ZZ").has_value());
        CHECK(!pl::validate_uri_envelope("sim-tcp:" + std::string(2050, 'a')).has_value());
    }

    /* Uppercase URI scheme normalizes cleanly and preserves is_virtual == true */
    {
        pl::DiagnosticsBus diag;
        auto hub = pl::SimulationHub::create_default(8080);
        pl::ProviderRegistry reg(diag);
        CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());
        CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

        auto up = reg.create_from_uri("SIM-TCP:192.0.2.10:9100");
        CHECK(up.has_value() && (*up)->identity().is_virtual);
        CHECK((*up)->open(pl::Deadline::from_ms(500)).has_value());

        /* poll_monitor with re-entrant send_command callback MUST NOT deadlock */
        pl::DeviceSession sess(**up, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500}, &diag);
        auto tr = hub->reference_printer->traits();
        tr.session_unsolicited_events = true;
        hub->reference_printer->set_traits(tr);
        hub->reference_printer->push_unsolicited_event("DOOR_OPEN");
        bool reentrant_ok = false;
        sess.set_unsolicited_callback([&](std::string_view ev) {
            if (ev.find("DOOR_OPEN") != std::string_view::npos) {
                auto rr = sess.send_command("@ID?", true, pl::Deadline::from_ms(500));
                reentrant_ok = rr.has_value() && rr->reply.find("PL-REF-LP1") != std::string::npos;
            }
        });
        /* Trigger unsolicited delivery then poll_monitor */
        auto r0 = sess.send_command("@GET media.darkness", true, pl::Deadline::from_ms(500));
        CHECK(r0.has_value() && reentrant_ok);
        /* Also push another event directly via wire stream & invoke poll_monitor */
        hub->reference_printer->push_unsolicited_event("RIBBON_LOW");
        auto polled = sess.poll_monitor(50u);
        CHECK(polled.has_value());

        /* poll_monitor on a non-stream device (printqueue write-only sink) returns Unsupported */
        auto pq = reg.create_from_uri("printqueue:sim:PL-REF-LP1");
        CHECK(pq.has_value() && (*pq)->open(pl::Deadline::from_ms(500)).has_value());
        pl::DeviceSession pq_sess(**pq, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500}, &diag);
        auto bad_pm = pq_sess.poll_monitor(50u);
        CHECK(!bad_pm.has_value() && bad_pm.error().code == pl::ErrorCode::Unsupported);
    }

    /* Split \r and \n across two chunks right before @PUT binary payload preserves byte 0 */
    {
        pl::ReferenceLabelPrinter pr("PLREF-SPLIT");
        const std::string part1 = "@PUT split_obj 4\r";
        const std::vector<uint8_t> part2 = {'\n', 0x00u, 0x11u, 0x22u, 0xFFu};
        (void)pr.feed_bytes("serial", std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(part1.data()), part1.size()));
        auto rep = pr.feed_bytes("serial", part2);
        std::string s(rep.bytes.begin(), rep.bytes.end());
        CHECK(s.find("OK STORED split_obj 4") != std::string::npos);
        auto obj = pr.get_object("split_obj");
        CHECK(obj.has_value() && obj->data.size() == 4 && obj->data[0] == 0x00u && obj->data[3] == 0xFFu);
    }
}

/* Says one line when it is first read, and is silent from then on. */
class OneLineDevice final : public pl::IDevice, public pl::IStream {
public:
    const pl::DeviceIdentity& identity() const noexcept override { return identity_; }
    pl::ConnectionState state() const noexcept override { return pl::ConnectionState::Connected; }
    std::vector<std::string> capabilities() const override { return {std::string(pl::cap::kStream)}; }
    pl::VoidResult open(pl::Deadline, std::stop_token) override { return {}; }
    pl::VoidResult close() override { return {}; }
    pl::VoidResult reset(pl::Deadline) override { return {}; }
    pl::ICapability* query_capability(std::string_view name) noexcept override {
        return name == pl::cap::kStream ? static_cast<pl::IStream*>(this) : nullptr;
    }

    pl::Result<size_t> write(std::span<const std::byte> data, pl::Deadline, std::stop_token) override { return data.size(); }
    pl::Result<size_t> read(std::span<std::byte> buf, pl::Deadline deadline, std::stop_token) override {
        static constexpr std::string_view kLine = "READY\r\n";
        if (!std::exchange(spoken_, true)) {
            std::memcpy(buf.data(), kLine.data(), kLine.size());
            return kLine.size();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(deadline.remaining_ms()));
        return std::unexpected(pl::Error::make(pl::ErrorCode::Timeout, "Silent", "test", "read"));
    }
    pl::VoidResult drain(pl::Deadline, std::stop_token) override { return {}; }
    pl::VoidResult flush() override { return {}; }
    pl::Result<size_t> available_bytes() const override { return size_t{0}; }

private:
    pl::DeviceIdentity identity_;
    bool spoken_{false};
};

/* A pause that the hard cap cuts short does not show that the reply is complete. */
void test_pause_cut_by_hard_cap() {
    struct Case { uint32_t idle_gap_ms, hard_cap_ms; pl::ReplyTermination expected; };
    for (const Case c : {Case{5000, 400, pl::ReplyTermination::HardCap}, Case{30, 5000, pl::ReplyTermination::IdleGap}}) {
        OneLineDevice dev;
        pl::DeviceSession session(dev, pl::ProfileSessionConfig{pl::LineEnding::CRLF, c.idle_gap_ms, c.hard_cap_ms});
        auto r = session.send_command("@STATUS?", true, pl::Deadline::from_ms(10000));
        CHECK(r.has_value() && r->reply == "READY");
        CHECK(r->termination == c.expected);
        CHECK(r->hit_hard_cap == (c.expected == pl::ReplyTermination::HardCap));
    }
}

void test_silent_peer_liveness_and_first_byte_timeout() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4242);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_serial_provider_descriptor(hub)).has_value());

    /* Silent peer: send_command must terminate early with ReplyTermination::NoReply (not stall to hard cap),
     * and check_liveness MUST fail with ErrorCode::Timeout rather than reporting healthy. */
    auto dev = reg.create_from_uri("sim-serial:send-only@9600,8N1,none");
    CHECK(dev.has_value() && (*dev)->open(pl::Deadline::from_ms(500)).has_value());

    pl::ProfileSessionConfig cfg{};
    cfg.line_ending = pl::LineEnding::CRLF;
    cfg.idle_gap_ms = 20;
    cfg.reply_hard_cap_ms = 1500;
    cfg.first_byte_timeout_ms = 80;
    pl::DeviceSession silent_sess(**dev, cfg, &diag);

    auto cmd_res = silent_sess.send_command("@ID?", true, pl::Deadline::from_ms(1500));
    CHECK(cmd_res.has_value());
    CHECK(cmd_res->termination == pl::ReplyTermination::NoReply);
    CHECK(cmd_res->reply.empty());
    CHECK(cmd_res->elapsed_ms < 600);

    auto live_res = silent_sess.check_liveness(pl::Deadline::from_ms(1500));
    CHECK(!live_res.has_value() && live_res.error().code == pl::ErrorCode::Timeout);

    /* Responsive peer: check_liveness passes with ReplyTermination::IdleGap */
    auto live_dev = reg.create_from_uri("sim-serial:ref-lp1@115200,8N1,none");
    CHECK(live_dev.has_value() && (*live_dev)->open(pl::Deadline::from_ms(500)).has_value());
    pl::DeviceSession live_sess(**live_dev, cfg, &diag);
    auto ok_live = live_sess.check_liveness(pl::Deadline::from_ms(1000));
    CHECK(ok_live.has_value() && ok_live->termination == pl::ReplyTermination::IdleGap && !ok_live->reply.empty());

    /* C ABI pl_session_check_liveness also rejects silent peer with PL_ERR_TIMEOUT */
    pl_context_t ctx = nullptr;
    CHECK(pl_context_create(&ctx) == PL_OK);
    pl_device_t cdev = nullptr;
    CHECK(pl_connect_uri(ctx, "sim-serial:send-only@9600,8N1,none", 500, &cdev) == PL_OK);
    pl_session_t csess = nullptr;
    CHECK(pl_session_create(ctx, cdev, "pl-ref-lp1", &csess) == PL_OK);
    CHECK(pl_session_check_liveness(csess, 1000) == PL_ERR_TIMEOUT);
    pl_session_destroy(csess);
    pl_device_close(cdev);
    pl_context_destroy(ctx);
}

void test_capability_gating_and_fidelity_defaults() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4243);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());

    /* TCP instance exposes stream only (NEVER datagram); UDP exposes datagram only (NEVER stream) */
    auto tcp_dev = reg.create_from_uri("sim-tcp:192.0.2.10:9100");
    CHECK(tcp_dev.has_value());
    CHECK((*tcp_dev)->as_stream() != nullptr);
    CHECK((*tcp_dev)->as_datagram() == nullptr);

    auto udp_dev = reg.create_from_uri("sim-udp:192.0.2.10:9100");
    CHECK(udp_dev.has_value());
    CHECK((*udp_dev)->as_datagram() != nullptr);
    CHECK((*udp_dev)->as_stream() == nullptr);

    /* Ethernet URI query parameters (local_bind & bind_interface) + strict rejection */
#if defined(__linux__)
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?local_bind=192.0.2.2&bind_interface=wlan1").has_value());
#else
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?local_bind=192.0.2.2").has_value());
    auto bi_res = reg.create_from_uri("udp://192.0.2.1:19202?local_bind=192.0.2.2&bind_interface=wlan1");
    CHECK(!bi_res.has_value() && bi_res.error().code == pl::ErrorCode::Unsupported);
#endif
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?").has_value());
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?bind_interface=").has_value());
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?unknown_key=1").has_value());
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?accept_any_peer=1").has_value());
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?accept_any_peer=true").has_value());
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?accept_any_peer=0").has_value());
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?accept_any_peer=false").has_value());
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?accept_any_peer=maybe").has_value());
    auto bad_aap_type = pl::parse_json("{\"host\":\"192.0.2.1\",\"accept_any_peer\":\"yes\"}");
    CHECK(bad_aap_type && !reg.create_device("ethernet", *bad_aap_type).has_value());
    auto bad_bi_empty = pl::parse_json("{\"host\":\"192.0.2.1\",\"bind_interface\":\"\"}");
    auto bad_bi_type  = pl::parse_json("{\"host\":\"192.0.2.1\",\"bind_interface\":123}");
    CHECK(bad_bi_empty && !reg.create_device("ethernet", *bad_bi_empty).has_value());
    CHECK(bad_bi_type && !reg.create_device("ethernet", *bad_bi_type).has_value());

    /* Synthetic provider with undeclared fidelity and empty capabilities:
     * (1) non-virtual discovery entry defaults to V0 (NEVER V5);
     * (2) empty capabilities list default-denies stream even if stream_vtable is non-null. */
    static const char* const kTestSchemes[] = {"mockcap", nullptr};
    static const char* const kEmptyCaps[]   = {nullptr};
    static int dummy_handle = 1;
    static const PlDeviceVTableV1 kMockDevVt = {
        [](PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) -> int32_t { return PL_OK; },
        [](PlTransportHandle) -> int32_t { return PL_OK; },
        nullptr,
        [](PlTransportHandle, char* out, size_t* len) -> int32_t {
            const char* j = "{\"display_name\":\"MockCap\"}";
            size_t n = std::strlen(j);
            if (*len < n + 1) { *len = n + 1; return PL_ERR_BUFFER_TOO_SMALL; }
            std::memcpy(out, j, n + 1);
            *len = n;
            return PL_OK;
        },
        [](PlTransportHandle) -> int32_t { return 1; }
    };
    static const PlStreamVTableV1 kMockStrVt = {
        [](PlTransportHandle, const uint8_t*, size_t, size_t* w, uint32_t, PlCancelCheckFn, void*, int64_t*) -> int32_t { *w = 0; return PL_OK; },
        [](PlTransportHandle, uint8_t*, size_t, size_t* r, uint32_t, PlCancelCheckFn, void*, int64_t*) -> int32_t { *r = 0; return PL_ERR_TIMEOUT; },
        nullptr, nullptr, nullptr
    };
    PlProviderDescriptorV1 mock{};
    mock.struct_size = sizeof(PlProviderDescriptorV1);
    mock.abi_version = PL_EXTENSION_ABI_VERSION;
    mock.provider_id = "io.github.mkduncan.peripherallink.test.mockcap";
    mock.transport_kind = "mockcap";
    mock.display_name = "Mock Capability Provider";
    mock.version = "0.16.0";
    mock.uri_schemes = kTestSchemes;
    mock.capabilities = kEmptyCaps;
    mock.config_schema_json = "{\"type\":\"object\"}";
    mock.parse_uri = [](void*, const char*, char* out, size_t* len) -> int32_t {
        const char* j = "{}";
        if (*len < 3) { *len = 3; return PL_ERR_BUFFER_TOO_SMALL; }
        std::memcpy(out, j, 3);
        *len = 2;
        return PL_OK;
    };
    mock.validate_config = [](void*, const char*, char*, size_t) -> int32_t { return PL_OK; };
    mock.create_instance = [](void*, const char*, PlTransportHandle* h) -> int32_t { *h = &dummy_handle; return PL_OK; };
    mock.destroy_instance = [](void*, PlTransportHandle) {};
    mock.discover = [](void*, const char*, char* out, size_t* len) -> int32_t {
        const char* j = "[{\"logical_device_id\":\"mock-native-1\",\"topology_key\":\"native:mock:1\",\"display_name\":\"Mock Native\",\"is_virtual\":false}]";
        size_t n = std::strlen(j);
        if (*len < n + 1) { *len = n + 1; return PL_ERR_BUFFER_TOO_SMALL; }
        std::memcpy(out, j, n + 1);
        *len = n;
        return PL_OK;
    };
    mock.device_vtable = &kMockDevVt;
    mock.stream_vtable = &kMockStrVt;

    CHECK(reg.register_provider(mock).has_value());
    auto mock_dev = reg.create_from_uri("mockcap:0");
    CHECK(mock_dev.has_value());
    CHECK((*mock_dev)->as_stream() == nullptr);
    auto mock_disc = reg.discover_kind("mockcap");
    CHECK(mock_disc.has_value() && mock_disc->size() == 1);
    CHECK((*mock_disc)[0].fidelity == pl::FidelityLevel::V0);
    CHECK(pl::fidelity_name(pl::FidelityLevel::V0) == "unverified");
}

void test_c_abi_close_device_before_session_no_uaf() {
    pl_context_t ctx = nullptr;
    CHECK(pl_context_create(&ctx) == PL_OK);
    pl_device_t dev = nullptr;
    CHECK(pl_connect_uri(ctx, "sim-tcp:192.0.2.10:9100", 1000, &dev) == PL_OK);
    pl_session_t sess = nullptr;
    CHECK(pl_session_create(ctx, dev, "pl-ref-lp1", &sess) == PL_OK);

    char reply[256] = {};
    size_t rlen = sizeof(reply);
    CHECK(pl_session_command(sess, "@ID?", true, reply, &rlen, 1000) == PL_OK);
    CHECK(std::string_view(reply).find("PL-REF-LP1") != std::string_view::npos);

    /* Close device handle BEFORE destroying session: session holds shared_ptr ownership so
     * subsequent calls must fail cleanly with PL_ERR_NOT_OPEN and zero use-after-free. */
    pl_device_close(dev);
    dev = nullptr;

    /* Heap churn to expose any dangling pointer under both normal runs and ASan */
    std::vector<std::vector<uint8_t>> churn;
    for (int i = 0; i < 64; ++i) churn.emplace_back(256, static_cast<uint8_t>(0xA5));

    rlen = sizeof(reply);
    int32_t rc = pl_session_command(sess, "@ID?", true, reply, &rlen, 500);
    CHECK(rc == PL_ERR_NOT_OPEN);
    int32_t lrc = pl_session_check_liveness(sess, 500);
    CHECK(lrc == PL_ERR_NOT_OPEN);

    pl_session_destroy(sess);
    pl_context_destroy(ctx);
}

void test_security_matcher_and_script_memory_cap() {
    /* 1. Linear-time non-backtracking matcher handles 1 MiB adversarial device text in < 100ms */
    pl::DeviceProfile prof;
    prof.profile_id = "redos-test";
    prof.name = "ReDoS Guard";
    prof.is_generic = false;
    prof.identification.ieee1284_patterns.push_back("(a+)+b");
    prof.identification.friendly_name_patterns.push_back("^PL-REF-LP1.*READY$");

    pl::DeviceIdentity huge_dev;
    huge_dev.ieee1284_id.assign(1024u * 1024u, 'a');
    huge_dev.display_name = "PL-REF-LP1 UNIT READY";

    auto t0 = std::chrono::steady_clock::now();
    bool matched = prof.matches(huge_dev);
    auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    CHECK(matched); /* matches friendly_name_patterns without crashing or hanging on 1 MiB ieee1284_id */
    CHECK(dt_ms < 200);

    /* Non-matching 1 MiB reply with adversarial backtracking pattern also finishes fast */
    pl::DeviceIdentity no_match_dev;
    no_match_dev.ieee1284_id.assign(1024u * 1024u, 'a');
    t0 = std::chrono::steady_clock::now();
    bool m2 = prof.matches(no_match_dev);
    dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    CHECK(!m2 && dt_ms < 200);

    /* 2. Sandbox script exponential memory bomb (set x=${x}${x} x 24) blocked at 256 KiB cap */
    pl::SimulationEngine eng(99);
    std::string bomb = "set x=AAAAAAAAAAAAAAAA\n";
    for (int i = 0; i < 24; ++i) bomb += "set x=${x}${x}\n";
    bomb += "return ${x}\n";
    auto bomb_res = eng.eval_sandbox_script(bomb, {});
    CHECK(!bomb_res.has_value() && bomb_res.error().code == pl::ErrorCode::ResourceLimit);

    /* 3. Repeated JsonValue::Object moves inside reallocating JsonValue::Array (regression for libc++ incomplete-map UB) */
    pl::JsonValue arr = pl::JsonValue::array();
    for (int i = 0; i < 64; ++i) {
        pl::JsonValue obj = pl::JsonValue::object();
        obj["manufacturer"] = "PeripheralLink Reference Lab";
        obj["index"] = i;
        pl::JsonValue nested = pl::JsonValue::object();
        nested["label"] = "item-" + std::to_string(i);
        obj["nested"] = std::move(nested);
        arr.push_back(std::move(obj));
    }
    pl::JsonValue arr_copy = arr;
    pl::JsonValue arr_moved = std::move(arr);
    std::string dumped = arr_moved.dump();
    auto reparsed = pl::parse_json(dumped);
    CHECK(reparsed.has_value() && *reparsed == arr_copy && reparsed->as_array().size() == 64u);
}

void test_error_capability_and_uri_error_paths() {
    using pl::ErrorCode;
    const ErrorCode all_codes[] = {
        ErrorCode::Ok, ErrorCode::InvalidArg, ErrorCode::NotFound, ErrorCode::AlreadyOpen,
        ErrorCode::NotOpen, ErrorCode::Timeout, ErrorCode::Cancelled, ErrorCode::Busy,
        ErrorCode::PermissionDenied, ErrorCode::Io, ErrorCode::Disconnected, ErrorCode::Stalled,
        ErrorCode::Unsupported, ErrorCode::BufferTooSmall, ErrorCode::SchemaInvalid,
        ErrorCode::Protocol, ErrorCode::Security, ErrorCode::ResourceLimit,
        ErrorCode::VersionMismatch, ErrorCode::FlowDeadlock, ErrorCode::DeviceRemoved,
        ErrorCode::DeliveryIndeterminate, ErrorCode::Internal
    };
    for (ErrorCode c : all_codes) {
        CHECK(!pl::error_code_name(c).empty());
    }
    CHECK(pl::error_code_name(static_cast<ErrorCode>(-999)) == "UNKNOWN");

    CHECK(pl::fidelity_name(pl::FidelityLevel::V0) == "unverified");
    CHECK(pl::fidelity_name(pl::FidelityLevel::V1) == "V1");
    CHECK(pl::fidelity_name(pl::FidelityLevel::V2) == "V2");
    CHECK(pl::fidelity_name(pl::FidelityLevel::V3) == "V3");
    CHECK(pl::fidelity_name(pl::FidelityLevel::V4) == "V4");
    CHECK(pl::fidelity_name(pl::FidelityLevel::V5) == "V5");
    CHECK(pl::fidelity_name(static_cast<pl::FidelityLevel>(99)) == "unverified");

    const pl::ConnectionState all_states[] = {
        pl::ConnectionState::Disconnected, pl::ConnectionState::Connecting,
        pl::ConnectionState::Probing, pl::ConnectionState::Connected,
        pl::ConnectionState::ConnectedUnverified, pl::ConnectionState::Reconnecting,
        pl::ConnectionState::Closing, pl::ConnectionState::Faulted
    };
    for (auto s : all_states) {
        CHECK(!pl::connection_state_name(s).empty());
    }
    CHECK(pl::connection_state_name(static_cast<pl::ConnectionState>(99)) == "UNKNOWN");

    const pl::DiagLevel all_levels[] = {
        pl::DiagLevel::Trace, pl::DiagLevel::Debug, pl::DiagLevel::Info,
        pl::DiagLevel::Warn, pl::DiagLevel::Error, pl::DiagLevel::Critical
    };
    for (auto l : all_levels) {
        CHECK(!pl::diag_level_name(l).empty());
    }
    CHECK(pl::diag_level_name(static_cast<pl::DiagLevel>(99)) == "INFO");

    CHECK(pl::Deadline::after(std::chrono::milliseconds(0)).duration_ms == 1u);
    CHECK(pl::Deadline::after(std::chrono::milliseconds(999999)).duration_ms == pl::Deadline::kMaxMs);
    CHECK(pl::Deadline::from_ms(0).duration_ms == pl::Deadline::kDefaultMs);
    CHECK(pl::Deadline::from_ms(999999).duration_ms == pl::Deadline::kMaxMs);

    const std::string too_long(2049, 'a');
    const std::string bad_uris[] = {
        "", too_long, "a b", "a\x1f" "b", "a\x7f" "b",
        "a%", "a%1", "a%ZZ", "a%1G",
        "a%00", "a%0A", "a%7F",
        "a\xC2\x80", "a\xC2\x9F",
        "a\xE2\x80\xA8", "a\xE2\x80\xAE", "a\xE2\x81\xA6", "a\xE2\x81\xA9",
        "serial:../etc", "serial:/a/../b", "serial:/a/..", "serial:/a/..?q=1", "serial:/a/..#f"
    };
    for (const auto& u : bad_uris) {
        auto vr = pl::validate_uri_envelope(u);
        CHECK(!vr.has_value() && vr.error().code == ErrorCode::InvalidArg);
    }
    CHECK(pl::validate_uri_envelope("sim-tcp:192.0.2.10:9100?tag=a%20b").has_value());

    /* Verify capability_name() across every orthogonal capability interface */
    struct CapStub final : pl::IDevice, pl::IStream, pl::IDatagram, pl::IMessage,
                           pl::IWriteOnlySink, pl::IUsbEndpoint, pl::IGattAttribute,
                           pl::IRawFrame, pl::IManagement {
        pl::DeviceIdentity id;
        const pl::DeviceIdentity& identity() const noexcept override { return id; }
        pl::ConnectionState state() const noexcept override { return pl::ConnectionState::Disconnected; }
        std::vector<std::string> capabilities() const override { return {}; }
        pl::VoidResult open(pl::Deadline, std::stop_token) override { return {}; }
        pl::VoidResult close() override { return {}; }
        pl::VoidResult reset(pl::Deadline) override { return {}; }
        pl::ICapability* query_capability(std::string_view) noexcept override { return nullptr; }
        pl::Result<size_t> write(std::span<const std::byte>, pl::Deadline, std::stop_token) override { return 0; }
        pl::Result<size_t> read(std::span<std::byte>, pl::Deadline, std::stop_token) override { return 0; }
        pl::VoidResult drain(pl::Deadline, std::stop_token) override { return {}; }
        pl::VoidResult flush() override { return {}; }
        pl::Result<size_t> available_bytes() const override { return 0; }
        pl::Result<size_t> send_to(std::span<const std::byte>, std::string_view, pl::Deadline, std::stop_token) override { return 0; }
        pl::Result<std::pair<size_t, std::string>> recv_from(std::span<std::byte>, pl::Deadline, std::stop_token) override {
            return std::pair<size_t, std::string>{0, ""};
        }
        size_t max_datagram_size() const noexcept override { return 0; }
        pl::Result<pl::MessageResponse> transact(const pl::MessageRequest&, pl::Deadline, std::stop_token) override {
            return pl::MessageResponse{};
        }
        pl::Result<size_t> write_sink(std::span<const std::byte>, pl::Deadline, std::stop_token) override { return 0; }
        pl::VoidResult drain_sink(pl::Deadline, std::stop_token) override { return {}; }
        pl::Result<pl::JsonValue> descriptors() const override { return pl::JsonValue::object(); }
        pl::VoidResult claim_interface(uint8_t, uint8_t) override { return {}; }
        pl::VoidResult release_interface(uint8_t) override { return {}; }
        pl::Result<size_t> control_transfer(const pl::UsbControlSetup&, std::span<std::byte>, pl::Deadline, std::stop_token) override { return 0; }
        pl::Result<size_t> bulk_transfer(uint8_t, std::span<std::byte>, pl::Deadline, std::stop_token) override { return 0; }
        pl::Result<size_t> interrupt_transfer(uint8_t, std::span<std::byte>, pl::Deadline, std::stop_token) override { return 0; }
        pl::VoidResult clear_halt(uint8_t) override { return {}; }
        pl::Result<pl::JsonValue> discover_services(pl::Deadline) override { return pl::JsonValue::array(); }
        pl::Result<std::vector<std::byte>> read_char(std::string_view, std::string_view, pl::Deadline) override {
            return std::vector<std::byte>{};
        }
        pl::VoidResult write_char(std::string_view, std::string_view, std::span<const std::byte>, bool, pl::Deadline) override { return {}; }
        pl::Result<pl::GattNotification> poll_notification(pl::Deadline, std::stop_token) override { return pl::GattNotification{}; }
        pl::Result<pl::GattSecurityState> security_state() const override { return pl::GattSecurityState{}; }
        pl::VoidResult replace_bond(pl::Deadline) override { return {}; }
        uint16_t gatt_mtu() const noexcept override { return 23; }
        pl::VoidResult send_frame(std::span<const std::byte>, uint16_t, pl::Deadline) override { return {}; }
        pl::Result<std::pair<std::vector<std::byte>, uint16_t>> recv_frame(pl::Deadline, std::stop_token) override {
            return std::pair<std::vector<std::byte>, uint16_t>{{}, uint16_t{0}};
        }
        uint32_t frame_mtu() const noexcept override { return 1500; }
        pl::Result<pl::JsonValue> query(std::string_view, const pl::JsonValue&, pl::Deadline) override { return pl::JsonValue::object(); }
    } stub;
    CHECK(static_cast<pl::IDevice&>(stub).capability_name() == pl::cap::kDevice);
    CHECK(static_cast<pl::IStream&>(stub).capability_name() == pl::cap::kStream);
    CHECK(static_cast<pl::IDatagram&>(stub).capability_name() == pl::cap::kDatagram);
    CHECK(static_cast<pl::IMessage&>(stub).capability_name() == pl::cap::kMessage);
    CHECK(static_cast<pl::IWriteOnlySink&>(stub).capability_name() == pl::cap::kWriteOnlySink);
    CHECK(static_cast<pl::IUsbEndpoint&>(stub).capability_name() == pl::cap::kUsbEndpoint);
    CHECK(static_cast<pl::IGattAttribute&>(stub).capability_name() == pl::cap::kGattAttribute);
    CHECK(static_cast<pl::IRawFrame&>(stub).capability_name() == pl::cap::kRawFrame);
    CHECK(static_cast<pl::IManagement&>(stub).capability_name() == pl::cap::kManagement);
}

void test_diagnostics_bus_edge_and_redaction_paths() {
    pl::DiagnosticsBus def_bus(0);
    CHECK(!def_bus.payload_logging());
    def_bus.set_payload_logging(true);
    CHECK(def_bus.payload_logging());

    pl::DiagnosticsBus bus(3);
    bus.set_min_level(pl::DiagLevel::Warn);
    CHECK(bus.min_level() == pl::DiagLevel::Warn);

    std::vector<pl::DiagnosticEvent> seen;
    uint64_t sink_id = bus.add_sink([&](const pl::DiagnosticEvent& ev) { seen.push_back(ev); });

    bus.emit(pl::DiagLevel::Trace, "t", "op", "drop");
    bus.emit(pl::DiagLevel::Debug, "t", "op", "drop");
    bus.emit(pl::DiagLevel::Info, "t", "op", "drop");
    CHECK(seen.empty());

    bus.emit(pl::DiagLevel::Warn, "s1", "op1", "password=secret123 psk=pskval");
    bus.emit(pl::DiagLevel::Error, "s2", "op2", "token=tok123");
    bus.emit(pl::DiagLevel::Critical, "s3", "op3", "community=priv");
    bus.emit(pl::DiagLevel::Warn, "s4", "op4", "Authorization: Bearer abcdef\r\n");
    bus.emit(pl::DiagLevel::Error, "s5", "op5", "PASS myftppass");

    CHECK(seen.size() == 5);
    CHECK(bus.dropped_count() >= 2);
    auto snap = bus.snapshot(2);
    CHECK(snap.size() == 2);
    auto j = snap[0].to_json();
    CHECK(j.contains("seq") && j.contains("message"));

    bus.remove_sink(sink_id);
    bus.emit(pl::DiagLevel::Error, "s6", "op6", "after remove");
    CHECK(seen.size() == 5);

    auto polled = bus.poll(2);
    CHECK(polled.size() == 2);
    CHECK(polled[0].message.find("[REDACTED]") != std::string::npos);
    bus.clear();
    CHECK(bus.poll(10).empty());

    std::string many, many_redacted;
    for (int i = 0; i < 20000; ++i) {
        const std::string n = std::to_string(i);
        many += n + " token=" + std::string(static_cast<size_t>(i % 30), 'x') + "\n{\"psk\": \"y" + n + "\"}\n";
        many_redacted += n + " token=[REDACTED]\n{\"psk\": \"[REDACTED]\"}\n";
    }
    CHECK(pl::DiagnosticsBus::redact_sensitive(many) == many_redacted);

    std::string kv = pl::DiagnosticsBus::redact_sensitive(
        "passphrase=abc password=def psk=ghi PASS jkl secret=mno token=pqr community=stu Authorization: Basic xyz\r\nnext");
    CHECK(kv.find("abc") == std::string::npos && kv.find("def") == std::string::npos &&
          kv.find("ghi") == std::string::npos && kv.find("jkl") == std::string::npos &&
          kv.find("mno") == std::string::npos && kv.find("pqr") == std::string::npos &&
          kv.find("stu") == std::string::npos && kv.find("xyz") == std::string::npos);

    std::string js = pl::DiagnosticsBus::redact_sensitive(
        R"({"passphrase":"a\"b","password":"pw","psk":"pk","secret":"sc","token":"tk","authorization":"au","community":"cm","token" x,"token":123})");
    CHECK(js.find("a\\\"b") == std::string::npos && js.find("\"pw\"") == std::string::npos &&
          js.find("\"pk\"") == std::string::npos && js.find("\"sc\"") == std::string::npos &&
          js.find("\"tk\"") == std::string::npos && js.find("\"au\"") == std::string::npos &&
          js.find("\"cm\"") == std::string::npos);
}

void test_c_api_comprehensive_and_error_paths() {
    CHECK(pl_abi_version() == PL_C_ABI_VERSION);
    CHECK(std::strcmp(pl_sdk_version(), "0.16.0") == 0);
    CHECK(std::strcmp(pl_status_name(PL_OK), "OK") == 0);
    CHECK(std::strcmp(pl_status_name(PL_ERR_IO), "IO") == 0);
    CHECK(std::strcmp(pl_status_name(-999), "UNKNOWN") == 0);

    CHECK(pl_context_create(nullptr) == PL_ERR_INVALID_ARG);
    pl_context_destroy(nullptr);
    pl_device_close(nullptr);
    pl_session_destroy(nullptr);

    pl_context_t ctx = nullptr;
    CHECK(pl_context_create(&ctx) == PL_OK && ctx != nullptr);

    /* pl_register_provider & pl_last_error_json */
    CHECK(pl_register_provider(nullptr, nullptr) == PL_ERR_INVALID_ARG);
    CHECK(pl_register_provider(ctx, nullptr) == PL_ERR_INVALID_ARG);
    PlProviderDescriptorV1 bad_desc{};
    bad_desc.abi_version = 999u;
    CHECK(pl_register_provider(ctx, &bad_desc) != PL_OK);
    pl_last_error_json(nullptr, nullptr, nullptr);
    size_t elen = 0;
    pl_last_error_json(ctx, nullptr, &elen);
    CHECK(elen > 10);
    std::string ebuf(elen, '\0');
    pl_last_error_json(ctx, ebuf.data(), &elen);
    CHECK(ebuf.find("code_name") != std::string::npos);

    /* pl_load_plugin */
    CHECK(pl_load_plugin(nullptr, "x") == PL_ERR_INVALID_ARG);
    CHECK(pl_load_plugin(ctx, nullptr) == PL_ERR_INVALID_ARG);
    CHECK(pl_load_plugin(ctx, "/nonexistent/pl_missing_plugin.so") != PL_OK);

    /* pl_list_providers_json */
    CHECK(pl_list_providers_json(nullptr, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    size_t len = 0;
    CHECK(pl_list_providers_json(ctx, nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL && len > 2);
    std::string jbuf(len, '\0');
    CHECK(pl_list_providers_json(ctx, jbuf.data(), &len) == PL_OK);

    /* pl_load_profile_file & pl_load_profile_json */
    CHECK(pl_load_profile_file(nullptr, "x", nullptr, 0) == PL_ERR_INVALID_ARG);
    CHECK(pl_load_profile_file(ctx, "/nonexistent/profile.json", nullptr, 0) == PL_ERR_NOT_FOUND);
    char pid[64]{};
    std::string ref_prof = std::string(PL_SOURCE_DIR) + "/profiles/reference-label-printer.json";
    CHECK(pl_load_profile_file(ctx, ref_prof.c_str(), pid, sizeof(pid)) == PL_OK);
    CHECK(std::strcmp(pid, "pl-ref-lp1") == 0);

    CHECK(pl_load_profile_json(nullptr, "{}", nullptr, 0) == PL_ERR_INVALID_ARG);
    CHECK(pl_load_profile_json(ctx, "{bad", nullptr, 0) != PL_OK);
    CHECK(pl_load_profile_json(ctx, "{}", nullptr, 0) == PL_ERR_SCHEMA_INVALID);
    pid[0] = '\0';
    CHECK(pl_load_profile_json(ctx, R"({"profile_id":"capi-min","name":"CAPI Min"})", pid, sizeof(pid)) == PL_OK);
    CHECK(std::strcmp(pid, "capi-min") == 0);

    /* pl_discover_json */
    CHECK(pl_discover_json(nullptr, nullptr, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    len = 0;
    CHECK(pl_discover_json(ctx, nullptr, nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL && len > 2);
    jbuf.assign(len, '\0');
    CHECK(pl_discover_json(ctx, "", jbuf.data(), &len) == PL_OK);
    len = 0;
    CHECK(pl_discover_json(ctx, R"({"transport_kind":"ethernet"})", nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL);
    jbuf.assign(len, '\0');
    CHECK(pl_discover_json(ctx, R"({"transport_kind":"ethernet"})", jbuf.data(), &len) == PL_OK);
    len = 0;
    CHECK(pl_discover_json(ctx, "{not-json", nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL);

    /* pl_connect_uri, device info/caps, stream/sink */
    pl_device_t dev = nullptr;
    CHECK(pl_connect_uri(nullptr, "sim-tcp:192.0.2.10:9100", 500, &dev) == PL_ERR_INVALID_ARG);
    CHECK(pl_connect_uri(ctx, "unknown-scheme://foo", 500, &dev) != PL_OK);
    CHECK(pl_connect_uri(ctx, "sim-tcp:192.0.2.10:9100", 500, &dev) == PL_OK && dev != nullptr);

    CHECK(pl_device_info_json(nullptr, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    len = 0;
    CHECK(pl_device_info_json(dev, nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL);
    jbuf.assign(len, '\0');
    CHECK(pl_device_info_json(dev, jbuf.data(), &len) == PL_OK);

    CHECK(pl_device_capabilities_json(nullptr, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    len = 0;
    CHECK(pl_device_capabilities_json(dev, nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL);
    jbuf.assign(len, '\0');
    CHECK(pl_device_capabilities_json(dev, jbuf.data(), &len) == PL_OK);

    size_t n = 0;
    const uint8_t cmd[] = "@ID?\r\n";
    uint8_t rx[128]{};
    CHECK(pl_stream_write(nullptr, cmd, sizeof(cmd) - 1, &n, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_stream_write(dev, nullptr, 4, &n, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_stream_write(dev, cmd, sizeof(cmd) - 1, &n, 500) == PL_OK && n == sizeof(cmd) - 1);
    CHECK(pl_stream_read(nullptr, rx, sizeof(rx), &n, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_stream_read(dev, nullptr, 4, &n, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_stream_read(dev, rx, sizeof(rx), &n, 500) == PL_OK && n > 0);
    CHECK(pl_sink_write(dev, cmd, sizeof(cmd) - 1, &n, 500) == PL_ERR_UNSUPPORTED);

    /* BLE provisioning unsupported on TCP */
    CHECK(pl_ble_prov_get_status_json(nullptr, nullptr, nullptr, 200) == PL_ERR_INVALID_ARG);
    CHECK(pl_ble_prov_get_status_json(dev, nullptr, &len, 200) == PL_ERR_UNSUPPORTED);
    CHECK(pl_ble_prov_scan_json(nullptr, nullptr, nullptr, 200) == PL_ERR_INVALID_ARG);
    CHECK(pl_ble_prov_scan_json(dev, nullptr, &len, 200) == PL_ERR_UNSUPPORTED);
    CHECK(pl_ble_prov_set_config(nullptr, "s", "p", 3, 200) == PL_ERR_INVALID_ARG);
    CHECK(pl_ble_prov_set_config(dev, "s", "p", 3, 200) == PL_ERR_UNSUPPORTED);
    CHECK(pl_ble_prov_forget_config(nullptr, 200) == PL_ERR_INVALID_ARG);
    CHECK(pl_ble_prov_forget_config(dev, 200) == PL_ERR_UNSUPPORTED);

    /* Session API */
    pl_session_t sess = nullptr;
    CHECK(pl_session_create(nullptr, dev, "pl-ref-lp1", &sess) == PL_ERR_INVALID_ARG);
    CHECK(pl_session_create(ctx, dev, "no-such-profile", &sess) == PL_ERR_NOT_FOUND);
    CHECK(pl_session_create(ctx, dev, nullptr, &sess) == PL_OK && sess != nullptr);
    pl_session_destroy(sess);
    CHECK(pl_session_create(ctx, dev, "pl-ref-lp1", &sess) == PL_OK && sess != nullptr);

    size_t rlen = 16;
    CHECK(pl_session_command(nullptr, "@ID?", true, nullptr, &rlen, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_session_command(sess, "@ID?", true, nullptr, &rlen, 500) == PL_ERR_INVALID_ARG);
    char rbuf[256]{};
    rlen = sizeof(rbuf);
    CHECK(pl_session_command(sess, "@ID?\r\n", true, rbuf, &rlen, 500) == PL_ERR_SECURITY);
    rlen = 2;
    CHECK(pl_session_command(sess, "@ID?", true, rbuf, &rlen, 500) == PL_ERR_BUFFER_TOO_SMALL && rlen > 2);
    rlen = sizeof(rbuf);
    CHECK(pl_session_command(sess, "@ID?", true, rbuf, &rlen, 500) == PL_OK && rlen > 0);

    uint8_t dl[64]{};
    CHECK(pl_session_download(nullptr, dl, sizeof(dl), 0, 0, 250) == PL_ERR_INVALID_ARG);
    CHECK(pl_session_download(sess, nullptr, 16, 0, 0, 250) == PL_ERR_INVALID_ARG);
    CHECK(pl_session_download(sess, dl, sizeof(dl), 0, 0, 200) == PL_OK);

    CHECK(pl_session_poll_unsolicited(nullptr, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    len = 0;
    CHECK(pl_session_poll_unsolicited(sess, nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL);
    jbuf.assign(len, '\0');
    CHECK(pl_session_poll_unsolicited(sess, jbuf.data(), &len) == PL_OK);

    CHECK(pl_session_check_liveness(nullptr, 200) == PL_ERR_INVALID_ARG);
    CHECK(pl_session_check_liveness(sess, 500) == PL_OK);
    pl_session_destroy(sess);
    pl_device_close(dev);

    /* Parallel write-only sink */
    pl_device_t pdev = nullptr;
    CHECK(pl_connect_uri(ctx, "sim-parallel:LPT1", 500, &pdev) == PL_OK && pdev != nullptr);
    CHECK(pl_sink_write(nullptr, cmd, 2, &n, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_sink_write(pdev, nullptr, 2, &n, 500) == PL_ERR_INVALID_ARG);
    CHECK(pl_sink_write(pdev, cmd, sizeof(cmd) - 1, &n, 500) == PL_OK && n == sizeof(cmd) - 1);
    CHECK(pl_stream_write(pdev, cmd, 2, &n, 500) == PL_ERR_UNSUPPORTED);
    CHECK(pl_stream_read(pdev, rx, 2, &n, 500) == PL_ERR_UNSUPPORTED);
    pl_device_close(pdev);

    /* pl_connect_with_policy */
    CHECK(pl_connect_with_policy(nullptr, "sim-tcp:192.0.2.10:9100", "pl-ref-lp1", 500, &dev, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    CHECK(pl_connect_with_policy(ctx, "bad://", "pl-ref-lp1", 500, &dev, nullptr, nullptr) != PL_OK);
    CHECK(pl_connect_with_policy(ctx, "sim-tcp:192.0.2.10:9100", "missing-prof", 500, &dev, nullptr, nullptr) == PL_ERR_NOT_FOUND);
    size_t rep_len = 0;
    CHECK(pl_connect_with_policy(ctx, "sim-serial:ref-lp1@115200,8N1,none", "pl-ref-lp1", 1000, &dev, nullptr, &rep_len) == PL_OK && dev != nullptr);
    pl_device_close(dev);
    CHECK(rep_len > 10);
    std::string rep_buf(rep_len, '\0');
    CHECK(pl_connect_with_policy(ctx, "sim-parallel:LPT1", "pl-ref-lp1", 1000, &dev, rep_buf.data(), &rep_len) == PL_OK && dev != nullptr);
    pl_device_close(dev);
    rep_len = 0;
    CHECK(pl_connect_with_policy(ctx, "tcp:127.0.0.1:1", "pl-ref-lp1", 100, &dev, nullptr, &rep_len) == PL_ERR_IO);

    /* BLE provisioning over simulated BLE device */
    pl_device_t bdev = nullptr;
    CHECK(pl_connect_uri(ctx, "ble:02:50:4C:00:00:01", 500, &bdev) == PL_OK && bdev != nullptr);
    len = 0;
    CHECK(pl_ble_prov_get_status_json(bdev, nullptr, &len, 500) == PL_ERR_BUFFER_TOO_SMALL && len > 2);
    jbuf.assign(len, '\0');
    CHECK(pl_ble_prov_get_status_json(bdev, jbuf.data(), &len, 500) == PL_OK);
    len = 0;
    CHECK(pl_ble_prov_scan_json(bdev, nullptr, &len, 500) == PL_ERR_BUFFER_TOO_SMALL && len > 2);
    jbuf.assign(len, '\0');
    CHECK(pl_ble_prov_scan_json(bdev, jbuf.data(), &len, 500) == PL_OK);
    CHECK(pl_ble_prov_set_config(bdev, "LabNet", "LabPass123", 3, 500) == PL_OK);
    CHECK(pl_ble_prov_forget_config(bdev, 500) == PL_OK);
    pl_device_close(bdev);

    /* pl_diag_poll_json */
    CHECK(pl_diag_poll_json(nullptr, 10, nullptr, nullptr) == PL_ERR_INVALID_ARG);
    len = 0;
    CHECK(pl_diag_poll_json(ctx, 16, nullptr, &len) == PL_ERR_BUFFER_TOO_SMALL);
    jbuf.assign(len, '\0');
    CHECK(pl_diag_poll_json(ctx, 16, jbuf.data(), &len) == PL_OK);

    pl_context_destroy(ctx);
}

void test_json_parser_and_schema_error_paths() {
    /* dump() formatting for all types including non-finite double & control escapes */
    pl::JsonValue root = pl::JsonValue::object();
    root["n"] = nullptr;
    root["b"] = false;
    root["t"] = true;
    root["i"] = static_cast<int64_t>(-42);
    root["d"] = 1.25;
    root["nan"] = std::numeric_limits<double>::quiet_NaN();
    root["inf"] = std::numeric_limits<double>::infinity();
    root["s"] = std::string("\"\\\b\f\n\r\t\x01");
    pl::JsonValue a = pl::JsonValue::array();
    a.push_back(1);
    root["a"] = a;
    std::string pretty = root.dump(2);
    CHECK(pretty.find("\"nan\": null") != std::string::npos);
    CHECK(pretty.find("\\u0001") != std::string::npos);
    std::string compact = root.dump(-1);
    CHECK(compact.find('\n') == std::string::npos);

    /* ObjectBox copy/assign/self-assign/non-object accessors */
    pl::JsonValue o1 = pl::JsonValue::object();
    o1["k"] = "v";
    pl::JsonValue o2 = pl::JsonValue::object();
    o2 = o1;
    CHECK(o1 == o2);
    pl::JsonValue non_obj(42);
    CHECK(!non_obj.contains("k"));
    CHECK(non_obj.find("k") == nullptr);
    CHECK(non_obj.as_object().empty());
    non_obj["x"] = 7;
    CHECK(non_obj.is_object() && non_obj["x"].as_int() == 7);

    /* Valid escapes, UTF-8 BMP + surrogate pair, float/exponent, int64 overflow fallback */
    auto u = pl::parse_json(R"(["\"\\\/\b\f\n\r\t","\u0041\u00E9\u20AC\uD83D\uDE00",0,-42,1.5e-2,1E+2,99999999999999999999999,{},[]])");
    CHECK(u.has_value() && u->as_array().size() == 9);

    /* Parse limits & malformed inputs */
    CHECK(pl::parse_json("123456", pl::JsonLimits{8, 4, 16}).error().code == pl::ErrorCode::ResourceLimit);
    CHECK(pl::parse_json("[1,2,3,4,5]", pl::JsonLimits{8, 64, 3}).error().code == pl::ErrorCode::ResourceLimit);
    const char* bad_json[] = {
        "", "   ", "123 x", "@", "tru", "fal", "nul",
        "\"a\x01" "b\"", "\"\\", "\"\\q\"", "\"\\u12\"", "\"\\u12GG\"",
        "\"\\uD83D\"", "\"\\uD83D\\u0041\"", "\"\\uDC00\"", "\"unterminated",
        "-", "-a", "0.a", "1e", "1e+a", "1e500",
        "[", "[1", "[1 2]",
        "{1:2}", "{\"a\" 1}", "{\"a\":1", "{\"a\":1 \"b\":2}"
    };
    for (const char* bj : bad_json) {
        auto r = pl::parse_json(bj);
        CHECK(!r.has_value());
    }

    /* Schema validation keywords & error paths */
    CHECK(pl::validate_json_schema(pl::JsonValue(true), pl::JsonValue(1)).valid);
    CHECK(!pl::validate_json_schema(pl::JsonValue(false), pl::JsonValue(1)).valid);
    CHECK(!pl::validate_json_schema(pl::JsonValue::object(), pl::JsonValue(1), 0).valid ||
          pl::validate_json_schema(pl::JsonValue::object(), pl::JsonValue(1), 0).summary() == "OK");

    auto depth_schema = pl::parse_json(R"({"properties":{"a":{"properties":{"b":{"type":"string"}}}}})");
    auto depth_inst = pl::parse_json(R"({"a":{"b":"hi"}})");
    CHECK(depth_schema && depth_inst);
    CHECK(!pl::validate_json_schema(*depth_schema, *depth_inst, 1).valid);

    auto ref_ok = pl::parse_json(R"({"$defs":{"s":{"type":"string"}},"$ref":"#/$defs/s"})");
    CHECK(ref_ok && pl::validate_json_schema(*ref_ok, pl::JsonValue("ok")).valid);
    auto ref_bad1 = pl::parse_json(R"({"$ref":"#/missing"})");
    auto ref_bad2 = pl::parse_json(R"({"$ref":"http://example.invalid/s"})");
    auto ref_bad3 = pl::parse_json(R"({"x":1,"$ref":"#/x/y"})");
    CHECK(ref_bad1 && !pl::validate_json_schema(*ref_bad1, pl::JsonValue(1)).valid);
    CHECK(ref_bad2 && !pl::validate_json_schema(*ref_bad2, pl::JsonValue(1)).valid);
    CHECK(ref_bad3 && !pl::validate_json_schema(*ref_bad3, pl::JsonValue(1)).valid);

    auto types_schema = pl::parse_json(R"({"type":["null","boolean","integer","number","string","array","object"]})");
    CHECK(types_schema && pl::validate_json_schema(*types_schema, pl::JsonValue(nullptr)).valid);
    CHECK(types_schema && pl::validate_json_schema(*types_schema, pl::JsonValue(3.0)).valid);
    auto int_schema = pl::parse_json(R"({"type":"integer"})");
    CHECK(int_schema && !pl::validate_json_schema(*int_schema, pl::JsonValue(3.5)).valid);
    CHECK(int_schema && !pl::validate_json_schema(*int_schema, pl::JsonValue("nope")).valid);

    auto full_schema = pl::parse_json(R"({
        "type":"object",
        "required":["c"],
        "additionalProperties":false,
        "properties":{
            "c":{"const":"yes"},
            "e":{"enum":["a","b"]},
            "n":{"type":"number","minimum":1,"maximum":10},
            "s":{"type":"string","minLength":2,"maxLength":4,"pattern":"^[a-z]+$"},
            "p":{"type":"string","pattern":"[invalid"},
            "arr":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"integer"}},
            "ao":{"allOf":[{"type":"integer"},{"minimum":5}]},
            "any":{"anyOf":[{"type":"string"},{"type":"boolean"}]},
            "one":{"oneOf":[{"minimum":1},{"minimum":2}]}
        }
    })");
    auto bad_inst = pl::parse_json(R"({
        "extra":1,
        "e":"z",
        "n":0,
        "s":"1",
        "p":"abc",
        "arr":[],
        "ao":2,
        "any":5,
        "one":5
    })");
    CHECK(full_schema && bad_inst);
    auto vr = pl::validate_json_schema(*full_schema, *bad_inst);
    CHECK(!vr.valid && vr.errors.size() >= 6);
    CHECK(!vr.summary().empty());
    auto vr_s = pl::validate_json_schema(*pl::parse_json(R"({"maxLength":2,"pattern":"^[a-z]+$"})"), pl::JsonValue("abcd"));
    CHECK(!vr_s.valid);
    auto vr_a = pl::validate_json_schema(*pl::parse_json(R"({"maxItems":1})"), *pl::parse_json("[1,2]"));
    CHECK(!vr_a.valid);
    auto vr_n = pl::validate_json_schema(*pl::parse_json(R"({"maximum":2})"), pl::JsonValue(9));
    CHECK(!vr_n.valid);
    auto vr_c = pl::validate_json_schema(*pl::parse_json(R"({"const":"x"})"), pl::JsonValue("y"));
    CHECK(!vr_c.valid);
    auto vr_one0 = pl::validate_json_schema(*pl::parse_json(R"({"oneOf":[{"const":1},{"const":2}]})"), pl::JsonValue(3));
    CHECK(!vr_one0.valid);
}

void test_simulator_fault_and_script_error_paths() {
    pl::DeterministicRng rng(42);
    CHECK(rng.next_u32_bound(0) == 0u);
    CHECK(rng.next_u32_bound(1) == 0u);
    CHECK(rng.next_u32_bound(10) < 10u);
    CHECK(!rng.chance_ppm(0u));
    CHECK(rng.chance_ppm(1000000u));
    (void)rng.chance_ppm(500000u);
    auto rsnap = rng.snapshot();
    rng.restore(pl::JsonValue(7)); /* non-object ignored */
    rng.restore(rsnap);

    CHECK(!pl::FaultRule::from_json(pl::JsonValue(1)).has_value());
    pl::FaultRule fr;
    fr.target_device = "dev1";
    fr.target_transport = "serial";
    fr.kind = pl::FaultKind::Timeout;
    fr.probability_ppm = 1000000u;
    fr.delay_ms = 5;
    fr.limit_bytes = 64;
    fr.max_activations = 1;
    fr.start_time_ns = 10;
    fr.end_time_ns = 100;
    fr.enabled = true;
    auto fr_j = fr.to_json();
    auto fr_rt = pl::FaultRule::from_json(fr_j);
    CHECK(fr_rt.has_value() && fr_rt->target_device == "dev1" && fr_rt->max_activations == 1);
    auto fr_def = pl::FaultRule::from_json(pl::JsonValue::object());
    CHECK(fr_def.has_value() && fr_def->target_device == "*" && fr_def->target_transport == "*");

    pl::FaultInjector inj(7);
    inj.reseed(8);
    pl::FaultRule dis = fr;
    dis.rule_id = "disabled";
    dis.enabled = false;
    inj.add_rule(dis);
    inj.add_rule(fr); /* auto rule_id */
    CHECK(inj.rules().size() == 2);

    pl::FaultRule matched;
    CHECK(!inj.check_and_fire(pl::FaultKind::UsbStall, "dev1", "serial", 50));
    CHECK(!inj.check_and_fire(pl::FaultKind::Timeout, "dev2", "serial", 50));
    CHECK(!inj.check_and_fire(pl::FaultKind::Timeout, "dev1", "tcp", 50));
    CHECK(!inj.check_and_fire(pl::FaultKind::Timeout, "dev1", "serial", 5));
    CHECK(!inj.check_and_fire(pl::FaultKind::Timeout, "dev1", "serial", 200));
    CHECK(inj.check_and_fire(pl::FaultKind::Timeout, "dev1", "serial", 50, &matched, "hit"));
    CHECK(!inj.check_and_fire(pl::FaultKind::Timeout, "dev1", "serial", 50)); /* max_activations hit */
    auto acts = inj.activations();
    CHECK(acts.size() == 1 && !acts[0].to_json().dump().empty());
    inj.clear_activations();
    CHECK(inj.activations().empty());

    auto fsnap = inj.snapshot();
    inj.restore(pl::JsonValue(0));
    inj.restore(fsnap);
    CHECK(inj.remove_rule("disabled"));
    CHECK(!inj.remove_rule("nonexistent"));
    inj.clear_rules();
    CHECK(inj.rules().empty());

    /* SimulationEngine modes & snapshot/restore */
    pl::SimulationEngine eng(123);
    int ran = 0;
    eng.schedule_at(-5, 1, "past", [&]() { ++ran; });
    eng.schedule_after(-10, 2, "neg", [&]() { ++ran; });
    eng.schedule_after(1000, 3, "later", [&]() { ++ran; });
    CHECK(eng.pending_events() == 3);
    eng.set_time_mode(pl::SimTimeMode::Real, 0.0);
    CHECK(eng.advance_by_ns(-1) == 2);
    eng.set_time_mode(pl::SimTimeMode::Accelerated, 10000.0);
    CHECK(eng.advance_by_ns(2000) == 1);
    eng.schedule_after(50, 1, "idle1", [&]() { ++ran; });
    CHECK(eng.run_until_idle(1) == 1 && ran == 4);
    auto esnap = eng.snapshot();
    CHECK(!eng.restore(pl::JsonValue(3)).has_value());
    CHECK(eng.restore(esnap).has_value());
    eng.reset(456);
    CHECK(eng.pending_events() == 0);

    /* Sandbox script error & control paths */
    const char* forbidden[] = {"os.", "io.", "system(", "popen(", "exec(", "socket(", "http://", "file://", "require("};
    for (const char* bad : forbidden) {
        auto r = eng.eval_sandbox_script(std::string("return ") + bad, {});
        CHECK(!r.has_value() && r.error().code == pl::ErrorCode::Security);
    }
    std::string huge_script(256u * 1024u + 16u, '#');
    CHECK(eng.eval_sandbox_script(huge_script, {}).error().code == pl::ErrorCode::ResourceLimit);
    std::map<std::string, std::string> huge_env{{"k", std::string(256u * 1024u + 16u, 'x')}};
    CHECK(eng.eval_sandbox_script("return ok", huge_env).error().code == pl::ErrorCode::ResourceLimit);
    CHECK(eng.eval_sandbox_script("# c1\n# c2\n# c3\nreturn ok\n", {}, 2).error().code == pl::ErrorCode::ResourceLimit);
    auto ok_sc = eng.eval_sandbox_script("# comment\r\n\r\nset a=1\r\nset a=2\r\nif a==9 return nope\r\nif a==2 return val=${a}:${missing}\r\n", {});
    CHECK(ok_sc.has_value() && *ok_sc == "val=2:");
    auto empty_sc = eng.eval_sandbox_script("# only comments\n", {});
    CHECK(empty_sc.has_value() && empty_sc->empty());
}

void test_connection_policy_session_and_profile_error_paths() {
    struct MockConnOps final : pl::IConnectionOps {
        bool serial{true};
        bool bt{false};
        bool sink{false};
        int open_calls{0};
        int open_fail_before_ok{0};
        pl::ErrorCode open_err{pl::ErrorCode::Busy};
        bool probe_ok{false};
        std::string probe_reply{"PL-REF-LP1"};
        int probe_calls{0};
        int match_on_probe{999};
        int fail_reopen_at{-1};
        bool is_serial() const noexcept override { return serial; }
        bool is_bluetooth_serial() const noexcept override { return bt; }
        bool is_write_only_sink() const noexcept override { return sink; }
        pl::VoidResult try_open(const std::optional<pl::SerialSettings>&, pl::Deadline) override {
            ++open_calls;
            if (open_calls == fail_reopen_at) {
                return std::unexpected(pl::Error::make(pl::ErrorCode::Io, "reopen fail"));
            }
            if (open_calls <= open_fail_before_ok) {
                return std::unexpected(pl::Error::make(open_err, "open fail"));
            }
            return {};
        }
        void close_handle() override {}
        pl::Result<std::string> run_readonly_probe(std::string_view, uint32_t) override {
            ++probe_calls;
            if (!probe_ok && probe_calls != match_on_probe) {
                return std::unexpected(pl::Error::make(pl::ErrorCode::Timeout, "probe timeout"));
            }
            return probe_reply;
        }
        void sleep_ms(uint32_t) override {}
    };

    pl::ConnectionPolicy pol;
    pl::DeviceProfile prof;
    prof.profile_id = "p";
    prof.name = "P";
    prof.default_serial = pl::SerialSettings{9600, 8, 1, 'N', "none", false, false};
    prof.serial_sweep_candidates = {
        pl::SerialSettings{9600, 8, 1, 'N', "none", false, false},
        pl::SerialSettings{19200, 8, 1, 'N', "none", false, false},
        pl::SerialSettings{38400, 8, 1, 'N', "none", false, false}
    };
    pl::ConnectionPolicyConfig pcfg;
    pcfg.max_open_retries = 1;
    pcfg.initial_backoff_ms = 1;
    pcfg.max_backoff_ms = 2;

    /* Write-only sink retry, non-transient fail, cancelled */
    {
        MockConnOps ops;
        ops.sink = true;
        ops.open_fail_before_ok = 1;
        auto o = pol.execute(ops, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500));
        CHECK(o.connected && o.write_only && !o.to_json().dump().empty());
        MockConnOps ops2;
        ops2.sink = true;
        ops2.open_fail_before_ok = 5;
        ops2.open_err = pl::ErrorCode::PermissionDenied;
        CHECK(!pol.execute(ops2, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500)).connected);
        std::stop_source ss;
        ss.request_stop();
        CHECK(!pol.execute(ops2, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500), ss.get_token()).connected);
    }
    /* Primary retry, no-probe unverified, pattern variants, sweep match, fallback success/fail */
    {
        MockConnOps ops;
        ops.open_fail_before_ok = 1;
        ops.open_err = pl::ErrorCode::Timeout;
        auto o1 = pol.execute(ops, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500));
        CHECK(o1.connected && !o1.verified && o1.final_state == pl::ConnectionState::ConnectedUnverified);

        prof.session.probe_command = "@ID?";
        prof.session.probe_reply_pattern = "^PL.*LP1$|EXACT\\.OK|^PREFIX|SUFFIX$";
        MockConnOps ops2;
        ops2.match_on_probe = 2;
        ops2.probe_reply = "PL-REF-LP1";
        auto o2 = pol.execute(ops2, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500));
        CHECK(o2.connected && o2.verified);

        /* Sweep all fail + send-only fallback reopen success & failure */
        prof.session.probe_reply_pattern = std::string(260, 'a');
        MockConnOps ops3;
        ops3.probe_ok = true;
        auto o3 = pol.execute(ops3, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500));
        CHECK(o3.connected && !o3.verified);

        MockConnOps ops4;
        ops4.probe_ok = false;
        ops4.fail_reopen_at = 4;
        auto o4 = pol.execute(ops4, prof, std::nullopt, pcfg, pl::Deadline::from_ms(500));
        CHECK(!o4.connected && o4.final_state == pl::ConnectionState::Disconnected);
    }

    /* DeviceSession mock device error paths */
    struct MockDev final : pl::IDevice, pl::IStream, pl::IWriteOnlySink {
        bool has_stream{true};
        bool has_sink{false};
        int write_calls{0};
        int fail_write_at{-1};
        int zero_write_at{-1};
        int read_calls{0};
        pl::ErrorCode read_err{pl::ErrorCode::Timeout};
        bool read_replies{false};
        std::string reply_text{"ECHO\r\n!UNSOL\r\nREPLY\r\n"};
        pl::DeviceIdentity id;
        const pl::DeviceIdentity& identity() const noexcept override { return id; }
        pl::ConnectionState state() const noexcept override { return pl::ConnectionState::Connected; }
        std::vector<std::string> capabilities() const override { return {}; }
        pl::VoidResult open(pl::Deadline, std::stop_token) override { return {}; }
        pl::VoidResult close() override { return {}; }
        pl::VoidResult reset(pl::Deadline) override { return {}; }
        pl::ICapability* query_capability(std::string_view n) noexcept override {
            if (n == pl::cap::kStream && has_stream) return static_cast<pl::IStream*>(this);
            if (n == pl::cap::kWriteOnlySink && has_sink) return static_cast<pl::IWriteOnlySink*>(this);
            return nullptr;
        }
        pl::Result<size_t> write(std::span<const std::byte> d, pl::Deadline, std::stop_token) override {
            ++write_calls;
            if (write_calls == fail_write_at) return std::unexpected(pl::Error::make(pl::ErrorCode::Io, "io"));
            if (write_calls == zero_write_at) return 0;
            return write_calls == 1 && d.size() > 2 ? 2 : d.size();
        }
        pl::Result<size_t> read(std::span<std::byte> b, pl::Deadline, std::stop_token) override {
            ++read_calls;
            if (!read_replies) return std::unexpected(pl::Error::make(read_err, "read fail"));
            if (read_calls == 1) {
                size_t n = std::min(b.size(), reply_text.size());
                std::memcpy(b.data(), reply_text.data(), n);
                return n;
            }
            return std::unexpected(pl::Error::make(pl::ErrorCode::Timeout, "idle"));
        }
        pl::VoidResult drain(pl::Deadline, std::stop_token) override { return {}; }
        pl::VoidResult flush() override { return {}; }
        pl::Result<size_t> available_bytes() const override { return 0; }
        pl::Result<size_t> write_sink(std::span<const std::byte> d, pl::Deadline, std::stop_token) override {
            ++write_calls;
            if (write_calls == fail_write_at) return std::unexpected(pl::Error::make(pl::ErrorCode::Io, "sink io"));
            if (write_calls == zero_write_at) return 0;
            return write_calls == 1 && d.size() > 2 ? 2 : d.size();
        }
        pl::VoidResult drain_sink(pl::Deadline, std::stop_token) override { return {}; }
    };

    pl::DiagnosticsBus diag(64);
    pl::ProfileSessionConfig scfg;
    scfg.echo_enabled = true;
    scfg.unsolicited_prefix = "!";
    scfg.idle_gap_ms = 5;
    scfg.first_byte_timeout_ms = 20;
    scfg.reply_hard_cap_ms = 50;

    {
        MockDev d;
        d.has_stream = false;
        d.has_sink = false;
        pl::DeviceSession s(d, scfg, &diag);
        CHECK(s.send_command("BAD\n", true, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::Security);
        CHECK(s.send_command("OK", true, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::Unsupported);
        CHECK(s.send_command_with_binary("H", {}, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::Unsupported);
        CHECK(s.bulk_download("B", {}, {}, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::Unsupported);
        CHECK(s.poll_monitor(10).error().code == pl::ErrorCode::Unsupported);
    }
    {
        MockDev d;
        d.has_stream = false;
        d.has_sink = true;
        d.fail_write_at = 2;
        pl::DeviceSession s(d, scfg, &diag);
        CHECK(s.send_command("HELLO", false, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::DeliveryIndeterminate);
        d.write_calls = 0;
        d.fail_write_at = -1;
        d.zero_write_at = 2;
        CHECK(s.send_command("HELLO", false, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::DeliveryIndeterminate);
        d.write_calls = 0;
        d.zero_write_at = -1;
        pl::BulkDownloadOptions bo;
        bo.chunk_bytes = 64;
        bo.pace_ms = 1;
        std::vector<std::byte> payload(128, std::byte{0x41});
        CHECK(s.bulk_download("BEGIN", payload, bo, pl::Deadline::from_ms(500)).has_value());
    }
    {
        MockDev d;
        d.id.serial_number = "OLD";
        d.id.topology_key = "topo";
        d.fail_write_at = 2;
        pl::DeviceSession s(d, scfg, &diag);
        CHECK(s.send_command("ECHO", false, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::DeliveryIndeterminate);
        d.write_calls = 0;
        d.fail_write_at = -1;
        d.read_err = pl::ErrorCode::Disconnected;
        CHECK(s.send_command("ECHO", false, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::DeliveryIndeterminate);
        d.write_calls = 0;
        d.read_err = pl::ErrorCode::Cancelled;
        CHECK(s.send_command("ECHO", true, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::Cancelled);
        d.write_calls = 0;
        d.read_calls = 0;
        d.read_replies = true;
        int cb_hits = 0;
        s.set_unsolicited_callback([&](std::string_view) { ++cb_hits; });
        auto ok = s.send_command("ECHO", true, pl::Deadline::from_ms(200));
        CHECK(ok.has_value() && ok->echo_stripped && ok->reply == "REPLY" && cb_hits == 1);
        d.read_replies = false;
        d.read_err = pl::ErrorCode::Timeout;
        CHECK(s.check_liveness(pl::Deadline::from_ms(50)).error().code == pl::ErrorCode::Timeout);
        std::vector<std::byte> bin(4, std::byte{0x01});
        CHECK(s.send_command_with_binary("BIN\n", bin, pl::Deadline::from_ms(100)).error().code == pl::ErrorCode::Security);
        d.read_calls = 0;
        d.read_replies = true;
        CHECK(s.send_command_with_binary("BIN", bin, pl::Deadline::from_ms(200)).has_value());
        CHECK(s.poll_monitor(10).has_value());

        MockDev d2;
        s.rebind_device(d2);
        pl::BulkDownloadOptions bo;
        bo.chunk_bytes = 64;
        bo.expect_reboot = true;
        bo.reboot_wait_ms = 1;
        bo.on_reconnect = [](std::string_view, pl::Deadline) -> pl::Result<pl::DevicePtr> {
            auto nd = std::make_unique<MockDev>();
            nd->id.serial_number = "NEW";
            return pl::DevicePtr(std::move(nd));
        };
        auto dl = s.bulk_download("FW", bin, bo, pl::Deadline::from_ms(200));
        CHECK(dl.has_value() && dl->reconnected_after_reboot && dl->current_serial == "NEW");
    }

    /* ProfileStore & DeviceProfile error paths */
    CHECK(!pl::SerialSettings::from_json(pl::JsonValue(1)).has_value());
    CHECK(!pl::SerialSettings::from_json(*pl::parse_json(R"({"baud_rate":0})")).has_value());
    CHECK(!pl::SerialSettings::from_json(*pl::parse_json(R"({"data_bits":9})")).has_value());
    auto ss15 = pl::SerialSettings::from_json(*pl::parse_json(R"({"stop_bits":1.5,"rs485":true})"));
    CHECK(ss15.has_value() && ss15->stop_bits == 15 && ss15->format().find("1.5") != std::string::npos);
    for (const auto& [json, stop_bits] : std::vector<std::pair<std::string, int>>{
             {"1", 1}, {"1.0", 1}, {"1.5", 15}, {"15", 15}, {"2", 2}, {"2.0", 2}, {"0", 0}, {"3", 0}, {"3.0", 0}, {"257", 0}}) {
        const auto s = pl::SerialSettings::from_json(*pl::parse_json("{\"stop_bits\":" + json + "}"));
        CHECK(stop_bits == 0 ? !s.has_value() : s.has_value() && s->stop_bits == stop_bits);
    }
    {
        pl::DiagnosticsBus diag;
        pl::ProviderRegistry reg(diag);
        CHECK(reg.register_provider(pl::make_serial_provider_descriptor(pl::SimulationHub::create_default(4242))).has_value());
        for (const char* good : {"echo", "echo@9600", "echo@9600,7E2", "echo@9600,8n1.5,rtscts", "echo@9600,,none"}) {
            CHECK(reg.create_from_uri(std::string("sim-serial:") + good).has_value());
        }
        for (const char* bad : {"echo@fast", "echo@9600x", "echo@9600,8N3", "echo@9600,8N", "echo@9600,8N11", "echo@9600,9N1", "echo@9600,8X1", "echo@9600,8N1,some"}) {
            CHECK(!reg.create_from_uri(std::string("sim-serial:") + bad).has_value());
        }
        CHECK(!reg.create_device("serial", *pl::parse_json(R"({"port":"echo","virtual":true,"stop_bits":3})")).has_value());
        CHECK(!reg.create_device("serial", *pl::parse_json(R"({"port":"echo","virtual":true,"flow_control":"some"})")).has_value());
    }

    CHECK(!pl::DeviceProfile::from_json(pl::JsonValue(1)).has_value());
    CHECK(!pl::DeviceProfile::from_json(*pl::parse_json(R"({"profile_id":"x"})")).has_value());
    auto dp = pl::DeviceProfile::from_json(*pl::parse_json(R"({
        "profile_id":"ext1","name":"Ext1","category":"generic",
        "identification":{"usb_vid_pids":[{"vid":"0x1209","pid":"0x0001"}],"usb_classes":[7]},
        "http_mapping":{"enabled":true,"chunked_header":{"name":"X-C","value":"1"},"fixed_buffer_workaround":{"request_chunked_encoding":true}}
    })"));
    CHECK(dp.has_value() && dp->is_generic && dp->http_mapping.request_chunked && !dp->to_json().dump().empty());
    pl::DeviceIdentity mid;
    mid.usb_vid = 0x1209;
    mid.usb_pid = 0x0001;
    CHECK(dp->matches(mid));

    pl::ProfileStore ps;
    CHECK(!ps.load_schema_file("/nonexistent/schema.json").has_value());
    CHECK(ps.load_schema_file(std::string(PL_SOURCE_DIR) + "/schemas/device-profile.schema.json").has_value());
    CHECK(!ps.load_profile_file("/nonexistent/profile.json").has_value());
    CHECK(!ps.get("nope").has_value());
    ps.register_builtin_profiles();
    CHECK(ps.match_best(mid).has_value());
}

} // namespace

int main() {
    test_json_and_schema_bounds();
    test_external_profile_loading();
    test_os_free_connection_policy();
    test_session_traits_and_shared_state();
    test_available_bytes_over_real_tcp();
    test_simulator_determinism_and_faults();
    test_long_recordings();
    test_recorder_pcapng_btsnoop_and_redaction();
    test_conformance_kit_and_c_abi();
    test_audit_hardening_regressions();
    test_silent_peer_liveness_and_first_byte_timeout();
    test_pause_cut_by_hard_cap();
    test_capability_gating_and_fidelity_defaults();
    test_c_abi_close_device_before_session_no_uaf();
    test_security_matcher_and_script_memory_cap();
    test_error_capability_and_uri_error_paths();
    test_diagnostics_bus_edge_and_redaction_paths();
    test_c_api_comprehensive_and_error_paths();
    test_json_parser_and_schema_error_paths();
    test_simulator_fault_and_script_error_paths();
    test_connection_policy_session_and_profile_error_paths();

    if (g_fail > 0) {
        std::cerr << "Core serial/TCP test suite FAILED with " << g_fail << " error(s).\n";
        return 1;
    }
    std::cout << "Core serial/TCP test suite PASSED (JSON/Schema, Profiles, Policy, Session, V1/V2 Shared State, Determinism, Faults, Recorder, Conformance Kit, C ABI).\n";
    return 0;
}
