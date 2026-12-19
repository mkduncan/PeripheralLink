#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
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
#include "pl/reference_printer.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"
#include "pl/simulator.hpp"
#include "pl/tcp_server.hpp"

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
    pl::SessionMetadata meta{1, "sim-tcp:192.0.2.10:9100", "pl-ref-lp1", 42, "0.4.0"};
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
    CHECK(reg.create_from_uri("udp://192.0.2.1:19202?local_bind=192.0.2.2&bind_interface=wlan1").has_value());
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?").has_value());
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?bind_interface=").has_value());
    CHECK(!reg.create_from_uri("udp://192.0.2.1:19202?unknown_key=1").has_value());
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
    mock.version = "0.4.0";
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

} // namespace

int main() {
    test_json_and_schema_bounds();
    test_external_profile_loading();
    test_os_free_connection_policy();
    test_session_traits_and_shared_state();
    test_simulator_determinism_and_faults();
    test_recorder_pcapng_btsnoop_and_redaction();
    test_conformance_kit_and_c_abi();
    test_audit_hardening_regressions();
    test_silent_peer_liveness_and_first_byte_timeout();
    test_capability_gating_and_fidelity_defaults();
    test_c_abi_close_device_before_session_no_uaf();
    test_security_matcher_and_script_memory_cap();

    if (g_fail > 0) {
        std::cerr << "Core serial/TCP test suite FAILED with " << g_fail << " error(s).\n";
        return 1;
    }
    std::cout << "Core serial/TCP test suite PASSED (JSON/Schema, Profiles, Policy, Session, V1/V2 Shared State, Determinism, Faults, Recorder, Conformance Kit, C ABI).\n";
    return 0;
}
