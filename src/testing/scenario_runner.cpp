#include "pl/scenario_runner.hpp"

#include <chrono>
#include <cstring>

#include "pl/protocols.hpp"
#include "pl/session.hpp"
#include "pl/tcp_server.hpp"

namespace pl {

JsonValue InterfaceScenarioResult::to_json() const {
    JsonValue j = JsonValue::object();
    j["interface"] = interface_name;
    j["endpoint"] = uri_or_endpoint;
    j["fidelity"] = std::string(fidelity_name(fidelity));
    j["outcome"] = outcome == InterfaceOutcome::Pass ? "pass"
                 : (outcome == InterfaceOutcome::Fail ? "fail" : "skipped");
    j["duration_ms"] = static_cast<int64_t>(duration_ms);
    j["detail"] = detail;
    return j;
}

JsonValue MultiInterfaceScenarioReport::to_json() const {
    JsonValue j = JsonValue::object();
    j["scenario"] = scenario_name;
    j["seed"] = static_cast<int64_t>(seed);
    j["passed"] = static_cast<int64_t>(passed);
    j["failed"] = static_cast<int64_t>(failed);
    j["skipped"] = static_cast<int64_t>(skipped);
    JsonValue arr = JsonValue::array();
    for (const auto& r : results) arr.push_back(r.to_json());
    j["results"] = std::move(arr);
    return j;
}

MultiInterfaceScenarioReport run_multi_interface_scenario(ProviderRegistry& registry,
                                                          std::shared_ptr<SimulationHub> sim_hub,
                                                          std::string_view scenario_name) {
    MultiInterfaceScenarioReport report;
    report.scenario_name = std::string(scenario_name);
    report.seed = sim_hub && sim_hub->engine ? sim_hub->engine->rng().seed() : 0;

    auto add_result = [&](InterfaceScenarioResult r) {
        if (r.outcome == InterfaceOutcome::Pass) report.passed++;
        else if (r.outcome == InterfaceOutcome::Fail) report.failed++;
        else report.skipped++;
        report.results.push_back(std::move(r));
    };

    auto run_stream_iface = [&](std::string name, std::string uri, std::string kind, FidelityLevel fid, std::string marker) {
        auto t0 = std::chrono::steady_clock::now();
        InterfaceScenarioResult r{name, uri, fid, InterfaceOutcome::Skipped, 0, ""};
        if (!registry.find_by_kind(kind).has_value()) {
            r.detail = "Provider '" + kind + "' not registered";
            add_result(std::move(r));
            return;
        }
        auto dev = registry.create_from_uri(uri);
        if (!dev || !(*dev)->open(Deadline::from_ms(3000))) {
            r.outcome = InterfaceOutcome::Fail;
            r.detail = dev ? "Failed to open" : dev.error().message;
            add_result(std::move(r));
            return;
        }
        ProfileSessionConfig scfg{LineEnding::CRLF, 20, 1500};
        scfg.first_byte_timeout_ms = 1500;
        DeviceSession sess(**dev, scfg);
        auto r1 = sess.send_command("@SET scenario.last=" + marker, false, Deadline::from_ms(2000));
        auto r2 = sess.send_command("@GET scenario.last", true, Deadline::from_ms(2000));
        (void)(*dev)->close();
        r.duration_ms = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        if (r1 && r2 && r2->reply == ("scenario.last=" + marker)) {
            r.outcome = InterfaceOutcome::Pass;
            r.detail = "Verified shared-state roundtrip (" + r2->reply + ")";
        } else {
            r.outcome = InterfaceOutcome::Fail;
            r.detail = "Command/reply verification failed";
        }
        add_result(std::move(r));
    };

    /* 1. Serial (V1) */
    run_stream_iface("serial_v1", "sim-serial:ref-lp1@115200,8N1,none", "serial", FidelityLevel::V1, "serial_ok");

    /* 2. Raw TCP over real OS loopback socket (V2) */
    if (sim_hub && sim_hub->reference_printer) {
        ReferenceTcpServer srv(sim_hub->reference_printer);
        if (auto port = srv.start(0, "127.0.0.1"); port) {
            run_stream_iface("tcp_v2_loopback", "tcp:127.0.0.1:" + std::to_string(*port), "ethernet", FidelityLevel::V2, "tcp_v2_ok");
            srv.stop();
        }
    }

    /* 3. USB Printer Class (V1) */
    run_stream_iface("usb_printer_v1", "sim-usb:usbprint:ref-lp1", "usb", FidelityLevel::V1, "usb_ok");

    /* 4. Parallel Forward Sink (write-only verified over shared printer state!) */
    {
        auto t0 = std::chrono::steady_clock::now();
        InterfaceScenarioResult r{"parallel_sink_v1", "sim-parallel:LPT1", FidelityLevel::V1, InterfaceOutcome::Skipped, 0, ""};
        if (registry.find_by_kind("parallel").has_value()) {
            auto dev = registry.create_from_uri("sim-parallel:LPT1");
            if (dev && (*dev)->open(Deadline::from_ms(1000)) && (*dev)->as_sink()) {
                uint64_t before = sim_hub->reference_printer->labels_printed();
                const char* job = "@PRINT 2\r\n";
                auto w = (*dev)->as_sink()->write_sink(std::span<const std::byte>(reinterpret_cast<const std::byte*>(job), std::strlen(job)), Deadline::from_ms(500));
                (void)(*dev)->close();
                bool ok = w.has_value() && sim_hub->reference_printer->labels_printed() == before + 2;
                r.outcome = ok ? InterfaceOutcome::Pass : InterfaceOutcome::Fail;
                r.detail = ok ? "Write-only forward sink verified via shared state (+2 labels)" : "Sink write failed";
            } else {
                r.outcome = InterfaceOutcome::Fail;
                r.detail = "Failed to open parallel sink";
            }
        } else {
            r.detail = "Parallel provider not yet registered";
        }
        r.duration_ms = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        add_result(std::move(r));
    }

    /* 5. LPD (RFC 1179), FTP (RFC 959), HTTP (chunked), SNMP (v1 BER) against shared ReferenceLabelPrinter */
    if (sim_hub && sim_hub->reference_printer) {
        auto& pr = *sim_hub->reference_printer;

        /* LPD */
        {
            proto::LpdServer lpd(sim_hub->reference_printer);
            const char* cmd = "@PRINT 1\r\n";
            uint64_t before = pr.labels_printed();
            auto wire = proto::LpdServer::build_print_job("any_queue_name", "scen1",
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(cmd), std::strlen(cmd)));
            std::vector<uint8_t> acks;
            bool ok = wire && lpd.process_session(*wire, acks).has_value() && pr.labels_printed() == before + 1;
            add_result({"lpd_rfc1179", "lpd:192.0.2.10/any_queue_name", FidelityLevel::V1,
                        ok ? InterfaceOutcome::Pass : InterfaceOutcome::Fail, 1,
                        ok ? "RFC 1179 job accepted on arbitrary queue" : "LPD failed"});
        }

        /* FTP */
        {
            proto::FtpSession ftp(sim_hub->reference_printer, "labuser", "labtoken");
            bool ok = ftp.handle_command("USER labuser").starts_with("331") &&
                      ftp.handle_command("PASS labtoken").starts_with("230");
            std::vector<uint8_t> payload = {'P','L','D','L'};
            ok = ok && ftp.handle_command("STOR /objects/test.bin", payload).starts_with("226");
            std::vector<uint8_t> fetched;
            ok = ok && ftp.handle_command("RETR /objects/test.bin", {}, &fetched).starts_with("226") && fetched == payload;
            add_result({"ftp_rfc959", "ftp:192.0.2.10/objects/test.bin", FidelityLevel::V1,
                        ok ? InterfaceOutcome::Pass : InterfaceOutcome::Fail, 1,
                        ok ? "FTP STOR/RETR verified against shared object store" : "FTP failed"});
        }

        /* HTTP with fixed-buffer truncation + chunked auto-recovery */
        {
            auto tr = pr.traits();
            tr.http_fixed_buffer_bytes = 128;
            pr.set_traits(tr);
            auto rep = proto::http_transact_reference(pr, {"GET", "/status", {}, ""}, true);
            bool ok = rep && rep->status_code == 200 && rep->was_chunked && rep->body.size() > 300;
            add_result({"http_chunked_config", "http://192.0.2.10/status", FidelityLevel::V1,
                        ok ? InterfaceOutcome::Pass : InterfaceOutcome::Fail, 1,
                        ok ? "Recovered full response via chunked transfer after fixed-buffer truncation" : "HTTP failed"});
        }

        /* SNMP v1 sysObjectID + SET/GET */
        {
            proto::SnmpMessage q;
            q.pdu_type = proto::SnmpPduType::GetRequest;
            q.varbinds.push_back({"1.3.6.1.2.1.1.2.0", 0x05, ""});
            auto req_b = proto::snmp_encode(q);
            auto rep_b = req_b ? proto::snmp_agent_handle(pr, *req_b) : std::unexpected(req_b.error());
            auto rep = rep_b ? proto::snmp_decode(*rep_b) : std::unexpected(rep_b.error());
            bool ok = rep && !rep->varbinds.empty() && rep->varbinds[0].value == "1.3.6.1.4.1.32473.1.1";
            add_result({"snmp_v1_ber", "snmp:192.0.2.10:161", FidelityLevel::V1,
                        ok ? InterfaceOutcome::Pass : InterfaceOutcome::Fail, 1,
                        ok ? "Identified RFC 5612 sysObjectID 1.3.6.1.4.1.32473.1.1" : "SNMP failed"});
        }
    }

    /* 6. Bluetooth Classic SPP & BLE Wi-Fi Provisioning */
    run_stream_iface("bluetooth_spp_v1", "bt:02:50:4C:00:00:01", "bluetooth", FidelityLevel::V1, "bt_spp_ok");
    {
        InterfaceScenarioResult r{"ble_wifi_provisioning_v1", "ble:02:50:4C:00:00:01", FidelityLevel::V1, InterfaceOutcome::Skipped, 0, ""};
        if (registry.find_by_kind("bluetooth").has_value()) {
            auto dev = registry.create_from_uri("ble:02:50:4C:00:00:01");
            if (dev && (*dev)->open(Deadline::from_ms(1000)) && (*dev)->as_management()) {
                JsonValue cfg = JsonValue::object();
                cfg["ssid"] = "LabTestNet";
                cfg["passphrase"] = "ephemeral-lab-pass";
                cfg["security_type"] = 3;
                auto res = (*dev)->as_management()->query("ble_prov_set_config", cfg, Deadline::from_ms(1000));
                auto st  = (*dev)->as_management()->query("ble_prov_get_status", JsonValue::object(), Deadline::from_ms(1000));
                (void)(*dev)->close();
                bool ok = res && st && (*st)["connected"].as_bool();
                r.outcome = ok ? InterfaceOutcome::Pass : InterfaceOutcome::Fail;
                r.detail = ok ? "BLE Wi-Fi Provisioning end-to-end verified (provisioned+connected)" : "BLE provisioning failed";
            } else {
                r.outcome = InterfaceOutcome::Fail;
                r.detail = "Failed to open BLE peripheral";
            }
        } else {
            r.detail = "Bluetooth provider not yet registered";
        }
        add_result(std::move(r));
    }

    return report;
}

} // namespace pl
