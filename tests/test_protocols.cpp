#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "pl/diagnostics.hpp"
#include "pl/protocols.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/scenario_runner.hpp"
#include "pl/tcp_server.hpp"

namespace {

int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #c "\n"; ++g_fail; } } while (0)

void test_tier1_network_protocols() {
    auto printer = std::make_shared<pl::ReferenceLabelPrinter>("PLREF-000001");

    /* 1. LPD/LPR (RFC 1179) — arbitrary queue name + print job execution on shared printer */
    {
        pl::proto::LpdServer lpd(printer);
        const char* job = "@SET media.darkness=19\r\n@PRINT 5\r\n";
        auto wire = pl::proto::LpdServer::build_print_job("custom_any_queue", "label_batch_1",
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(job), std::strlen(job)));
        CHECK(wire.has_value());
        std::vector<uint8_t> acks;
        auto res = lpd.process_session(*wire, acks);
        CHECK(res.has_value() && res->queue_name == "custom_any_queue" && res->bytes_accepted == std::strlen(job));
        CHECK(printer->labels_printed() == 5);
        CHECK(printer->get_variable("media.darkness") == "19");
        /* Control char injection rejected in LPD queue name */
        CHECK(!pl::proto::LpdServer::build_print_job("bad\nqueue", "j", {}).has_value());
    }

    /* 2. FTP (RFC 959, '/' path separator, auth, STOR/LIST/RETR/DELE) */
    {
        pl::proto::FtpSession ftp(printer, "testop", "ephemeral-secret");
        CHECK(ftp.handle_command("LIST").starts_with("530")); /* Must authenticate first */
        CHECK(ftp.handle_command("USER testop").starts_with("331"));
        CHECK(ftp.handle_command("PASS wrong").starts_with("530"));
        CHECK(ftp.handle_command("PASS ephemeral-secret").starts_with("230"));
        CHECK(ftp.handle_command("CWD /firmware").starts_with("250"));
        CHECK(ftp.handle_command("CWD /../../etc").starts_with("550")); /* Path traversal blocked */
        std::vector<uint8_t> fw = {0x01, 0x02, 0x03, 0x04, 0xFF};
        CHECK(ftp.handle_command("STOR image.bin", fw).starts_with("226"));
        std::vector<uint8_t> retr;
        CHECK(ftp.handle_command("RETR image.bin", {}, &retr).starts_with("226") && retr == fw);
        std::vector<uint8_t> listing;
        CHECK(ftp.handle_command("LIST", {}, &listing).starts_with("226"));
        std::string lstr(listing.begin(), listing.end());
        CHECK(lstr.find("firmware/image.bin") != std::string::npos);
        /* Bare RETR/DELE without filename must return 501, not crash or read OOB */
        CHECK(ftp.handle_command("RETR").starts_with("501"));
        CHECK(ftp.handle_command("DELE").starts_with("501"));
    }

    /* 3. TFTP (RFC 1350 WRQ/DATA/ACK/RRQ) */
    {
        pl::proto::TftpServer tftp(printer);
        pl::proto::TftpPacket wrq{pl::proto::TftpOp::WRQ, "font_a.bin", "octet", 0, {}, ""};
        auto wrq_b = pl::proto::tftp_encode(wrq);
        CHECK(wrq_b.has_value());
        auto ack0 = tftp.handle_packet(*wrq_b);
        CHECK(ack0.has_value());
        auto ack0_d = pl::proto::tftp_decode(*ack0);
        CHECK(ack0_d && ack0_d->op == pl::proto::TftpOp::ACK && ack0_d->block_or_err == 0);

        pl::proto::TftpPacket dat{pl::proto::TftpOp::DATA, "", "", 1, {'F','O','N','T','1'}, ""};
        auto dat_b = pl::proto::tftp_encode(dat);
        auto ack1 = tftp.handle_packet(*dat_b);
        CHECK(ack1.has_value());

        pl::proto::TftpPacket rrq{pl::proto::TftpOp::RRQ, "font_a.bin", "octet", 0, {}, ""};
        auto rrq_b = pl::proto::tftp_encode(rrq);
        auto rdat = tftp.handle_packet(*rrq_b);
        auto rdat_d = rdat ? pl::proto::tftp_decode(*rdat) : std::unexpected(rdat.error());
        CHECK(rdat_d && rdat_d->op == pl::proto::TftpOp::DATA && rdat_d->data == dat.data);

        /* Multi-block TFTP RRQ (>512 bytes) serves block 1 (512B) then ACK 1 -> block 2 (88B) */
        std::vector<uint8_t> big_obj(600, 0x5Au);
        big_obj[512] = 0xA5u;
        CHECK(printer->put_object("big_font.bin", big_obj).has_value());
        auto b1_wire = tftp.handle_packet(*pl::proto::tftp_encode({pl::proto::TftpOp::RRQ, "big_font.bin", "octet", 0, {}, ""}));
        auto b1 = b1_wire ? pl::proto::tftp_decode(*b1_wire) : std::unexpected(b1_wire.error());
        CHECK(b1 && b1->op == pl::proto::TftpOp::DATA && b1->block_or_err == 1 && b1->data.size() == 512);
        auto b2_wire = tftp.handle_packet(*pl::proto::tftp_encode({pl::proto::TftpOp::ACK, "", "", 1, {}, ""}));
        auto b2 = b2_wire ? pl::proto::tftp_decode(*b2_wire) : std::unexpected(b2_wire.error());
        CHECK(b2 && b2->op == pl::proto::TftpOp::DATA && b2->block_or_err == 2 && b2->data.size() == 88 && b2->data[0] == 0xA5u);
    }

    /* 4. Telnet (RFC 854/855 option negotiation) */
    {
        std::vector<uint8_t> wire = {0xFF, 0xFB, 0x01, 0xFF, 0xFB, 0x03, 0xFF, 0xFB, 0x22, '@', 'I', 'D', '?', '\r', '\n'};
        auto proc = pl::proto::telnet_process_stream(wire);
        std::string app(proc.app_data.begin(), proc.app_data.end());
        CHECK(app == "@ID?\r\n");
        CHECK(proc.negotiated_options.size() == 3);
        /* Accepted ECHO(1) and SGA(3) with DO(0xFD), refused LINEMODE(0x22) with DONT(0xFE) */
        CHECK(proc.negotiation_reply.size() == 9);
        CHECK(proc.negotiation_reply[1] == 0xFD && proc.negotiation_reply[4] == 0xFD && proc.negotiation_reply[7] == 0xFE);
    }

    /* 5. HTTP/1.1 with small fixed-buffer truncation AND automatic chunked transfer recovery (Section 3.4) */
    {
        auto tr = printer->traits();
        tr.http_fixed_buffer_bytes = 128;
        printer->set_traits(tr);

        auto trunc = pl::proto::http_transact_reference(*printer, {"GET", "/status", {}, ""}, false);
        CHECK(trunc.has_value() && trunc->was_truncated && trunc->body.size() == 128);

        auto full = pl::proto::http_transact_reference(*printer, {"GET", "/status", {}, ""}, true);
        CHECK(full.has_value() && full->was_chunked && !full->was_truncated && full->body.size() > 400);
        auto parsed = pl::parse_json(full->body);
        CHECK(parsed.has_value() && (*parsed)["model"].as_string() == "PL-REF-LP1");

        /* Form POST config updates shared state */
        auto upd = pl::proto::http_transact_reference(*printer, {"POST", "/config", {}, "media.darkness=24"}, true);
        CHECK(upd.has_value() && upd->body.find("OK CONFIG_UPDATED") != std::string::npos);
        CHECK(printer->get_variable("media.darkness") == "24");

        /* Malicious 64-bit overflow chunk size must fail cleanly (no infinite loop / OOM) */
        auto bad_chunk = pl::proto::http_decode_response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nA\r\n0\r\n\r\n");
        CHECK(!bad_chunk.has_value());
        /* Truncated chunk without terminal 0\r\n rejected */
        auto trunc_chunk = pl::proto::http_decode_response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nTest\r\n");
        CHECK(!trunc_chunk.has_value());
        /* HTTP request encoder rejects CRLF/space smuggling in method or path */
        CHECK(pl::proto::http_encode_request({"GET", "/ok\r\nX-Evil: 1", {}, ""}).empty());
        CHECK(pl::proto::http_encode_request({"GET /admin", "/", {}, ""}).empty());
    }

    /* 6. SNMP v1/v2c BER Codec: GET, GETNEXT, SET + malformed BER rejection */
    {
        pl::proto::SnmpMessage q;
        q.version = pl::proto::SnmpVersion::V1;
        q.community = "public";
        q.pdu_type = pl::proto::SnmpPduType::GetRequest;
        q.request_id = 77;
        q.varbinds.push_back({"1.3.6.1.2.1.1.2.0", 0x05, ""});
        q.varbinds.push_back({"1.3.6.1.4.1.32473.1.1.4.0", 0x05, ""});
        auto ber = pl::proto::snmp_encode(q);
        CHECK(ber.has_value());
        auto rep_ber = pl::proto::snmp_agent_handle(*printer, *ber);
        CHECK(rep_ber.has_value());
        auto rep = pl::proto::snmp_decode(*rep_ber);
        CHECK(rep.has_value() && rep->request_id == 77 && rep->varbinds.size() == 2);
        CHECK(rep->varbinds[0].value == "1.3.6.1.4.1.32473.1.1");
        CHECK(rep->varbinds[1].value == "24");

        /* GETNEXT walks MIB */
        pl::proto::SnmpMessage gn;
        gn.pdu_type = pl::proto::SnmpPduType::GetNextRequest;
        gn.varbinds.push_back({"1.3.6.1.2.1.1.1.0", 0x05, ""});
        auto gn_rep = pl::proto::snmp_decode(*pl::proto::snmp_agent_handle(*printer, *pl::proto::snmp_encode(gn)));
        CHECK(gn_rep && gn_rep->varbinds[0].oid == "1.3.6.1.2.1.1.2.0");

        /* SET with "public", "private", or any arbitrary community MUST be rejected by default (no write community configured) */
        for (const char* comm : {"public", "private", "arbitrary-write"}) {
            pl::proto::SnmpMessage st_ro;
            st_ro.community = comm;
            st_ro.pdu_type = pl::proto::SnmpPduType::SetRequest;
            st_ro.varbinds.push_back({"1.3.6.1.4.1.32473.1.1.4.0", 0x04, "99"});
            auto st_ro_rep = pl::proto::snmp_decode(*pl::proto::snmp_agent_handle(*printer, *pl::proto::snmp_encode(st_ro)));
            CHECK(st_ro_rep && st_ro_rep->error_status == 4);
            CHECK(printer->get_variable("media.darkness") == "24");
        }

        /* SET succeeds ONLY when explicitly configured write community matches */
        pl::proto::SnmpMessage st_wrong;
        st_wrong.community = "private";
        st_wrong.pdu_type = pl::proto::SnmpPduType::SetRequest;
        st_wrong.varbinds.push_back({"1.3.6.1.4.1.32473.1.1.4.0", 0x04, "88"});
        auto st_wrong_rep = pl::proto::snmp_decode(*pl::proto::snmp_agent_handle(*printer, *pl::proto::snmp_encode(st_wrong), "lab-ephemeral-rw"));
        CHECK(st_wrong_rep && st_wrong_rep->error_status == 4);
        CHECK(printer->get_variable("media.darkness") == "24");

        pl::proto::SnmpMessage st;
        st.community = "lab-ephemeral-rw";
        st.pdu_type = pl::proto::SnmpPduType::SetRequest;
        st.varbinds.push_back({"1.3.6.1.4.1.32473.1.1.4.0", 0x04, "16"});
        auto st_rep = pl::proto::snmp_decode(*pl::proto::snmp_agent_handle(*printer, *pl::proto::snmp_encode(st), "lab-ephemeral-rw"));
        CHECK(st_rep && st_rep->error_status == 0);
        CHECK(printer->get_variable("media.darkness") == "16");

        /* ASN.1 OID root arc >= 80 (2.999.1) round-trip + numeric OID sorting */
        pl::proto::SnmpMessage oid2;
        oid2.community = "public";
        oid2.pdu_type = pl::proto::SnmpPduType::GetRequest;
        oid2.varbinds.push_back({"2.999.1", 0x05, ""});
        auto oid2_dec = pl::proto::snmp_decode(*pl::proto::snmp_encode(oid2));
        CHECK(oid2_dec && oid2_dec->varbinds.size() == 1 && oid2_dec->varbinds[0].oid == "2.999.1");

        /* Malformed / truncated BER safely rejected */
        std::vector<uint8_t> junk = {0x30, 0x82, 0xFF, 0xFF, 0x02};
        CHECK(!pl::proto::snmp_decode(junk).has_value());
    }

    /* 7. Network discovery safety guard & real bounded opt-in loopback active TCP probe */
    {
        pl::proto::DiscoveryOptions bad_opt;
        bad_opt.opt_in_active_probe = true;
        bad_opt.subnet_cidr = ""; /* Missing subnet -> rejected */
        CHECK(!pl::proto::discover_network_devices(bad_opt, printer.get()).has_value());

        bad_opt.subnet_cidr = "192.0.2.0/24";
        bad_opt.max_hosts = 1000; /* Exceeds cap -> rejected */
        CHECK(!pl::proto::discover_network_devices(bad_opt, printer.get()).has_value());

        bad_opt.subnet_cidr = "8.8.8.0/24"; /* Public routable CIDR -> rejected */
        bad_opt.max_hosts = 4;
        auto pub_res = pl::proto::discover_network_devices(bad_opt, nullptr);
        CHECK(!pub_res.has_value() && pub_res.error().code == pl::ErrorCode::Security);

        bad_opt.subnet_cidr = "10.0.0.0/16"; /* Prefix < /24 -> rejected */
        auto wide_res = pl::proto::discover_network_devices(bad_opt, nullptr);
        CHECK(!wide_res.has_value() && wide_res.error().code == pl::ErrorCode::Security);

        pl::proto::DiscoveryOptions good_opt;
        good_opt.opt_in_active_probe = true;
        good_opt.subnet_cidr = "192.0.2.0/24";
        good_opt.max_hosts = 16;
        good_opt.probe_timeout_ms = 25;
        auto found = pl::proto::discover_network_devices(good_opt, printer.get());
        CHECK(found.has_value() && found->size() == 1 && (*found)[0].snmp_sys_object_id == "1.3.6.1.4.1.32473.1.1");

        /* Real bounded active TCP probe against a live local ReferenceTcpServer on 127.0.0.1 */
        pl::ReferenceTcpServer live_srv(printer);
        auto port_res = live_srv.start(0, "127.0.0.1");
        CHECK(port_res.has_value() && *port_res != 0);
        if (port_res.has_value()) {
            pl::proto::DiscoveryOptions lo_opt;
            lo_opt.read_neighbor_cache = false;
            lo_opt.opt_in_active_probe = true;
            lo_opt.subnet_cidr = "127.0.0.1/32";
            lo_opt.max_hosts = 1;
            lo_opt.probe_port = *port_res;
            lo_opt.probe_timeout_ms = 250;
            auto lo_found = pl::proto::discover_network_devices(lo_opt, nullptr);
            CHECK(lo_found.has_value() && lo_found->size() == 1);
            if (lo_found.has_value() && lo_found->size() == 1) {
                const auto& d = (*lo_found)[0];
                CHECK(!d.is_virtual && d.fidelity == pl::FidelityLevel::V2);
                CHECK(d.topology_key == "tcp-probe:127.0.0.1:" + std::to_string(*port_res));
                CHECK(!d.bindings.empty() && d.bindings[0].scheme == "tcp");
                CHECK(d.bindings[0].locator == "127.0.0.1:" + std::to_string(*port_res));
            }

            /* Verify /29 subnet bounded by max_hosts=2 discovers 127.0.0.1 within bounds */
            pl::proto::DiscoveryOptions range_opt = lo_opt;
            range_opt.subnet_cidr = "127.0.0.0/29";
            range_opt.max_hosts = 2;
            auto range_found = pl::proto::discover_network_devices(range_opt, nullptr);
            CHECK(range_found.has_value() && !range_found->empty());

            live_srv.stop();
        }
    }

    /* 8. Custom Framed Binary Protocol Toolkit */
    {
        pl::proto::FramedBinaryPacket p{0x1234, {0x00, 0x55, 0xAA, 0xFF}};
        auto enc = pl::proto::framed_binary_encode(p);
        auto dec = pl::proto::framed_binary_decode(enc);
        CHECK(dec.has_value() && dec->msg_type == 0x1234 && dec->payload == p.payload);
        enc[6] ^= 0x01; /* Corrupt payload -> CRC failure */
        CHECK(!pl::proto::framed_binary_decode(enc).has_value());
    }
}

void test_multi_interface_scenario_runner() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(505);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_serial_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    auto rep = pl::run_multi_interface_scenario(reg, hub, "protocol_suite_scenario");
    CHECK(rep.all_non_skipped_passed());
    CHECK(rep.passed >= 7); /* Serial, TCP V2, USB, LPD, FTP, HTTP, SNMP */
}

} // namespace

int main() {
    test_tier1_network_protocols();
    test_multi_interface_scenario_runner();
    if (g_fail > 0) {
        std::cerr << "Network protocol tests FAILED (" << g_fail << ")\n";
        return 1;
    }
    std::cout << "Network protocol & scenario runner tests PASSED (LPD, FTP, TFTP, Telnet, HTTP chunked, SNMP BER, Discovery, Toolkit, Scenario Runner).\n";
    return 0;
}
