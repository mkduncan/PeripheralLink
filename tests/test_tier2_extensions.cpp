#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "pl/conformance_kit.hpp"
#include "pl/diagnostics.hpp"
#include "pl/json.hpp"
#include "pl/protocols_tier2.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

namespace {

int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #c "\n"; ++g_fail; } } while (0)

void test_tier2_protocols() {
    using namespace pl::proto::tier2;

    /* 1. TLS capability & strict certificate validation guard (honest policy-only status) */
    auto caps = query_tls_capabilities();
    CHECK(!caps.available);
    CHECK(caps.backend.find("policy-only") != std::string::npos || caps.backend == "unavailable");
    CHECK(validate_tls_config({"device.test", true, false, 0x0303}).has_value());
    CHECK(!validate_tls_config({"device.test", false, false, 0x0303}).has_value()); /* Unapproved cert disable rejected */
    CHECK(!validate_tls_config({"device.test", true, false, 0x0301}).has_value());  /* TLS 1.0 rejected */

    /* 2. SNMPv3 header + USM codec */
    SnmpV3Header h3{99, 65507, 0x07, 3, "PL-ENGINE-01", "laboperator", 2, 12345};
    auto e3 = snmpv3_encode_header(h3);
    auto d3 = e3 ? snmpv3_decode_header(*e3) : std::unexpected(e3.error());
    CHECK(d3 && d3->msg_id == 99 && d3->engine_id == "PL-ENGINE-01" && d3->user_name == "laboperator");

    /* 3. mDNS / DNS-SD query codec */
    MdnsQuery mq{0, "_pdl-datastream._tcp.local", 12, 1};
    auto em = mdns_encode_query(mq);
    auto dm = em ? mdns_decode_query(*em) : std::unexpected(em.error());
    CHECK(dm && dm->qname == "_pdl-datastream._tcp.local" && dm->qtype == 12);

    /* 4. IPP (RFC 8010/8011) codec */
    IppMessage ipp;
    ipp.op_or_status = 0x0002; /* Print-Job */
    ipp.request_id = 42;
    ipp.operation_attrs["attributes-charset"] = "utf-8";
    ipp.operation_attrs["printer-uri"] = "ipp://192.0.2.10:631/ipp/print";
    ipp.document_data = {'@','P','R','I','N','T',' ','1','\r','\n'};
    auto ei = ipp_encode(ipp);
    /* Verify RFC 8010 URI syntax tag 0x45 is emitted for printer-uri */
    CHECK(ei.has_value());
    bool found_uri_tag = false;
    if (ei) {
        const std::string needle = "printer-uri";
        for (size_t i = 3; i + needle.size() <= ei->size(); ++i) {
            if (std::equal(needle.begin(), needle.end(), reinterpret_cast<const char*>(ei->data() + i)) && (*ei)[i - 3] == 0x45u) {
                found_uri_tag = true;
                break;
            }
        }
    }
    CHECK(found_uri_tag);
    auto di = ei ? ipp_decode(*ei) : std::unexpected(ei.error());
    CHECK(di && di->request_id == 42 && di->operation_attrs["printer-uri"] == "ipp://192.0.2.10:631/ipp/print");
    CHECK(di->document_data == ipp.document_data);

    /* 5. SSDP M-SEARCH & response parse */
    auto msearch = ssdp_build_msearch("urn:schemas-upnp-org:device:Printer:1", 2);
    CHECK(msearch.find("239.255.255.250:1900") != std::string::npos);
    auto sr = ssdp_parse_response("HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.10/desc.xml\r\nST: upnp:rootdevice\r\nUSN: uuid:pl-ref-1\r\n\r\n");
    CHECK(sr && sr->location == "http://192.0.2.10/desc.xml" && sr->usn == "uuid:pl-ref-1");

    /* 6. LLDP (IEEE 802.1AB) TLV codec */
    LldpFrame lf{"02:50:4C:00:00:01", "eth0", 120, "PL-REF-LP1", "Reference Generic Label Printer"};
    auto el = lldp_encode(lf);
    auto dl = el ? lldp_decode(*el) : std::unexpected(el.error());
    CHECK(dl && dl->chassis_id == "02:50:4C:00:00:01" && dl->ttl_seconds == 120 && dl->system_name == "PL-REF-LP1");
}

void test_device_model_library_json() {
    std::string lib_path = std::string(PL_SOURCE_DIR) + "/models/device-model-library.json";
    std::ifstream f(lib_path);
    CHECK(f.good());
    std::ostringstream oss; oss << f.rdbuf();
    auto j = pl::parse_json(oss.str());
    CHECK(j && j->find("models") && j->find("models")->as_array().size() >= 12);
}

void test_out_of_tree_rfc2217_plugin_if_present() {
    std::vector<std::filesystem::path> candidates;
#if defined(_WIN32)
    if constexpr (sizeof(void*) == 8) {
        candidates.push_back(std::filesystem::path(PL_SOURCE_DIR) / ".." / "PeripheralLink-Provider-Rfc2217" / "build" / "msvc-x64" / "pl_provider_rfc2217.dll");
    } else {
        candidates.push_back(std::filesystem::path(PL_SOURCE_DIR) / ".." / "PeripheralLink-Provider-Rfc2217" / "build" / "msvc-x86" / "pl_provider_rfc2217.dll");
    }
    candidates.push_back(std::filesystem::path(PL_SOURCE_DIR) / ".." / "PeripheralLink-Provider-Rfc2217" / "build" / "pl_provider_rfc2217.dll");
#else
    candidates.push_back(std::filesystem::path(PL_SOURCE_DIR) / ".." / "PeripheralLink-Provider-Rfc2217" / "build" / "linux-gcc" / "libpl_provider_rfc2217.so");
    candidates.push_back(std::filesystem::path(PL_SOURCE_DIR) / ".." / "PeripheralLink-Provider-Rfc2217" / "build" / "libpl_provider_rfc2217.so");
#endif
    std::filesystem::path found;
    for (const auto& c : candidates) {
        if (std::filesystem::exists(c)) { found = c; break; }
    }
    if (found.empty()) {
        std::cout << "INFO: Out-of-tree RFC2217 plugin not built yet; skipping dynamic load check in this run.\n";
        return;
    }

    pl::DiagnosticsBus diag;
    pl::ProviderRegistry reg(diag);
    auto loaded = reg.load_plugin(found.string());
    CHECK(loaded.has_value());
    if (!loaded) { std::cerr << "Plugin load error: " << loaded.error().message << "\n"; return; }

    auto rep = pl::run_provider_conformance(reg, "rfc2217", "sim-rfc2217:192.0.2.10:2217@115200,8N1,none", "rfc2217:");
    CHECK(rep.all_passed());
    std::cout << "OUT-OF-TREE RFC2217 PLUGIN CONFORMANCE: passed=" << rep.passed_count << " failed=" << rep.failed_count << "\n";

    /* Device created from a dynamically loaded plugin MUST safely outlive ProviderRegistry destruction */
    pl::DevicePtr surviving_dev;
    {
        pl::ProviderRegistry temp_reg(diag);
        CHECK(temp_reg.load_plugin(found.string()).has_value());
        auto d = temp_reg.create_from_uri("sim-rfc2217:192.0.2.10:2217@115200,8N1,none");
        CHECK(d.has_value() && (*d)->open(pl::Deadline::from_ms(1000)).has_value());
        surviving_dev = std::move(*d);
    } /* temp_reg destroyed here — plugin module MUST remain loaded via shared_ptr refcount! */
    pl::DeviceSession post_sess(*surviving_dev, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500});
    auto r = post_sess.send_command("@ID?", true, pl::Deadline::from_ms(1000));
    CHECK(r.has_value() && r->reply.find("PL-REF-LP1") != std::string::npos);
    (void)surviving_dev->close();
    surviving_dev.reset();
}

} // namespace

void test_load_plugin_missing_path() {
    pl::DiagnosticsBus diag;
    pl::ProviderRegistry reg(diag);
    auto empty_r = reg.load_plugin("");
    CHECK(!empty_r.has_value() && empty_r.error().code == pl::ErrorCode::InvalidArg);
    auto miss_r = reg.load_plugin("/nonexistent/pl_provider_missing.so");
    CHECK(!miss_r.has_value() && miss_r.error().code == pl::ErrorCode::NotFound && !miss_r.error().message.empty());
}

void test_conformance_rejects_foreign_provider_uris() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(42);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_serial_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());

    // Valid URI belonging to ethernet must NOT pass conformance under serial.
    auto rep_valid_foreign = pl::run_provider_conformance(reg, "serial", "sim-tcp:192.0.2.10:9100", "serial:");
    CHECK(!rep_valid_foreign.all_passed());
    bool found_uri_mismatch = false;
    for (const auto& c : rep_valid_foreign.checks) {
        if (c.check_name == "uri_matches_provider" && !c.passed) found_uri_mismatch = true;
    }
    CHECK(found_uri_mismatch);

    // Invalid URI whose scheme belongs to ethernet must fail rejects_malformed_uri under serial.
    auto rep_invalid_foreign = pl::run_provider_conformance(reg, "serial", "sim-serial:ref-lp1@115200,8N1,none", "tcp:[invalid");
    CHECK(!rep_invalid_foreign.all_passed());
    bool found_bad_uri_mismatch = false;
    for (const auto& c : rep_invalid_foreign.checks) {
        if (c.check_name == "rejects_malformed_uri" && !c.passed) found_bad_uri_mismatch = true;
    }
    CHECK(found_bad_uri_mismatch);
}

int main() {
    test_load_plugin_missing_path();
    test_conformance_rejects_foreign_provider_uris();
    test_tier2_protocols();
    test_device_model_library_json();
    test_out_of_tree_rfc2217_plugin_if_present();
    if (g_fail > 0) {
        std::cerr << "Tier 2 & out-of-tree extension tests FAILED (" << g_fail << ")\n";
        return 1;
    }
    std::cout << "Tier 2 protocol codecs, Device-Model Library & Out-of-Tree Plugin tests PASSED.\n";
    return 0;
}
