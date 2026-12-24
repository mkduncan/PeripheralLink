#include "pl/conformance_kit.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace pl {

JsonValue ConformanceCheckResult::to_json() const {
    JsonValue j = JsonValue::object();
    j["check"] = check_name;
    j["passed"] = passed;
    j["skipped"] = skipped;
    j["detail"] = detail;
    return j;
}

JsonValue ConformanceSuiteReport::to_json() const {
    JsonValue j = JsonValue::object();
    j["provider_id"] = provider_id;
    j["transport_kind"] = transport_kind;
    j["passed"] = static_cast<int64_t>(passed_count);
    j["failed"] = static_cast<int64_t>(failed_count);
    j["skipped"] = static_cast<int64_t>(skipped_count);
    JsonValue arr = JsonValue::array();
    for (const auto& c : checks) arr.push_back(c.to_json());
    j["checks"] = std::move(arr);
    return j;
}

ConformanceSuiteReport run_provider_conformance(ProviderRegistry& registry,
                                                std::string_view transport_kind,
                                                std::string_view valid_test_uri,
                                                std::string_view invalid_test_uri,
                                                bool expect_echo_or_reply) {
    ConformanceSuiteReport rep;
    rep.transport_kind = std::string(transport_kind);

    auto record = [&](std::string name, bool ok, std::string detail, bool skip = false) {
        rep.checks.push_back({std::move(name), ok, skip, std::move(detail)});
        if (skip) rep.skipped_count++;
        else if (ok) rep.passed_count++;
        else rep.failed_count++;
    };

    /* 1. Metadata & Schema check */
    auto pinfo = registry.find_by_kind(transport_kind);
    if (!pinfo) {
        record("provider_registered", false, pinfo.error().message);
        return rep;
    }
    rep.provider_id = pinfo->provider_id;
    record("metadata_and_schema",
           !pinfo->provider_id.empty() && !pinfo->version.empty() && pinfo->config_schema.is_object(),
           "provider_id=" + pinfo->provider_id + " version=" + pinfo->version);

    /* 2. Invalid config rejected by schema */
    {
        JsonValue bad_cfg = JsonValue::object();
        bad_cfg["__invalid_empty__"] = true;
        auto bad_dev = registry.create_device(transport_kind, bad_cfg);
        record("rejects_invalid_config", !bad_dev.has_value(),
               bad_dev ? "Unexpectedly accepted empty config" : bad_dev.error().message);
    }

    /* 3. Control characters in URI rejected */
    {
        std::string injected = std::string(valid_test_uri) + "\r\nINJECT";
        auto bad_uri = registry.parse_uri(injected);
        record("rejects_control_chars_in_uri", !bad_uri.has_value(),
               bad_uri ? "Failed to reject control chars" : "Properly rejected control chars");
    }

    /* 4. Optional invalid URI rejected (must belong to this provider, not another) */
    if (!invalid_test_uri.empty()) {
        auto colon = invalid_test_uri.find(':');
        if (colon != std::string_view::npos && colon > 0) {
            auto scheme_owner = registry.find_by_scheme(invalid_test_uri.substr(0, colon));
            if (scheme_owner && scheme_owner->transport_kind != transport_kind) {
                record("rejects_malformed_uri", false,
                       "Invalid URI scheme belongs to provider '" + scheme_owner->transport_kind +
                           "', expected '" + std::string(transport_kind) + "'");
            } else {
                auto bad_u = registry.parse_uri(invalid_test_uri);
                record("rejects_malformed_uri", !bad_u.has_value(),
                       bad_u ? "Accepted malformed URI" : bad_u.error().message);
            }
        } else {
            auto bad_u = registry.parse_uri(invalid_test_uri);
            record("rejects_malformed_uri", !bad_u.has_value(),
                   bad_u ? "Accepted malformed URI" : bad_u.error().message);
        }
    }

    /* 5. Valid URI parse + provider ownership check + create + open/double-open/close/double-close lifecycle */
    auto parsed = registry.parse_uri(valid_test_uri);
    if (!parsed) {
        record("create_from_valid_uri", false, parsed.error().message);
        return rep;
    }
    if (parsed->first != transport_kind) {
        record("uri_matches_provider", false,
               "URI '" + std::string(valid_test_uri) + "' resolved to provider '" + parsed->first +
                   "', expected '" + std::string(transport_kind) + "'");
        return rep;
    }
    record("uri_matches_provider", true,
           "URI '" + std::string(valid_test_uri) + "' resolved to '" + parsed->first + "'");
    auto dev = registry.create_device(parsed->first, parsed->second);
    if (!dev) {
        record("create_from_valid_uri", false, dev.error().message);
        return rep;
    }
    record("create_from_valid_uri", true, "Created instance from " + std::string(valid_test_uri));

    auto op1 = (*dev)->open(Deadline::from_ms(1000));
    record("open_clean", op1.has_value(), op1 ? "Opened cleanly" : op1.error().message);
    if (!op1) return rep;

    auto op2 = (*dev)->open(Deadline::from_ms(500));
    record("rejects_double_open", !op2.has_value() && op2.error().code == ErrorCode::AlreadyOpen,
           op2 ? "Double open unexpectedly succeeded" : "Rejected double open cleanly");

    /* 6. Capability-gated transfer integrity */
    auto has_cap = [&](std::string_view c) {
        auto caps = (*dev)->capabilities();
        return std::find(caps.begin(), caps.end(), c) != caps.end();
    };

    if (has_cap(cap::kStream) && (*dev)->as_stream()) {
        auto* st = (*dev)->as_stream();
        /* 6a. Command round-trip or write integrity */
        const char* probe = "@ID?\r\n";
        auto w = st->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(probe), std::strlen(probe)),
                           Deadline::from_ms(1000));
        bool write_ok = w.has_value() && *w > 0;
        record("stream_write_integrity", write_ok, write_ok ? "Wrote probe bytes" : w.error().message);

        if (expect_echo_or_reply && write_ok) {
            std::array<std::byte, 512> rx{};
            auto r = st->read(rx, Deadline::from_ms(1000));
            record("stream_read_integrity", r.has_value() && *r > 0,
                   r ? ("Received " + std::to_string(*r) + " bytes") : r.error().message);
        }

        /* 6b. 8-bit binary transparency payload (all 256 byte values 0x00..0xFF, full write + CRC32 verify) */
        std::vector<std::byte> bin_cmd;
        std::string hdr = "@PUT conf_bin 256\r\n";
        for (char c : hdr) bin_cmd.push_back(static_cast<std::byte>(c));
        for (int b = 0; b < 256; ++b) bin_cmd.push_back(static_cast<std::byte>(b));
        size_t sent_bin = 0;
        bool bin_ok = true;
        while (sent_bin < bin_cmd.size()) {
            auto wb = st->write(std::span<const std::byte>(bin_cmd.data() + sent_bin, bin_cmd.size() - sent_bin), Deadline::from_ms(1000));
            if (!wb || *wb == 0) { bin_ok = false; break; }
            sent_bin += *wb;
        }
        std::string bin_detail = "Wrote " + std::to_string(sent_bin) + "/" + std::to_string(bin_cmd.size()) + " binary bytes";
        if (bin_ok && expect_echo_or_reply) {
            std::array<std::byte, 256> brx{};
            auto br = st->read(brx, Deadline::from_ms(1000));
            if (br && *br > 0) {
                std::string s(reinterpret_cast<const char*>(brx.data()), *br);
                /* IEEE CRC-32 of bytes 0x00..0xFF is strictly 29058C73 */
                if (s.find("OK STORED conf_bin 256 29058C73") == std::string::npos) {
                    bin_ok = false;
                    bin_detail = "CRC-32 mismatch in 256-byte binary round-trip: " + s;
                } else {
                    bin_detail = "Verified bit-exact 0x00..0xFF round-trip (CRC32=29058C73)";
                }
            } else {
                bin_ok = false;
                bin_detail = "No @PUT CRC-32 acknowledgement received";
            }
        }
        record("stream_binary_transparency_256", bin_ok, bin_detail);

        /* 6c. Cooperative cancellation via stop_token */
        std::stop_source ss;
        ss.request_stop();
        std::array<std::byte, 16> tmp{};
        auto cr = st->read(tmp, Deadline::from_ms(1000), ss.get_token());
        record("stream_cancellation", !cr.has_value() && cr.error().code == ErrorCode::Cancelled,
               cr ? "Read did not honour pre-cancelled stop_token" : std::string(error_code_name(cr.error().code)));

        /* 6d. Drain & flush */
        auto dr = st->drain(Deadline::from_ms(1000));
        auto fl = st->flush();
        record("stream_drain_and_flush", dr.has_value() && fl.has_value(), "Drain and flush succeeded");
    } else if (has_cap(cap::kWriteOnlySink) && (*dev)->as_sink()) {
        auto* sk = (*dev)->as_sink();
        const char* msg = "@PRINT 1\r\n";
        auto w = sk->write_sink(std::span<const std::byte>(reinterpret_cast<const std::byte*>(msg), std::strlen(msg)),
                                Deadline::from_ms(1000));
        record("sink_write_integrity", w.has_value() && *w > 0, w ? "Wrote to write-only sink" : w.error().message);
        record("sink_forbids_stream_read", (*dev)->as_stream() == nullptr, "Write-only sink exposes no read stream");
    }

    /* 7. Close, double-close, and repeated create/destroy leak hygiene */
    auto cl1 = (*dev)->close();
    auto cl2 = (*dev)->close();
    record("close_and_idempotent_reclose", cl1.has_value() && cl2.has_value(), "Close and double-close clean");

    bool cycle_ok = true;
    for (int i = 0; i < 10; ++i) {
        auto d = registry.create_from_uri(valid_test_uri);
        if (!d || !(*d)->open(Deadline::from_ms(1000)) || !(*d)->close()) {
            cycle_ok = false;
            break;
        }
    }
    record("repeated_create_open_close_10x", cycle_ok, cycle_ok ? "10x lifecycle cycle passed" : "Lifecycle cycle failed");

    return rep;
}

} // namespace pl
