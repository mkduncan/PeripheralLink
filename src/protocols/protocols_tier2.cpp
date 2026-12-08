#include "pl/protocols_tier2.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <sstream>

namespace pl::proto::tier2 {

/* ================= 1. TLS ================= */
JsonValue TlsCapabilities::to_json() const {
    JsonValue j = JsonValue::object();
    j["backend"] = backend;
    j["available"] = available;
    j["tls12_supported"] = tls12_supported;
    j["tls13_supported"] = tls13_supported;
    j["os_cert_store_validation"] = os_cert_store_validation;
    return j;
}

TlsCapabilities query_tls_capabilities() {
    TlsCapabilities c;
    /* Honestly report policy-only availability until live TLS socket handshake is wired */
#if defined(_WIN32)
    c.backend = "windows-schannel (policy-only; live TLS socket handshake not implemented)";
    c.available = false;
    c.tls12_supported = true;
    c.tls13_supported = true;
    c.os_cert_store_validation = true;
#elif defined(PL_HAVE_OPENSSL)
    c.backend = "openssl (policy-only; live TLS socket handshake not implemented)";
    c.available = false;
    c.tls12_supported = true;
    c.tls13_supported = true;
    c.os_cert_store_validation = true;
#else
    c.backend = "unavailable";
    c.available = false;
#endif
    return c;
}

VoidResult validate_tls_config(const TlsConfig& cfg) {
    if (cfg.server_name.empty() || contains_control_chars(cfg.server_name)) {
        return std::unexpected(Error::make(ErrorCode::Security, "TLS requires a valid SNI server_name without control chars", "tls", "validate"));
    }
    if (!cfg.verify_certificate && !cfg.allow_self_signed_lab) {
        return std::unexpected(Error::make(ErrorCode::Security, "Disabling TLS certificate verification requires explicit allow_self_signed_lab", "tls", "validate"));
    }
    if (cfg.min_version < 0x0303u) {
        return std::unexpected(Error::make(ErrorCode::Security, "TLS versions below 1.2 (0x0303) are forbidden", "tls", "validate"));
    }
    return {};
}

/* ================= 2. SNMPv3 (RFC 3412 / USM) ================= */
Result<std::vector<uint8_t>> snmpv3_encode_header(const SnmpV3Header& h) {
    if (h.engine_id.size() > 64 || h.user_name.size() > 64 || contains_control_chars(h.user_name)) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid SNMPv3 USM parameters", "snmpv3", "encode"));
    }
    /* Compact deterministic binary envelope representing RFC 3412 header + USM block */
    std::vector<uint8_t> out;
    auto push_be32 = [&](uint32_t v) {
        out.push_back(static_cast<uint8_t>(v >> 24)); out.push_back(static_cast<uint8_t>(v >> 16));
        out.push_back(static_cast<uint8_t>(v >> 8));  out.push_back(static_cast<uint8_t>(v));
    };
    out.push_back(0x30u); out.push_back(0x03u); /* Version 3 tag */
    push_be32(static_cast<uint32_t>(h.msg_id));
    push_be32(static_cast<uint32_t>(h.max_size));
    out.push_back(h.msg_flags);
    push_be32(static_cast<uint32_t>(h.security_model));
    push_be32(static_cast<uint32_t>(h.engine_boots));
    push_be32(static_cast<uint32_t>(h.engine_time));
    out.push_back(static_cast<uint8_t>(h.engine_id.size()));
    out.insert(out.end(), h.engine_id.begin(), h.engine_id.end());
    out.push_back(static_cast<uint8_t>(h.user_name.size()));
    out.insert(out.end(), h.user_name.begin(), h.user_name.end());
    return out;
}

Result<SnmpV3Header> snmpv3_decode_header(std::span<const uint8_t> raw) {
    if (raw.size() < 25 || raw[0] != 0x30u || raw[1] != 0x03u) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid SNMPv3 header", "snmpv3", "decode"));
    }
    auto rd_be32 = [&](size_t off) -> int32_t {
        return static_cast<int32_t>((static_cast<uint32_t>(raw[off]) << 24) |
                                    (static_cast<uint32_t>(raw[off + 1]) << 16) |
                                    (static_cast<uint32_t>(raw[off + 2]) << 8) |
                                    static_cast<uint32_t>(raw[off + 3]));
    };
    SnmpV3Header h;
    h.msg_id = rd_be32(2);
    h.max_size = rd_be32(6);
    h.msg_flags = raw[10];
    h.security_model = rd_be32(11);
    h.engine_boots = rd_be32(15);
    h.engine_time = rd_be32(19);
    size_t pos = 23;
    uint8_t eid_len = raw[pos++];
    if (pos + eid_len + 1 > raw.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated SNMPv3 engine_id", "snmpv3", "decode"));
    h.engine_id.assign(reinterpret_cast<const char*>(raw.data() + pos), eid_len);
    pos += eid_len;
    uint8_t user_len = raw[pos++];
    if (pos + user_len > raw.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated SNMPv3 user_name", "snmpv3", "decode"));
    h.user_name.assign(reinterpret_cast<const char*>(raw.data() + pos), user_len);
    return h;
}

/* ================= 3. mDNS / DNS-SD (RFC 6762 / 6763) ================= */
Result<std::vector<uint8_t>> mdns_encode_query(const MdnsQuery& q) {
    if (q.qname.empty() || q.qname.size() > 253 || contains_control_chars(q.qname)) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid mDNS QNAME", "mdns", "encode"));
    }
    std::vector<uint8_t> out(12, 0u);
    out[0] = static_cast<uint8_t>(q.tx_id >> 8);
    out[1] = static_cast<uint8_t>(q.tx_id & 0xFFu);
    out[5] = 1u; /* QDCOUNT = 1 */

    std::istringstream iss(q.qname);
    std::string label;
    while (std::getline(iss, label, '.')) {
        if (label.empty()) continue;
        if (label.size() > 63) return std::unexpected(Error::make(ErrorCode::InvalidArg, "DNS label > 63 bytes", "mdns", "encode"));
        out.push_back(static_cast<uint8_t>(label.size()));
        out.insert(out.end(), label.begin(), label.end());
    }
    out.push_back(0u);
    out.push_back(static_cast<uint8_t>(q.qtype >> 8));  out.push_back(static_cast<uint8_t>(q.qtype & 0xFFu));
    out.push_back(static_cast<uint8_t>(q.qclass >> 8)); out.push_back(static_cast<uint8_t>(q.qclass & 0xFFu));
    return out;
}

Result<MdnsQuery> mdns_decode_query(std::span<const uint8_t> pkt) {
    if (pkt.size() < 17) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated mDNS packet", "mdns", "decode"));
    MdnsQuery q;
    q.tx_id = static_cast<uint16_t>((pkt[0] << 8) | pkt[1]);
    size_t pos = 12;
    while (pos < pkt.size()) {
        uint8_t len = pkt[pos++];
        if (len == 0) break;
        if ((len & 0xC0u) != 0 || pos + len > pkt.size()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed mDNS label", "mdns", "decode"));
        }
        if (!q.qname.empty()) q.qname.push_back('.');
        q.qname.append(reinterpret_cast<const char*>(pkt.data() + pos), len);
        pos += len;
    }
    if (pos + 4 > pkt.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated mDNS QTYPE/QCLASS", "mdns", "decode"));
    q.qtype  = static_cast<uint16_t>((pkt[pos] << 8) | pkt[pos + 1]);
    q.qclass = static_cast<uint16_t>((pkt[pos + 2] << 8) | pkt[pos + 3]);
    return q;
}

/* ================= 4. IPP (RFC 8010 / RFC 8011) ================= */
Result<std::vector<uint8_t>> ipp_encode(const IppMessage& msg) {
    std::vector<uint8_t> out;
    out.push_back(msg.version_major);
    out.push_back(msg.version_minor);
    out.push_back(static_cast<uint8_t>(msg.op_or_status >> 8));
    out.push_back(static_cast<uint8_t>(msg.op_or_status & 0xFFu));
    out.push_back(static_cast<uint8_t>(msg.request_id >> 24));
    out.push_back(static_cast<uint8_t>(msg.request_id >> 16));
    out.push_back(static_cast<uint8_t>(msg.request_id >> 8));
    out.push_back(static_cast<uint8_t>(msg.request_id & 0xFFu));

    if (!msg.operation_attrs.empty()) {
        out.push_back(0x01u); /* operation-attributes-tag */
        for (const auto& [k, v] : msg.operation_attrs) {
            if (k.size() > 1024 || v.size() > 4096) return std::unexpected(Error::make(ErrorCode::InvalidArg, "IPP attr too large", "ipp", "encode"));
            uint8_t val_tag = 0x44u; /* keyword default */
            if (k == "attributes-charset") val_tag = 0x47u; /* charset */
            else if (k == "attributes-natural-language") val_tag = 0x48u; /* naturalLanguage */
            else if (k.ends_with("-uri")) val_tag = 0x45u; /* uri (RFC 8010) */
            else if (k.ends_with("-name")) val_tag = 0x42u; /* nameWithoutLanguage */
            out.push_back(val_tag);
            out.push_back(static_cast<uint8_t>(k.size() >> 8)); out.push_back(static_cast<uint8_t>(k.size() & 0xFFu));
            out.insert(out.end(), k.begin(), k.end());
            out.push_back(static_cast<uint8_t>(v.size() >> 8)); out.push_back(static_cast<uint8_t>(v.size() & 0xFFu));
            out.insert(out.end(), v.begin(), v.end());
        }
    }
    out.push_back(0x03u); /* end-of-attributes-tag */
    out.insert(out.end(), msg.document_data.begin(), msg.document_data.end());
    return out;
}

Result<IppMessage> ipp_decode(std::span<const uint8_t> wire) {
    if (wire.size() < 9) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated IPP message", "ipp", "decode"));
    IppMessage m;
    m.version_major = wire[0];
    m.version_minor = wire[1];
    m.op_or_status = static_cast<uint16_t>((wire[2] << 8) | wire[3]);
    m.request_id = (static_cast<uint32_t>(wire[4]) << 24) | (static_cast<uint32_t>(wire[5]) << 16) |
                   (static_cast<uint32_t>(wire[6]) << 8) | wire[7];
    size_t pos = 8;
    while (pos < wire.size()) {
        uint8_t tag = wire[pos++];
        if (tag == 0x03u) { /* end-of-attributes */
            m.document_data.assign(wire.begin() + pos, wire.end());
            return m;
        }
        if (tag <= 0x0Fu) continue; /* delimiter group tag */
        if (pos + 2 > wire.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated IPP name len", "ipp", "decode"));
        uint16_t nlen = static_cast<uint16_t>((wire[pos] << 8) | wire[pos + 1]); pos += 2;
        if (pos + nlen + 2 > wire.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated IPP name", "ipp", "decode"));
        std::string name(reinterpret_cast<const char*>(wire.data() + pos), nlen); pos += nlen;
        uint16_t vlen = static_cast<uint16_t>((wire[pos] << 8) | wire[pos + 1]); pos += 2;
        if (pos + vlen > wire.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated IPP val", "ipp", "decode"));
        std::string val(reinterpret_cast<const char*>(wire.data() + pos), vlen); pos += vlen;
        m.operation_attrs[std::move(name)] = std::move(val);
    }
    return std::unexpected(Error::make(ErrorCode::Protocol, "Missing IPP end-of-attributes tag", "ipp", "decode"));
}

/* ================= 5. SSDP ================= */
std::string ssdp_build_msearch(std::string_view search_target, uint32_t mx_seconds) {
    std::ostringstream oss;
    oss << "M-SEARCH * HTTP/1.1\r\n"
        << "HOST: 239.255.255.250:1900\r\n"
        << "MAN: \"ssdp:discover\"\r\n"
        << "MX: " << std::clamp(mx_seconds, 1u, 5u) << "\r\n"
        << "ST: " << (contains_control_chars(search_target) ? "ssdp:all" : search_target) << "\r\n\r\n";
    return oss.str();
}

Result<SsdpResponse> ssdp_parse_response(std::string_view raw_http) {
    if (raw_http.find("200 OK") == std::string_view::npos) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Not an SSDP 200 OK response", "ssdp", "parse"));
    }
    SsdpResponse r;
    std::istringstream iss{std::string(raw_http)};
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto col = line.find(':');
        if (col == std::string::npos) continue;
        std::string k = line.substr(0, col), v = line.substr(col + 1);
        while (!v.empty() && v.front() == ' ') v.erase(v.begin());
        std::transform(k.begin(), k.end(), k.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (k == "location") r.location = v;
        else if (k == "st") r.st = v;
        else if (k == "usn") r.usn = v;
        else if (k == "server") r.server = v;
    }
    return r;
}

/* ================= 6. LLDP (IEEE 802.1AB) ================= */
Result<std::vector<uint8_t>> lldp_encode(const LldpFrame& f) {
    std::vector<uint8_t> out;
    auto push_tlv = [&](uint8_t type, std::span<const uint8_t> val) -> VoidResult {
        if (val.size() > 511) return std::unexpected(Error::make(ErrorCode::InvalidArg, "LLDP TLV > 511 bytes", "lldp", "encode"));
        uint16_t hdr = static_cast<uint16_t>((static_cast<uint16_t>(type & 0x7Fu) << 9) | (val.size() & 0x1FFu));
        out.push_back(static_cast<uint8_t>(hdr >> 8));
        out.push_back(static_cast<uint8_t>(hdr & 0xFFu));
        out.insert(out.end(), val.begin(), val.end());
        return {};
    };
    /* Chassis ID (type 1, subtype 7=local) */
    std::vector<uint8_t> cid = {7u}; cid.insert(cid.end(), f.chassis_id.begin(), f.chassis_id.end());
    if (auto r = push_tlv(1, cid); !r) return std::unexpected(r.error());
    /* Port ID (type 2, subtype 7=local) */
    std::vector<uint8_t> pid = {7u}; pid.insert(pid.end(), f.port_id.begin(), f.port_id.end());
    if (auto r = push_tlv(2, pid); !r) return std::unexpected(r.error());
    /* TTL (type 3, 2 bytes BE) */
    uint8_t ttl[2] = {static_cast<uint8_t>(f.ttl_seconds >> 8), static_cast<uint8_t>(f.ttl_seconds & 0xFFu)};
    if (auto r = push_tlv(3, ttl); !r) return std::unexpected(r.error());
    if (!f.system_name.empty()) {
        std::vector<uint8_t> sn(f.system_name.begin(), f.system_name.end());
        if (auto r = push_tlv(5, sn); !r) return std::unexpected(r.error());
    }
    if (!f.system_description.empty()) {
        std::vector<uint8_t> sd(f.system_description.begin(), f.system_description.end());
        if (auto r = push_tlv(6, sd); !r) return std::unexpected(r.error());
    }
    /* End of LLDPDU (type 0, len 0) */
    out.push_back(0u); out.push_back(0u);
    return out;
}

Result<LldpFrame> lldp_decode(std::span<const uint8_t> tlvs) {
    LldpFrame f;
    size_t pos = 0;
    bool seen_end = false;
    while (pos + 2 <= tlvs.size()) {
        uint16_t hdr = static_cast<uint16_t>((tlvs[pos] << 8) | tlvs[pos + 1]);
        pos += 2;
        uint8_t type = static_cast<uint8_t>(hdr >> 9);
        uint16_t len = static_cast<uint16_t>(hdr & 0x1FFu);
        if (pos + len > tlvs.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Truncated LLDP TLV", "lldp", "decode"));
        auto val = tlvs.subspan(pos, len);
        pos += len;
        if (type == 0) { seen_end = true; break; }
        else if (type == 1 && val.size() >= 2) f.chassis_id.assign(reinterpret_cast<const char*>(val.data() + 1), val.size() - 1);
        else if (type == 2 && val.size() >= 2) f.port_id.assign(reinterpret_cast<const char*>(val.data() + 1), val.size() - 1);
        else if (type == 3 && val.size() == 2) f.ttl_seconds = static_cast<uint16_t>((val[0] << 8) | val[1]);
        else if (type == 5) f.system_name.assign(reinterpret_cast<const char*>(val.data()), val.size());
        else if (type == 6) f.system_description.assign(reinterpret_cast<const char*>(val.data()), val.size());
    }
    if (!seen_end) return std::unexpected(Error::make(ErrorCode::Protocol, "Missing LLDP End-of-LLDPDU TLV", "lldp", "decode"));
    return f;
}

} // namespace pl::proto::tier2
