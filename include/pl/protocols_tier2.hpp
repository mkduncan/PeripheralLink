#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/error.hpp"
#include "pl/json.hpp"

namespace pl::proto::tier2 {

/* ================= 1. TLS (OS Schannel / OpenSSL — never custom crypto) ================= */
struct TlsCapabilities {
    std::string backend;         /* "windows-schannel", "openssl", or "unavailable" */
    bool available{false};
    bool tls12_supported{false};
    bool tls13_supported{false};
    bool os_cert_store_validation{false};
    [[nodiscard]] JsonValue to_json() const;
};

struct TlsConfig {
    std::string server_name;     /* SNI + hostname verification */
    bool verify_certificate{true};
    bool allow_self_signed_lab{false}; /* Explicit opt-in for isolated test lab only */
    uint16_t min_version{0x0303}; /* TLS 1.2 */
};

TlsCapabilities query_tls_capabilities();
VoidResult validate_tls_config(const TlsConfig& cfg);

/* ================= 2. SNMPv3 (RFC 3412 Header + USM Security Parameters) ================= */
struct SnmpV3Header {
    int32_t msg_id{1};
    int32_t max_size{65507};
    uint8_t msg_flags{0x04};     /* bit0=auth, bit1=priv, bit2=reportable */
    int32_t security_model{3};   /* 3 = USM (RFC 3414) */
    std::string engine_id;
    std::string user_name;
    int32_t engine_boots{0};
    int32_t engine_time{0};
};

Result<std::vector<uint8_t>> snmpv3_encode_header(const SnmpV3Header& h);
Result<SnmpV3Header>         snmpv3_decode_header(std::span<const uint8_t> raw);

/* ================= 3. mDNS / DNS-SD (RFC 6762 / RFC 6763) ================= */
struct MdnsQuery {
    uint16_t tx_id{0};
    std::string qname;           /* e.g. "_pdl-datastream._tcp.local" */
    uint16_t qtype{12};          /* 12=PTR, 16=TXT, 33=SRV, 1=A */
    uint16_t qclass{1};          /* 1=IN */
};

Result<std::vector<uint8_t>> mdns_encode_query(const MdnsQuery& q);
Result<MdnsQuery>            mdns_decode_query(std::span<const uint8_t> pkt);

/* ================= 4. IPP (RFC 8010 / RFC 8011 Binary Encoding) ================= */
struct IppMessage {
    uint8_t version_major{2};
    uint8_t version_minor{0};
    uint16_t op_or_status{0x000B}; /* 0x000B = Get-Printer-Attributes, 0x0002 = Print-Job */
    uint32_t request_id{1};
    std::map<std::string, std::string> operation_attrs;
    std::vector<uint8_t> document_data;
};

Result<std::vector<uint8_t>> ipp_encode(const IppMessage& msg);
Result<IppMessage>           ipp_decode(std::span<const uint8_t> wire);

/* ================= 5. SSDP (UPnP M-SEARCH) ================= */
struct SsdpResponse {
    std::string location;
    std::string st;
    std::string usn;
    std::string server;
};

std::string ssdp_build_msearch(std::string_view search_target = "ssdp:all", uint32_t mx_seconds = 2);
Result<SsdpResponse> ssdp_parse_response(std::string_view raw_http);

/* ================= 6. LLDP (IEEE 802.1AB TLV Codec) ================= */
struct LldpFrame {
    std::string chassis_id;
    std::string port_id;
    uint16_t ttl_seconds{120};
    std::string system_name;
    std::string system_description;
};

Result<std::vector<uint8_t>> lldp_encode(const LldpFrame& f);
Result<LldpFrame>            lldp_decode(std::span<const uint8_t> tlvs);

} // namespace pl::proto::tier2
