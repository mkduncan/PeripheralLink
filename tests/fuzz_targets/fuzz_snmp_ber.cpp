#include <cstddef>
#include <cstdint>
#include <span>

#include "pl/protocols.hpp"
#include "pl/protocols_tier2.hpp"
#include "pl/reference_printer.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::span<const uint8_t> bytes(data, size);
    static pl::ReferenceLabelPrinter printer("PLREF-FUZZ");

    /* SNMP v1/v2c ASN.1 BER decoder & agent handler */
    if (auto dec = pl::proto::snmp_decode(bytes); dec) {
        (void)pl::proto::snmp_encode(*dec);
    }
    (void)pl::proto::snmp_agent_handle(printer, bytes);

    /* Tier 2 binary codecs: SNMPv3, mDNS, IPP, LLDP, Framed Binary */
    if (auto s3 = pl::proto::tier2::snmpv3_decode_header(bytes); s3) {
        (void)pl::proto::tier2::snmpv3_encode_header(*s3);
    }
    (void)pl::proto::tier2::mdns_decode_query(bytes);
    (void)pl::proto::tier2::ipp_decode(bytes);
    (void)pl::proto::tier2::lldp_decode(bytes);
    (void)pl::proto::framed_binary_decode(bytes);
    return 0;
}
