#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "pl/ble_provisioning.hpp"
#include "pl/protocols.hpp"
#include "pl/protocols_tier2.hpp"
#include "pl/reference_printer.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::span<const uint8_t> bytes(data, size);
    std::string_view text(reinterpret_cast<const char*>(data), size);
    static auto printer = std::make_shared<pl::ReferenceLabelPrinter>("PLREF-FUZZ2");

    /* BLE Wi-Fi Provisioning Protobuf request & response decoders + peripheral handler */
    if (auto req = pl::proto::wifi_prov_decode_request(bytes); req) {
        (void)pl::proto::wifi_prov_encode_request(*req);
    }
    if (auto rep = pl::proto::wifi_prov_decode_response(bytes); rep) {
        (void)pl::proto::wifi_prov_encode_response(*rep);
    }
    std::vector<std::vector<uint8_t>> notifs;
    (void)pl::proto::handle_wifi_prov_peripheral_write(*printer, bytes, notifs);

    /* HTTP/1.1 chunked decoder, TFTP, Telnet, LPD, SSDP */
    (void)pl::proto::http_decode_response(text);
    (void)pl::proto::tftp_decode(bytes);
    (void)pl::proto::telnet_process_stream(bytes);
    (void)pl::proto::tier2::ssdp_parse_response(text);

    pl::proto::LpdServer lpd(nullptr);
    std::vector<uint8_t> acks;
    (void)lpd.process_session(bytes, acks);
    return 0;
}
