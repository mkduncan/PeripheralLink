#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/error.hpp"
#include "pl/json.hpp"
#include "pl/reference_printer.hpp"

namespace pl::proto {

/*
 * Nordic Semiconductor Publicly Documented BLE Wi-Fi Provisioning Service
 * (from public nRF Connect SDK documentation).
 *
 * Service UUID:       14387800-130c-49e7-b877-2881c89cb258
 * Version Char:       14387801-130c-49e7-b877-2881c89cb258
 * Control Point Char: 14387802-130c-49e7-b877-2881c89cb258 (Write + Indicate/Notify)
 * Data Out Char:      14387803-130c-49e7-b877-2881c89cb258 (Notify)
 *
 * Security Warning:
 * Pairing without authentication (JustWorks, Security Level 2) encrypts over-the-air
 * traffic against passive eavesdroppers ONLY and does NOT prevent MITM attacks,
 * exposing Wi-Fi credentials to an active attacker. Always surface security_level
 * and unauthenticated_warning to the caller!
 */

inline constexpr std::string_view kNordicWifiProvServiceUuid = "14387800-130c-49e7-b877-2881c89cb258";
inline constexpr std::string_view kNordicWifiProvVersionUuid = "14387801-130c-49e7-b877-2881c89cb258";
inline constexpr std::string_view kNordicWifiProvCtrlPtUuid  = "14387802-130c-49e7-b877-2881c89cb258";
inline constexpr std::string_view kNordicWifiProvDataOutUuid = "14387803-130c-49e7-b877-2881c89cb258";

enum class WifiProvOpCode : uint32_t {
    GetStatus    = 0,
    StartScan    = 1,
    StopScan     = 2,
    SetConfig    = 3,
    ForgetConfig = 4
};

enum class WifiProvStatus : uint32_t {
    Success         = 0,
    InvalidArgument = 1,
    InvalidProto    = 2,
    InternalError   = 3
};

struct WifiScanRecord {
    std::string ssid;
    std::string bssid;
    uint32_t security_type{3}; /* 0=Open, 1=WEP, 2=WPA, 3=WPA2-PSK, 4=WPA3-SAE */
    int32_t rssi_dbm{-50};
    uint32_t channel{6};
    [[nodiscard]] JsonValue to_json() const;
};

struct WifiProvRequest {
    WifiProvOpCode op_code{WifiProvOpCode::GetStatus};
    std::string ssid;
    std::string passphrase;
    uint32_t security_type{3};
    bool volatile_memory{false};
};

struct WifiProvResponse {
    WifiProvOpCode request_op_code{WifiProvOpCode::GetStatus};
    WifiProvStatus status{WifiProvStatus::Success};
    bool provisioned{false};
    bool wifi_connected{false};
    std::string ssid;
    std::string ip_address;
    std::vector<WifiScanRecord> scan_results;
    uint32_t security_level{2};
    bool unauthenticated_link_warning{true};

    [[nodiscard]] JsonValue to_json() const;
};

/* Bounded Protobuf wire codec (zero external protobuf runtime; directly fuzzable!) */
Result<std::vector<uint8_t>> wifi_prov_encode_request(const WifiProvRequest& req);
Result<WifiProvRequest>      wifi_prov_decode_request(std::span<const uint8_t> proto_bytes);
Result<std::vector<uint8_t>> wifi_prov_encode_response(const WifiProvResponse& resp);
Result<WifiProvResponse>     wifi_prov_decode_response(std::span<const uint8_t> proto_bytes);

/* Advertisement service-data flag decoder (Section 3.5: provisioned & Wi-Fi connected) */
struct BleProvAdvFlags {
    bool provisioned{false};
    bool wifi_connected{false};
    uint8_t protocol_version{1};
};
BleProvAdvFlags parse_wifi_prov_adv_flags(uint8_t flags_byte);

/* Reusable high-level provisioning client operating over any IGattAttribute transport */
class BleWifiProvisioningClient {
public:
    explicit BleWifiProvisioningClient(IGattAttribute& gatt);

    Result<WifiProvResponse> get_status(Deadline deadline);
    Result<WifiProvResponse> scan_networks(Deadline deadline);
    Result<WifiProvResponse> set_config(std::string_view ssid, std::string_view passphrase,
                                        uint32_t security_type, Deadline deadline);
    Result<WifiProvResponse> forget_config(Deadline deadline);

private:
    Result<WifiProvResponse> transact(const WifiProvRequest& req, Deadline deadline);
    IGattAttribute& gatt_;
};

/* Peripheral-side handler wired to ReferenceLabelPrinter shared Wi-Fi state */
std::vector<uint8_t> handle_wifi_prov_peripheral_write(ReferenceLabelPrinter& printer,
                                                       std::span<const uint8_t> req_proto,
                                                       std::vector<std::vector<uint8_t>>& out_data_notifs);

} // namespace pl::proto
