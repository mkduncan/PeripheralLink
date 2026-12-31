#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/error.hpp"
#include "pl/json.hpp"
#include "pl/reply_framing.hpp"

namespace pl {

enum class LineEnding : uint8_t {
    CR,
    LF,
    CRLF
};

inline std::string_view line_ending_bytes(LineEnding le) noexcept {
    switch (le) {
        case LineEnding::CR:   return "\r";
        case LineEnding::LF:   return "\n";
        case LineEnding::CRLF: return "\r\n";
    }
    return "\r\n";
}

struct SerialSettings {
    uint32_t baud_rate{115200};
    uint8_t data_bits{8};
    uint8_t stop_bits{1};      /* 1, 2 (15 = 1.5) */
    char parity{'N'};          /* 'N', 'E', 'O', 'M', 'S' */
    std::string flow_control{"none"}; /* "none", "rtscts", "dtrdsr", "xonxoff" */
    bool rs485{false};
    bool half_duplex{false};

    [[nodiscard]] std::string format() const;
    [[nodiscard]] JsonValue to_json() const;
    static Result<SerialSettings> from_json(const JsonValue& j);
};

struct ProfileIdentificationRules {
    std::vector<std::pair<uint16_t, uint16_t>> usb_vid_pids;
    std::vector<uint8_t> usb_classes;
    std::vector<std::string> ieee1284_patterns;
    std::vector<std::string> friendly_name_patterns;
    std::vector<std::string> snmp_enterprise_arcs;
    std::vector<std::string> snmp_descr_patterns;
    std::vector<std::string> mac_prefixes;
    std::vector<std::string> ble_service_uuids;
    std::vector<std::string> ble_name_patterns;
};

struct ProfileSessionConfig {
    LineEnding line_ending{LineEnding::CRLF};
    uint32_t idle_gap_ms{50};
    uint32_t reply_hard_cap_ms{2000};
    bool echo_enabled{false};
    std::string probe_command{"@ID?"};
    std::string probe_reply_pattern{".+"};
    std::string liveness_command{"@STAT?"};
    uint32_t liveness_interval_ms{5000};
    uint32_t download_chunk_bytes{1024};
    uint32_t download_pace_ms{0};
    uint32_t reboot_wait_ms{500};
    std::string unsolicited_prefix{"!EVENT "};
    ReplyFraming reply_framing{}; /* where a reply ends if not with a pause */
    uint32_t first_byte_timeout_ms{0}; /* 0 = auto: min(reply_hard_cap_ms, max(idle_gap_ms * 4, 200)) */
};

struct ProfileHttpMapping {
    bool enabled{false};
    std::string base_path{"/cmd"};
    std::string method{"POST"};
    std::string command_field{"cmd"};
    bool request_chunked{true};
    std::string chunked_header_name{"X-Chunked"};
    std::string chunked_header_value{"1"};
};

struct DeviceProfile {
    std::string schema_version{"1.0.0"};
    std::string profile_id;
    std::string name;
    std::string description;
    bool is_generic{false};

    ProfileIdentificationRules identification;
    SerialSettings default_serial;
    std::vector<SerialSettings> serial_sweep_candidates;
    uint16_t default_tcp_port{9100};
    uint16_t default_lpd_port{515};
    uint16_t default_http_port{80};
    uint16_t default_snmp_port{161};
    uint32_t connect_timeout_ms{3000};
    uint32_t io_timeout_ms{2000};

    ProfileSessionConfig session;
    ProfileHttpMapping http_mapping;

    [[nodiscard]] bool matches(const DeviceIdentity& dev) const;
    [[nodiscard]] JsonValue to_json() const;
    static Result<DeviceProfile> from_json(const JsonValue& j, const JsonValue* schema = nullptr);
};

class ProfileStore {
public:
    void set_schema(JsonValue schema) { schema_ = std::move(schema); }
    VoidResult load_schema_file(std::string_view path);

    Result<std::string> load_profile_json(std::string_view json_text);
    Result<std::string> load_profile_file(std::string_view path);
    void register_builtin_profiles();

    [[nodiscard]] Result<DeviceProfile> get(std::string_view profile_id) const;
    [[nodiscard]] std::vector<DeviceProfile> list() const;
    [[nodiscard]] std::optional<DeviceProfile> match_best(const DeviceIdentity& dev) const;

private:
    JsonValue schema_;
    std::map<std::string, DeviceProfile, std::less<>> profiles_;
};

} // namespace pl
