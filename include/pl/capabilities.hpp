#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include "pl/error.hpp"
#include "pl/json.hpp"

namespace pl {

/*
 * Orthogonal capability interfaces.
 * Callers query capabilities explicitly instead of assuming a single byte-stream model.
 */

namespace cap {
inline constexpr std::string_view kDevice        = "device";
inline constexpr std::string_view kStream        = "stream";
inline constexpr std::string_view kDatagram      = "datagram";
inline constexpr std::string_view kMessage       = "message";
inline constexpr std::string_view kWriteOnlySink = "write_only_sink";
inline constexpr std::string_view kUsbEndpoint   = "usb_endpoint";
inline constexpr std::string_view kGattAttribute = "gatt_attribute";
inline constexpr std::string_view kRawFrame      = "raw_frame";
inline constexpr std::string_view kManagement    = "management";
} // namespace cap

enum class ConnectionState : uint8_t {
    Disconnected        = 0,
    Connecting          = 1,
    Probing             = 2,
    Connected           = 3,
    ConnectedUnverified = 4,
    Reconnecting        = 5,
    Closing             = 6,
    Faulted             = 7
};

inline std::string_view connection_state_name(ConnectionState s) noexcept {
    switch (s) {
        case ConnectionState::Disconnected:        return "DISCONNECTED";
        case ConnectionState::Connecting:          return "CONNECTING";
        case ConnectionState::Probing:             return "PROBING";
        case ConnectionState::Connected:           return "CONNECTED";
        case ConnectionState::ConnectedUnverified: return "CONNECTED_UNVERIFIED";
        case ConnectionState::Reconnecting:        return "RECONNECTING";
        case ConnectionState::Closing:             return "CLOSING";
        case ConnectionState::Faulted:             return "FAULTED";
    }
    return "UNKNOWN";
}

struct DeviceBinding {
    std::string scheme;          /* e.g. "usb", "printqueue", "serial", "tcp" */
    std::string locator;         /* transient OS path / port / address */
    std::string driver_binding;  /* e.g. "usbprint", "winusb", "spooler-raw", "virtual-sim" */
    std::vector<std::string> capabilities;
    FidelityLevel fidelity{FidelityLevel::V1};
    bool is_virtual{false};
    int priority{100};           /* lower = preferred; non-peripheral COM ports get >500 */
};

struct DeviceIdentity {
    std::string logical_device_id;
    std::string topology_key;
    std::string transport_kind;
    std::string display_name;
    std::string manufacturer;
    std::string model;
    std::string serial_number;
    std::vector<std::string> previous_serial_numbers; /* reboot continuity (Section 9.3) */
    uint16_t usb_vid{0};
    uint16_t usb_pid{0};
    std::string ieee1284_id;
    std::string snmp_sys_object_id;
    std::string mac_address;
    std::string bt_address;
    bool is_virtual{false};
    bool is_bluetooth_serial{false};
    bool is_non_peripheral_port{false};
    FidelityLevel fidelity{FidelityLevel::V1};
    std::vector<DeviceBinding> bindings;

    [[nodiscard]] JsonValue to_json() const;
};

/* Deduplicates multiple OS driver bindings for the same physical/virtual unit (Section 3.1 & 9.3) */
std::vector<DeviceIdentity> deduplicate_devices(std::vector<DeviceIdentity> raw_devices);

enum class DeviceEventKind : uint8_t {
    StateChanged,
    Arrived,
    Removed,
    ReenumeratedIdentityChanged,
    ErrorObserved
};

struct DeviceEvent {
    DeviceEventKind kind{DeviceEventKind::StateChanged};
    std::string logical_device_id;
    std::string detail;
    int64_t timestamp_ns{0};
};

class ICapability {
public:
    virtual ~ICapability() = default;
    [[nodiscard]] virtual std::string_view capability_name() const noexcept = 0;
};

class IStream : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kStream; }
    virtual Result<size_t> write(std::span<const std::byte> data, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual Result<size_t> read(std::span<std::byte> buf, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual VoidResult drain(Deadline deadline, std::stop_token stop = {}) = 0;
    virtual VoidResult flush() = 0;
    virtual Result<size_t> available_bytes() const = 0;
};

class IDatagram : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kDatagram; }
    virtual Result<size_t> send_to(std::span<const std::byte> data, std::string_view peer, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual Result<std::pair<size_t, std::string>> recv_from(std::span<std::byte> buf, Deadline deadline, std::stop_token stop = {}) = 0;
    [[nodiscard]] virtual size_t max_datagram_size() const noexcept = 0;
};

struct MessageRequest {
    JsonValue metadata;
    std::vector<std::byte> body;
};

struct MessageResponse {
    JsonValue metadata;
    std::vector<std::byte> body;
    bool truncated{false};
};

class IMessage : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kMessage; }
    virtual Result<MessageResponse> transact(const MessageRequest& req, Deadline deadline, std::stop_token stop = {}) = 0;
};

/* Explicitly typed write-only sink — callers cannot invoke read() on it (Section 9.1) */
class IWriteOnlySink : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kWriteOnlySink; }
    virtual Result<size_t> write_sink(std::span<const std::byte> data, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual VoidResult drain_sink(Deadline deadline, std::stop_token stop = {}) = 0;
};

struct UsbControlSetup {
    uint8_t bm_request_type{0};
    uint8_t b_request{0};
    uint16_t w_value{0};
    uint16_t w_index{0};
    uint16_t w_length{0};
};

class IUsbEndpoint : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kUsbEndpoint; }
    virtual Result<JsonValue> descriptors() const = 0;
    virtual VoidResult claim_interface(uint8_t iface_num, uint8_t alt_setting = 0) = 0;
    virtual VoidResult release_interface(uint8_t iface_num) = 0;
    virtual Result<size_t> control_transfer(const UsbControlSetup& setup, std::span<std::byte> data, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual Result<size_t> bulk_transfer(uint8_t endpoint, std::span<std::byte> data, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual Result<size_t> interrupt_transfer(uint8_t endpoint, std::span<std::byte> data, Deadline deadline, std::stop_token stop = {}) = 0;
    virtual VoidResult clear_halt(uint8_t endpoint) = 0;
};

struct GattSecurityState {
    uint32_t security_level{1}; /* 1=None, 2=Unauth+Enc (JustWorks), 3=Auth+Enc (MITM), 4=LESC Auth */
    bool encrypted{false};
    bool authenticated{false};
    bool bonded{false};
};

struct GattNotification {
    std::string characteristic_uuid;
    std::vector<std::byte> payload;
};

class IGattAttribute : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kGattAttribute; }
    virtual Result<JsonValue> discover_services(Deadline deadline) = 0;
    virtual Result<std::vector<std::byte>> read_char(std::string_view service_uuid, std::string_view char_uuid, Deadline deadline) = 0;
    virtual VoidResult write_char(std::string_view service_uuid, std::string_view char_uuid,
                                  std::span<const std::byte> data, bool with_response, Deadline deadline) = 0;
    virtual Result<GattNotification> poll_notification(Deadline deadline, std::stop_token stop = {}) = 0;
    virtual Result<GattSecurityState> security_state() const = 0;
    virtual VoidResult replace_bond(Deadline deadline) = 0;
    [[nodiscard]] virtual uint16_t gatt_mtu() const noexcept = 0;
};

class IRawFrame : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kRawFrame; }
    virtual VoidResult send_frame(std::span<const std::byte> frame, uint16_t vlan_tci, Deadline deadline) = 0;
    virtual Result<std::pair<std::vector<std::byte>, uint16_t>> recv_frame(Deadline deadline, std::stop_token stop = {}) = 0;
    [[nodiscard]] virtual uint32_t frame_mtu() const noexcept = 0;
};

class IManagement : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kManagement; }
    virtual Result<JsonValue> query(std::string_view action, const JsonValue& args, Deadline deadline) = 0;
};

class IDevice : public ICapability {
public:
    [[nodiscard]] std::string_view capability_name() const noexcept override { return cap::kDevice; }
    [[nodiscard]] virtual const DeviceIdentity& identity() const noexcept = 0;
    [[nodiscard]] virtual ConnectionState state() const noexcept = 0;
    [[nodiscard]] virtual std::vector<std::string> capabilities() const = 0;

    virtual VoidResult open(Deadline deadline, std::stop_token stop = {}) = 0;
    virtual VoidResult close() = 0;
    virtual VoidResult reset(Deadline deadline) = 0;

    virtual ICapability* query_capability(std::string_view name) noexcept = 0;

    template <typename CapT>
    CapT* as(std::string_view name) noexcept {
        return dynamic_cast<CapT*>(query_capability(name));
    }

    IStream* as_stream() noexcept { return as<IStream>(cap::kStream); }
    IDatagram* as_datagram() noexcept { return as<IDatagram>(cap::kDatagram); }
    IMessage* as_message() noexcept { return as<IMessage>(cap::kMessage); }
    IWriteOnlySink* as_sink() noexcept { return as<IWriteOnlySink>(cap::kWriteOnlySink); }
    IUsbEndpoint* as_usb() noexcept { return as<IUsbEndpoint>(cap::kUsbEndpoint); }
    IGattAttribute* as_gatt() noexcept { return as<IGattAttribute>(cap::kGattAttribute); }
    IRawFrame* as_raw_frame() noexcept { return as<IRawFrame>(cap::kRawFrame); }
    IManagement* as_management() noexcept { return as<IManagement>(cap::kManagement); }
};

using DevicePtr = std::unique_ptr<IDevice>;

} // namespace pl
