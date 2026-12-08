#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/error.hpp"
#include "pl/json.hpp"
#include "pl/profile.hpp"
#include "pl/simulator.hpp"

namespace pl {

/*
 * Reference Generic Label Printer Model (PL-REF-LP1) & PLDL Command Engine
 * (Synthetic reference device and compatibility baseline traits).
 *
 * One instance maintains unified state shared across USB, Serial, Parallel,
 * Raw TCP, LPD, FTP, TFTP, Telnet, HTTP, SNMP, Bluetooth Classic SPP, and
 * BLE Wi-Fi Provisioning. Every Section 3 trait is toggleable.
 */

struct ReferencePrinterTraits {
    /* Section 3.1 USB */
    bool usb_stall_soft_reset{false};
    uint32_t usb_post_enum_silence_ms{0};
    bool usb_cdc_alt_personality{false};
    bool usb_multi_binding_sim{true};

    /* Section 3.2 Serial */
    bool serial_floating_cts_deadlock{false};
    bool serial_wrong_line_settings{false};
    SerialSettings serial_expected_settings{115200, 8, 1, 'N', "none", false, false};
    bool serial_send_only_silent{false};
    uint32_t serial_bt_slow_open_ms{0};

    /* Section 3.3 Parallel */
    bool parallel_stuck_busy{false};

    /* Section 3.4 Network */
    bool tcp_single_connection_only{false};
    uint32_t http_fixed_buffer_bytes{0}; /* 0 = unlimited; e.g. 256 truncates non-chunked HTTP */
    bool net_dhcp_address_change{false};

    /* Section 3.5 Bluetooth LE */
    bool ble_require_encryption{true};
    bool ble_stale_bond_fault{false};

    /* Section 3.6 Session */
    bool session_echo_commands{false};
    LineEnding session_line_ending{LineEnding::CRLF};
    bool session_unsolicited_events{false};
    uint32_t session_reply_delay_ms{0};
    bool fw_reboot_new_serial{false};
};

struct StoredObject {
    std::string name;
    std::vector<uint8_t> data;
    uint32_t crc32{0};
};

struct WifiProvisionState {
    bool provisioned{false};
    bool connected{false};
    std::string ssid;
    std::string ip_address{"192.0.2.10"};
    uint32_t security_type{3}; /* WPA2-PSK */
    int32_t rssi_dbm{-48};
    uint32_t last_error{0};
};

struct PrinterResponse {
    std::vector<uint8_t> bytes;
    bool triggered_reboot{false};
    uint32_t suggested_delay_ms{0};
};

class ReferenceLabelPrinter {
public:
    explicit ReferenceLabelPrinter(std::string serial_number = "PLREF-000001");

    /* Feed arbitrary bytes from any named interface ("serial", "tcp", "usb", "parallel", "lpd", "telnet", "http", "bt") */
    PrinterResponse feed_bytes(std::string_view interface_name, std::span<const uint8_t> input);

    /* Direct command execution (returns formatted reply using active line ending) */
    PrinterResponse execute_line(std::string_view interface_name, std::string_view line);

    /* USB Printer Class control requests (Section 3.1) */
    Result<std::vector<uint8_t>> usb_get_device_id() const;
    Result<uint8_t> usb_get_port_status() const;
    VoidResult usb_soft_reset();

    /* Parallel status register byte (Section 3.3) */
    uint8_t parallel_status_byte() const;

    /* SNMP MIB access (RFC 1213 + RFC 5612 Enterprise 32473) */
    Result<std::string> snmp_get(std::string_view oid) const;
    Result<std::pair<std::string, std::string>> snmp_get_next(std::string_view oid) const;
    VoidResult snmp_set(std::string_view oid, std::string_view value);

    /* HTTP configuration endpoint handler (supports fixed-buffer truncation vs chunked) */
    struct HttpReply {
        int status_code{200};
        std::string content_type{"text/plain"};
        std::string body;
        bool chunked{false};
        bool truncated{false};
    };
    HttpReply handle_http(std::string_view method, std::string_view path,
                          std::string_view body, bool client_requested_chunked);

    /* Stored objects (shared with FTP/TFTP and PLDL @PUT/@LIST/@DEL) */
    std::vector<StoredObject> list_objects() const;
    Result<StoredObject> get_object(std::string_view name) const;
    VoidResult put_object(std::string_view name, std::span<const uint8_t> data);
    VoidResult delete_object(std::string_view name);

    /* Wi-Fi provisioning state (shared with BLE Wi-Fi Provisioning Service) */
    WifiProvisionState wifi_state() const;
    void set_wifi_config(std::string ssid, std::string passphrase, uint32_t security_type);
    void forget_wifi_config();
    uint8_t ble_advertisement_flags() const; /* bit0=provisioned, bit1=wifi_connected */

    /* Unsolicited event injection & draining */
    void push_unsolicited_event(std::string event_body);
    std::vector<std::string> drain_unsolicited();

    /* State & trait configuration */
    ReferencePrinterTraits traits() const;
    void set_traits(const ReferencePrinterTraits& t);
    void set_paper_out(bool out);
    void set_cover_open(bool open);
    void set_variable(std::string key, std::string value);
    std::string get_variable(std::string_view key) const;
    std::string serial_number() const;
    std::string firmware_version() const;
    uint64_t jobs_completed() const;
    uint64_t labels_printed() const;
    std::string ieee1284_device_id() const;

    JsonValue snapshot() const;
    void restore(const JsonValue& j);

    static uint32_t crc32_ieee(std::span<const uint8_t> data);

private:
    struct InterfaceRxState {
        std::string line_buf;
        bool skip_lf_after_cr{false};
        bool in_binary_put{false};
        std::string put_name;
        size_t expected_bin_len{0};
        bool is_fw_download{false};
        uint32_t expected_fw_crc{0};
        std::vector<uint8_t> bin_buf;
    };

    std::string process_command_locked(std::string_view iface, std::string_view cmd, bool& out_reboot);
    std::string format_reply_locked(std::string_view cmd, const std::string& reply_body) const;

    mutable std::mutex mu_;
    std::string manufacturer_{"PeripheralLink Reference Lab"};
    std::string model_{"PL-REF-LP1"};
    std::string serial_number_{"PLREF-000001"};
    std::string firmware_version_{"1.0.0"};
    uint32_t serial_generation_{1};
    bool paper_out_{false};
    bool cover_open_{false};
    uint64_t jobs_completed_{0};
    uint64_t labels_printed_{0};
    ReferencePrinterTraits traits_;
    std::map<std::string, std::string, std::less<>> vars_;
    std::map<std::string, StoredObject, std::less<>> objects_;
    std::map<std::string, InterfaceRxState, std::less<>> iface_rx_;
    std::deque<std::string> unsolicited_;
    WifiProvisionState wifi_;
};

} // namespace pl
