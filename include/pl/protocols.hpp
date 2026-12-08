#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/error.hpp"
#include "pl/json.hpp"
#include "pl/reference_printer.hpp"

namespace pl::proto {

/* ================= 1. LPD / LPR (RFC 1179, port 515) ================= */
struct LpdJobResult {
    std::string queue_name;
    size_t bytes_accepted{0};
    uint8_t ack_byte{0};
};

class LpdServer {
public:
    explicit LpdServer(std::shared_ptr<ReferenceLabelPrinter> printer);
    /* Processes a full RFC 1179 session wire stream (0x02 queue, 0x02 ctrl, 0x03 data) */
    Result<LpdJobResult> process_session(std::span<const uint8_t> wire, std::vector<uint8_t>& out_acks);
    /* Builds a valid RFC 1179 print job wire sequence accepting any queue name */
    static Result<std::vector<uint8_t>> build_print_job(std::string_view queue_name,
                                                        std::string_view job_name,
                                                        std::span<const uint8_t> data);
private:
    std::shared_ptr<ReferenceLabelPrinter> printer_;
};

/* ================= 2. FTP (RFC 959, '/' path separator) ================= */
class FtpSession {
public:
    FtpSession(std::shared_ptr<ReferenceLabelPrinter> printer,
               std::string expected_user,
               std::string expected_pass);

    std::string handle_command(std::string_view raw_line,
                               std::span<const uint8_t> data_in = {},
                               std::vector<uint8_t>* data_out = nullptr);
    [[nodiscard]] bool authenticated() const noexcept { return authed_; }
    [[nodiscard]] const std::string& cwd() const noexcept { return cwd_; }

private:
    std::shared_ptr<ReferenceLabelPrinter> printer_;
    std::string expected_user_;
    std::string expected_pass_;
    std::string pending_user_;
    bool authed_{false};
    std::string cwd_{"/"};
};

/* ================= 3. TFTP (RFC 1350) ================= */
enum class TftpOp : uint16_t { RRQ = 1, WRQ = 2, DATA = 3, ACK = 4, ERR = 5 };

struct TftpPacket {
    TftpOp op{TftpOp::ERR};
    std::string filename;
    std::string mode{"octet"};
    uint16_t block_or_err{0};
    std::vector<uint8_t> data;
    std::string err_msg;
};

Result<std::vector<uint8_t>> tftp_encode(const TftpPacket& pkt);
Result<TftpPacket> tftp_decode(std::span<const uint8_t> raw);

class TftpServer {
public:
    explicit TftpServer(std::shared_ptr<ReferenceLabelPrinter> printer);
    Result<std::vector<uint8_t>> handle_packet(std::span<const uint8_t> req_pkt);
private:
    std::shared_ptr<ReferenceLabelPrinter> printer_;
    std::string active_write_file_;
    std::vector<uint8_t> active_write_buf_;
    std::vector<uint8_t> active_read_buf_;
    bool active_read_{false};
};

/* ================= 4. Telnet (RFC 854 / RFC 855 Option Negotiation) ================= */
struct TelnetProcessed {
    std::vector<uint8_t> app_data;
    std::vector<uint8_t> negotiation_reply;
    std::vector<std::pair<uint8_t, uint8_t>> negotiated_options; /* (cmd, opt) */
};

TelnetProcessed telnet_process_stream(std::span<const uint8_t> raw);
std::vector<uint8_t> telnet_build_option(uint8_t cmd, uint8_t opt);

/* ================= 5. HTTP/1.1 Configuration Client & Server ================= */
struct HttpRequest {
    std::string method{"GET"};
    std::string path{"/"};
    std::map<std::string, std::string> headers;
    std::string body;
};

struct HttpResponse {
    int status_code{200};
    std::string reason{"OK"};
    std::map<std::string, std::string> headers;
    std::string body;
    bool was_chunked{false};
    bool was_truncated{false};
};

std::string http_encode_request(const HttpRequest& req);
Result<HttpResponse> http_decode_response(std::string_view wire);
std::string http_encode_response(const ReferenceLabelPrinter::HttpReply& rep);
Result<HttpResponse> http_transact_reference(ReferenceLabelPrinter& printer, const HttpRequest& req, bool auto_retry_chunked = true);

/* ================= 6. SNMP v1 / v2c + ASN.1 BER Codec (Fuzzable!) ================= */
enum class SnmpVersion : int32_t { V1 = 0, V2c = 1 };
enum class SnmpPduType : uint8_t { GetRequest = 0xA0, GetNextRequest = 0xA1, GetResponse = 0xA2, SetRequest = 0xA3 };

struct SnmpVarBind {
    std::string oid;
    uint8_t value_tag{0x05}; /* 0x05=NULL, 0x02=INT, 0x04=OCTET_STRING, 0x06=OID */
    std::string value;
};

struct SnmpMessage {
    SnmpVersion version{SnmpVersion::V1};
    std::string community{"public"};
    SnmpPduType pdu_type{SnmpPduType::GetRequest};
    int32_t request_id{1};
    int32_t error_status{0};
    int32_t error_index{0};
    std::vector<SnmpVarBind> varbinds;
};

Result<std::vector<uint8_t>> snmp_encode(const SnmpMessage& msg);
Result<SnmpMessage> snmp_decode(std::span<const uint8_t> ber);
/* Write (SET) requests are rejected by default unless a non-empty configured_write_community is explicitly supplied and matched. */
Result<std::vector<uint8_t>> snmp_agent_handle(ReferenceLabelPrinter& printer,
                                               std::span<const uint8_t> req_ber,
                                               std::string_view configured_write_community = {});

/* ================= 7. Network Discovery (ARP + SNMP + Opt-In Bounded Active Scan) ================= */
struct NeighborEntry {
    std::string ip;
    std::string mac;
    std::string iface;
};

struct DiscoveryOptions {
    bool read_neighbor_cache{true};
    bool opt_in_active_probe{false}; /* MUST be explicitly enabled (bounded to loopback/RFC5737/RFC1918) */
    std::string subnet_cidr;         /* e.g. "127.0.0.1/32" or "192.0.2.0/24" — active scan strictly confined here */
    uint32_t max_hosts{32};          /* Hard cap 1..254 */
    uint16_t probe_port{9100};
    uint32_t probe_timeout_ms{50};   /* Bounded per-batch non-blocking connect timeout (1..2000 ms) */
    std::vector<std::string> mac_prefixes;
};

std::vector<NeighborEntry> read_os_neighbor_cache();
Result<std::vector<DeviceIdentity>> discover_network_devices(const DiscoveryOptions& opts,
                                                             ReferenceLabelPrinter* sim_target = nullptr);

/* ================= 8. Custom Protocol Toolkit (Section 8 Tier 1) ================= */
struct FramedBinaryPacket {
    uint16_t msg_type{0};
    std::vector<uint8_t> payload;
};
std::vector<uint8_t> framed_binary_encode(const FramedBinaryPacket& pkt);
Result<FramedBinaryPacket> framed_binary_decode(std::span<const uint8_t> wire);

} // namespace pl::proto
