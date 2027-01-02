#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/error.hpp"
#include "pl/json.hpp"

namespace pl {

/*
 * Recording & Replay subsystem:
 *  - Timestamped requests, responses, events, and fault activations with correlation IDs
 *  - Bounded retention ring, filtering, redaction, JSONL export/import (Format 1 & Format 2 rules)
 *  - Standards-compliant PCAPNG writer (network LinkType 1/101 & USB LinkType 220)
 *  - Standards-compliant btsnoop v1 writer (Bluetooth HCI H4 datalink 1002)
 */

enum class RecordDirection : uint8_t {
    Tx    = 0,
    Rx    = 1,
    Event = 2,
    Fault = 3
};

enum class RuleKind : uint8_t {
    Any      = 0,
    Digits   = 1,
    Hex      = 2,
    Values   = 3,
    Checksum = 4
};

enum class HexCase : uint8_t {
    Any   = 0,
    Upper = 1,
    Lower = 2
};

enum class ChecksumAlgorithm : uint8_t {
    Xor   = 0,
    Sum   = 1,
    Crc8  = 2,
    Crc16 = 3
};

enum class ChecksumEncoding : uint8_t {
    Binary   = 0,
    Be       = 1,
    Le       = 2,
    HexUpper = 3,
    HexLower = 4
};

enum class FillKind : uint8_t {
    None    = 0,
    Request = 1,
    Time    = 2,
    Counter = 3
};

enum class TimeFormat : uint8_t {
    Iso8601Utc    = 0, // YYYY-MM-DDTHH:MM:SSZ (20)
    HmsUtc        = 1, // HH:MM:SS (8)
    YmdUtc        = 2, // YYYY-MM-DD (10)
    YmdhmsCompact = 3, // YYYYMMDDHHMMSS (14)
    EpochS10      = 4  // 0000000000 (10)
};

struct FieldRule {
    size_t offset{0};
    size_t length{0};     // in the recording
    size_t min_length{0}; // of a field that grows, and 0 in all others
    size_t max_length{0};
    RuleKind kind{RuleKind::Any};
    HexCase hex_case{HexCase::Any};
    std::vector<std::vector<uint8_t>> values;
    bool values_as_hex{false};

    ChecksumAlgorithm checksum_alg{ChecksumAlgorithm::Crc16};
    ChecksumEncoding checksum_encoding{ChecksumEncoding::HexUpper};
    size_t cover_offset{0};
    size_t cover_length{0};
    uint16_t crc_poly{0x1021};
    uint16_t crc_init{0xFFFF};
    bool crc_ref_in{false};
    bool crc_ref_out{false};
    uint16_t crc_xor_out{0x0000};

    FillKind fill{FillKind::None};
    size_t from_offset{0};
    TimeFormat time_format{TimeFormat::Iso8601Utc};
    uint64_t count_from{0};

    /* The field ends at the byte that follows it in the recording. */
    [[nodiscard]] bool grows() const noexcept { return max_length != 0; }
    [[nodiscard]] JsonValue to_json() const;
    static Result<FieldRule> from_json(const JsonValue& j);
    [[nodiscard]] std::string describe() const;
    [[nodiscard]] bool operator==(const FieldRule&) const = default;
};

struct RuleCompareResult {
    bool ok{true};
    bool incomplete{false};
    size_t mismatch_offset{0}; // in the live message
    size_t length{0};          // of the live message, as far as it was compared
    size_t missing{0};         // bytes that the live message lacks at least
    size_t allowed_differences{0};
    std::optional<FieldRule> failed_rule;
    std::vector<uint8_t> expected_checksum;
    std::optional<FieldRule> open_field; // which grows, is long enough, and in which the live message ends
    size_t open_room{0};                 // bytes that it still takes
};

/* Whether a field that grows takes the byte. What it does not take ends it. */
[[nodiscard]] bool field_takes(const FieldRule& rule, uint8_t byte, uint8_t delimiter) noexcept;

[[nodiscard]] size_t time_format_length(TimeFormat fmt) noexcept;
[[nodiscard]] std::string format_utc_time(TimeFormat fmt, int64_t unix_seconds);
[[nodiscard]] uint8_t compute_xor(std::span<const uint8_t> data, uint8_t init = 0) noexcept;
[[nodiscard]] uint8_t compute_sum8(std::span<const uint8_t> data, uint8_t init = 0) noexcept;
[[nodiscard]] uint8_t compute_crc8(std::span<const uint8_t> data,
                                   uint8_t poly = 0x07,
                                   uint8_t init = 0x00,
                                   bool ref_in = false,
                                   bool ref_out = false,
                                   uint8_t xor_out = 0x00) noexcept;
[[nodiscard]] uint16_t compute_crc16(std::span<const uint8_t> data,
                                     uint16_t poly = 0x1021,
                                     uint16_t init = 0xFFFF,
                                     bool ref_in = false,
                                     bool ref_out = false,
                                     uint16_t xor_out = 0x0000) noexcept;
[[nodiscard]] std::vector<uint8_t> encode_checksum(const FieldRule& rule, std::span<const uint8_t> payload);

Result<std::vector<FieldRule>> parse_rules_from_json(const JsonValue& j);
VoidResult validate_entry_rules(std::span<const uint8_t> payload,
                                RecordDirection dir,
                                std::span<const FieldRule> rules,
                                bool enforce_max_rules = true);
/* Whether the ranges that the reply copies are whole in every request that the rules allow. */
VoidResult validate_request_copies(size_t request_len,
                                   std::span<const FieldRule> request_rules,
                                   std::span<const FieldRule> reply_rules);
/* The version of the file that a recording with these rules needs. */
[[nodiscard]] uint32_t format_version_for(std::span<const FieldRule> rules) noexcept;
/* The recorded message can end before `data` does: `length` says where. */
[[nodiscard]] RuleCompareResult match_with_rules(std::span<const uint8_t> expected,
                                                 std::span<const FieldRule> rules,
                                                 std::span<const uint8_t> data);
/* `data` with every field that grows as in the recording, so that both have the same offsets. */
[[nodiscard]] std::vector<uint8_t> with_recorded_fields(std::span<const uint8_t> expected,
                                                        std::span<const FieldRule> rules,
                                                        std::span<const uint8_t> data);
[[nodiscard]] RuleCompareResult check_prefix_with_rules(std::span<const uint8_t> expected,
                                                        std::span<const FieldRule> rules,
                                                        std::span<const uint8_t> prefix);
[[nodiscard]] RuleCompareResult compare_with_rules(std::span<const uint8_t> expected,
                                                   std::span<const FieldRule> rules,
                                                   std::span<const uint8_t> actual);
/* A request that matches the recorded one, and how many have been answered before it. */
struct LiveRequest {
    std::span<const uint8_t> recorded;
    std::span<const FieldRule> rules;
    std::span<const uint8_t> received;
    uint64_t answered_before{0};
};
Result<std::vector<uint8_t>> synthesize_reply(std::span<const uint8_t> recorded_reply,
                                              std::span<const FieldRule> reply_rules,
                                              const LiveRequest& request,
                                              int64_t unix_seconds,
                                              bool enforce_max_rules = true);

/* A part of a reply that came at once. */
struct MessagePiece {
    size_t bytes{0};
    int64_t after_us{0}; // since the first one

    [[nodiscard]] bool operator==(const MessagePiece&) const = default;
};

struct RecordedEntry {
    uint64_t seq{0};
    int64_t timestamp_ns{0};
    std::string correlation_id;
    std::string device_id;
    std::string transport;
    RecordDirection direction{RecordDirection::Event};
    std::string summary;
    std::vector<uint8_t> payload;
    bool redacted{false};
    std::vector<FieldRule> rules;
    std::vector<MessagePiece> pieces; // of a reply that came with pauses: all of it. Empty if nobody has looked, or if there were none

    [[nodiscard]] JsonValue to_json() const;
    static Result<RecordedEntry> from_json(const JsonValue& j);
};

struct SessionMetadata {
    uint32_t format_version{1};
    std::string target_uri;
    std::string profile_id;
    uint64_t sim_seed{42};
    std::string sdk_version;
};

struct VerifiedSession {
    SessionMetadata meta;
    std::vector<RecordedEntry> entries;
    std::string entries_sha256;
    std::string payload_sha256;
};

class TrafficRecorder {
public:
    explicit TrafficRecorder(size_t max_entries = 10000);

    static std::string sha256_hex(std::span<const uint8_t> data);

    void set_enabled(bool enabled) noexcept { enabled_ = enabled; }
    [[nodiscard]] bool enabled() const noexcept { return enabled_; }
    void set_redact_credentials(bool redact) noexcept { redact_ = redact; }

    /*
     * The timestamp is the present time unless one is given. The pieces are left out if credentials are taken out of the
     * payload, because then nobody knows where they end.
     */
    void record(std::string correlation_id,
                std::string device_id,
                std::string transport,
                RecordDirection dir,
                std::string summary,
                std::span<const uint8_t> payload = {},
                int64_t timestamp_ns = 0,
                std::vector<MessagePiece> pieces = {});

    [[nodiscard]] std::vector<RecordedEntry> filter(std::string_view transport_filter = {},
                                                    std::string_view correlation_filter = {},
                                                    uint64_t from_seq = 0,
                                                    uint64_t to_seq = UINT64_MAX) const;
    [[nodiscard]] size_t size() const;
    void clear();

    VoidResult export_jsonl(std::string_view file_path) const;
    Result<size_t> import_jsonl(std::string_view file_path);

    /* Export/import integrity-checked session JSONL with header, footer & FIPS 180-4 SHA-256 digests */
    VoidResult export_verified_jsonl(std::string_view file_path,
                                     const SessionMetadata& meta,
                                     std::string* out_entries_sha256 = nullptr,
                                     std::string* out_payload_sha256 = nullptr) const;
    /* A write that fails leaves an existing file as it was. */
    static VoidResult write_verified_jsonl(std::string_view file_path,
                                           const VerifiedSession& session,
                                           std::string* out_entries_sha256 = nullptr,
                                           std::string* out_payload_sha256 = nullptr);
    static Result<VerifiedSession> import_verified_jsonl(std::string_view file_path);
    static Result<VerifiedSession> import_verified_jsonl_text(std::string_view raw);
    /* Fails with ErrorCode::Security if the recorded bytes no longer match the footer, unless accept_edited_bytes is set. */
    static Result<VerifiedSession> seal_verified_jsonl_text(std::string_view raw, bool accept_edited_bytes = false);

    /* Export Ethernet/IP (link_type=1) or USB (link_type=220) records to PCAPNG */
    VoidResult export_pcapng(std::string_view file_path, uint16_t link_type = 1,
                             std::string_view transport_filter = {}) const;

    /* Export Bluetooth HCI records to RFC 1761 / Bluetooth SIG btsnoop v1 */
    VoidResult export_btsnoop(std::string_view file_path,
                              std::string_view transport_filter = "bluetooth") const;

private:
    mutable std::mutex mu_;
    size_t max_entries_;
    bool enabled_{true};
    bool redact_{true};
    uint64_t next_seq_{1};
    std::deque<RecordedEntry> entries_;
};

} // namespace pl
