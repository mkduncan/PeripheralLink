#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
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
 *  - Bounded retention ring, filtering, redaction, JSONL export/import, partial replay
 *  - Standards-compliant PCAPNG writer (network LinkType 1/101 & USB LinkType 220)
 *  - Standards-compliant btsnoop v1 writer (Bluetooth HCI H4 datalink 1002)
 */

enum class RecordDirection : uint8_t {
    Tx    = 0,
    Rx    = 1,
    Event = 2,
    Fault = 3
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

    /* The timestamp is the present time unless one is given. */
    void record(std::string correlation_id,
                std::string device_id,
                std::string transport,
                RecordDirection dir,
                std::string summary,
                std::span<const uint8_t> payload = {},
                int64_t timestamp_ns = 0);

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
    static Result<VerifiedSession> import_verified_jsonl(std::string_view file_path);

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
