#include "pl/recorder.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>

#include "pl/diagnostics.hpp"

namespace pl {
namespace {

std::string bytes_to_hex(const std::vector<uint8_t>& b) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t x : b) {
        out.push_back(kHex[x >> 4]);
        out.push_back(kHex[x & 0x0Fu]);
    }
    return out;
}

std::vector<uint8_t> hex_to_bytes(std::string_view hex) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + c - 'a';
        if (c >= 'A' && c <= 'F') return 10 + c - 'A';
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

void write_le16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

void write_le32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

void write_be32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void write_be64(std::vector<uint8_t>& out, uint64_t v) {
    write_be32(out, static_cast<uint32_t>(v >> 32));
    write_be32(out, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

} // namespace

JsonValue RecordedEntry::to_json() const {
    JsonValue j = JsonValue::object();
    j["seq"] = static_cast<int64_t>(seq);
    j["timestamp_ns"] = timestamp_ns;
    j["correlation_id"] = correlation_id;
    j["device_id"] = device_id;
    j["transport"] = transport;
    j["direction"] = static_cast<int64_t>(direction);
    j["summary"] = summary;
    j["payload_hex"] = bytes_to_hex(payload);
    j["redacted"] = redacted;
    return j;
}

Result<RecordedEntry> RecordedEntry::from_json(const JsonValue& j) {
    if (!j.is_object()) return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "RecordedEntry must be object", "recorder", "parse"));
    RecordedEntry e;
    if (auto* v = j.find("seq"); v && v->is_int()) e.seq = static_cast<uint64_t>(v->as_int());
    if (auto* v = j.find("timestamp_ns"); v && v->is_int()) e.timestamp_ns = v->as_int();
    if (auto* v = j.find("correlation_id"); v && v->is_string()) e.correlation_id = v->as_string();
    if (auto* v = j.find("device_id"); v && v->is_string()) e.device_id = v->as_string();
    if (auto* v = j.find("transport"); v && v->is_string()) e.transport = v->as_string();
    if (auto* v = j.find("direction"); v && v->is_int()) e.direction = static_cast<RecordDirection>(v->as_int());
    if (auto* v = j.find("summary"); v && v->is_string()) e.summary = v->as_string();
    if (auto* v = j.find("payload_hex"); v && v->is_string()) e.payload = hex_to_bytes(v->as_string());
    if (auto* v = j.find("redacted"); v && v->is_bool()) e.redacted = v->as_bool();
    return e;
}

TrafficRecorder::TrafficRecorder(size_t max_entries)
    : max_entries_(max_entries == 0 ? 1000 : max_entries) {}

void TrafficRecorder::record(std::string correlation_id,
                             std::string device_id,
                             std::string transport,
                             RecordDirection dir,
                             std::string summary,
                             std::span<const uint8_t> payload) {
    if (!enabled_) return;
    RecordedEntry e;
    e.timestamp_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    e.correlation_id = std::move(correlation_id);
    e.device_id = std::move(device_id);
    e.transport = std::move(transport);
    e.direction = dir;
    if (redact_) {
        std::string red = DiagnosticsBus::redact_sensitive(summary);
        e.redacted = (red != summary);
        e.summary = std::move(red);
        /* If payload looks like ASCII containing credential keywords, redact payload bytes */
        std::string as_str(reinterpret_cast<const char*>(payload.data()), payload.size());
        std::string red_pay = DiagnosticsBus::redact_sensitive(as_str);
        if (red_pay != as_str) {
            e.redacted = true;
            e.payload.assign(red_pay.begin(), red_pay.end());
        } else {
            e.payload.assign(payload.begin(), payload.end());
        }
    } else {
        e.summary = std::move(summary);
        e.payload.assign(payload.begin(), payload.end());
    }

    std::lock_guard lk(mu_);
    e.seq = next_seq_++;
    if (entries_.size() >= max_entries_) entries_.pop_front();
    entries_.push_back(std::move(e));
}

std::vector<RecordedEntry> TrafficRecorder::filter(std::string_view transport_filter,
                                                   std::string_view correlation_filter,
                                                   uint64_t from_seq,
                                                   uint64_t to_seq) const {
    std::lock_guard lk(mu_);
    std::vector<RecordedEntry> out;
    for (const auto& e : entries_) {
        if (e.seq < from_seq || e.seq > to_seq) continue;
        if (!transport_filter.empty() && e.transport != transport_filter) continue;
        if (!correlation_filter.empty() && e.correlation_id != correlation_filter) continue;
        out.push_back(e);
    }
    return out;
}

size_t TrafficRecorder::size() const {
    std::lock_guard lk(mu_);
    return entries_.size();
}

void TrafficRecorder::clear() {
    std::lock_guard lk(mu_);
    entries_.clear();
}

VoidResult TrafficRecorder::export_jsonl(std::string_view file_path) const {
    std::ofstream f{std::string(file_path), std::ios::binary};
    if (!f) return std::unexpected(Error::make(ErrorCode::Io, "Cannot open JSONL file for write", "recorder", "export_jsonl"));
    std::lock_guard lk(mu_);
    for (const auto& e : entries_) {
        f << e.to_json().dump() << "\n";
    }
    return {};
}

Result<size_t> TrafficRecorder::import_jsonl(std::string_view file_path) {
    std::ifstream f{std::string(file_path), std::ios::binary};
    if (!f) return std::unexpected(Error::make(ErrorCode::NotFound, "Cannot open JSONL file for read", "recorder", "import_jsonl"));
    size_t count = 0;
    std::string line;
    std::lock_guard lk(mu_);
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        auto j = parse_json(line);
        if (!j) return std::unexpected(j.error());
        auto e = RecordedEntry::from_json(*j);
        if (!e) return std::unexpected(e.error());
        if (entries_.size() >= max_entries_) entries_.pop_front();
        entries_.push_back(std::move(*e));
        ++count;
    }
    return count;
}

VoidResult TrafficRecorder::export_pcapng(std::string_view file_path, uint16_t link_type,
                                          std::string_view transport_filter) const {
    /*
     * Standards-compliant PCAPNG file (SHB 0x0A0D0D0A + IDB 0x00000001 + EPB 0x00000006).
     * LinkType 1 = LINKTYPE_ETHERNET, 147 = LINKTYPE_USER0, 220 = LINKTYPE_USB_LINUX_MMAPPED.
     */
    std::vector<uint8_t> out;

    /* 1. Section Header Block (28 bytes) */
    write_le32(out, 0x0A0D0D0Au); /* Block Type: SHB */
    write_le32(out, 28u);         /* Total Length */
    write_le32(out, 0x1A2B3C4Du); /* Byte-Order Magic */
    write_le16(out, 1u);          /* Major Version */
    write_le16(out, 0u);          /* Minor Version */
    write_le32(out, 0xFFFFFFFFu); /* Section Length low (-1 unspecified) */
    write_le32(out, 0xFFFFFFFFu); /* Section Length high */
    write_le32(out, 28u);         /* Trailing Total Length */

    /* 2. Interface Description Block (20 bytes) */
    write_le32(out, 0x00000001u); /* Block Type: IDB */
    write_le32(out, 20u);         /* Total Length */
    write_le16(out, link_type);   /* LinkType */
    write_le16(out, 0u);          /* Reserved */
    write_le32(out, 65535u);      /* SnapLen */
    write_le32(out, 20u);         /* Trailing Total Length */

    /* 3. Enhanced Packet Blocks */
    std::lock_guard lk(mu_);
    for (const auto& e : entries_) {
        if (!transport_filter.empty() && e.transport != transport_filter) continue;
        if (e.payload.empty()) continue;
        uint32_t cap_len = static_cast<uint32_t>(std::min<size_t>(e.payload.size(), 65535u));
        uint32_t padded = (cap_len + 3u) & ~3u;
        uint32_t block_len = 32u + padded;
        uint64_t ts_us = static_cast<uint64_t>(e.timestamp_ns > 0 ? e.timestamp_ns / 1000LL : 0LL);

        write_le32(out, 0x00000006u); /* Block Type: EPB */
        write_le32(out, block_len);
        write_le32(out, 0u);          /* Interface ID */
        write_le32(out, static_cast<uint32_t>(ts_us >> 32));
        write_le32(out, static_cast<uint32_t>(ts_us & 0xFFFFFFFFu));
        write_le32(out, cap_len);
        write_le32(out, cap_len);
        out.insert(out.end(), e.payload.begin(), e.payload.begin() + cap_len);
        out.insert(out.end(), padded - cap_len, 0u);
        write_le32(out, block_len);
    }

    std::ofstream f{std::string(file_path), std::ios::binary};
    if (!f) return std::unexpected(Error::make(ErrorCode::Io, "Cannot write PCAPNG file", "recorder", "export_pcapng"));
    f.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return {};
}

VoidResult TrafficRecorder::export_btsnoop(std::string_view file_path,
                                           std::string_view transport_filter) const {
    /*
     * RFC 1761 / Bluetooth SIG btsnoop v1 format:
     * 16-byte header: "btsnoop\0" + uint32 BE version(1) + uint32 BE datalink(1002 = HCI UART H4)
     * 24-byte record header + packet bytes
     */
    static constexpr uint64_t kBtsnoopEpochOffsetUs = 0x00DCDDB30F2F8000ULL; /* Jan 1 0000 -> Jan 1 1970 */
    std::vector<uint8_t> out;
    const char magic[8] = {'b','t','s','n','o','o','p','\0'};
    out.insert(out.end(), magic, magic + 8);
    write_be32(out, 1u);
    write_be32(out, 1002u); /* H4 */

    std::lock_guard lk(mu_);
    for (const auto& e : entries_) {
        if (!transport_filter.empty() && e.transport != transport_filter) continue;
        if (e.payload.empty()) continue;
        uint32_t len = static_cast<uint32_t>(e.payload.size());
        uint32_t flags = (e.direction == RecordDirection::Rx) ? 1u : 0u; /* bit0: 0=sent, 1=received */
        uint64_t ts_us = kBtsnoopEpochOffsetUs + static_cast<uint64_t>(e.timestamp_ns > 0 ? e.timestamp_ns / 1000LL : 0LL);

        write_be32(out, len);   /* Original length */
        write_be32(out, len);   /* Included length */
        write_be32(out, flags); /* Packet flags */
        write_be32(out, 0u);    /* Cumulative drops */
        write_be64(out, ts_us); /* Timestamp microseconds since 0 AD */
        out.insert(out.end(), e.payload.begin(), e.payload.end());
    }

    std::ofstream f{std::string(file_path), std::ios::binary};
    if (!f) return std::unexpected(Error::make(ErrorCode::Io, "Cannot write btsnoop file", "recorder", "export_btsnoop"));
    f.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return {};
}

} // namespace pl
