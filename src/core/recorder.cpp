#include "pl/recorder.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>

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

bool is_lower_hex_64(std::string_view s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool hex_to_bytes_strict(std::string_view hex, std::vector<uint8_t>& out) {
    if ((hex.size() & 1u) != 0) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + c - 'a';
        if (c >= 'A' && c <= 'F') return 10 + c - 'A';
        return -1;
    };
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

inline uint32_t rotr32(uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32u - n));
}

/* Self-contained FIPS 180-4 SHA-256 (zero third-party dependencies). */
std::string sha256_hex_impl(const uint8_t* data, size_t len) {
    static constexpr uint32_t kRound[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    std::array<uint32_t, 8> h = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    std::vector<uint8_t> msg;
    msg.reserve(len + 72);
    if (len > 0 && data) msg.insert(msg.end(), data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0x00u);
    write_be64(msg, bit_len);

    uint32_t w[64] = {};
    for (size_t off = 0; off < msg.size(); off += 64u) {
        for (size_t i = 0; i < 16u; ++i) {
            size_t j = off + i * 4u;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2]) << 8) |
                   static_cast<uint32_t>(msg[j + 3]);
        }
        for (size_t i = 16u; i < 64u; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0; i < 64u; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + kRound[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::vector<uint8_t> digest;
    digest.reserve(32);
    for (uint32_t word : h) write_be32(digest, word);
    return bytes_to_hex(digest);
}

std::string compute_payload_sha256(const std::vector<RecordedEntry>& entries) {
    std::vector<uint8_t> buf;
    for (const auto& e : entries) {
        buf.push_back(static_cast<uint8_t>(e.direction));
        write_be32(buf, static_cast<uint32_t>(e.payload.size()));
        buf.insert(buf.end(), e.payload.begin(), e.payload.end());
    }
    return sha256_hex_impl(buf.data(), buf.size());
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

std::string TrafficRecorder::sha256_hex(std::span<const uint8_t> data) {
    return sha256_hex_impl(data.data(), data.size());
}

void TrafficRecorder::record(std::string correlation_id,
                             std::string device_id,
                             std::string transport,
                             RecordDirection dir,
                             std::string summary,
                             std::span<const uint8_t> payload,
                             int64_t timestamp_ns) {
    if (!enabled_) return;
    RecordedEntry e;
    e.timestamp_ns = timestamp_ns != 0 ? timestamp_ns : std::chrono::duration_cast<std::chrono::nanoseconds>(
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

VoidResult TrafficRecorder::export_verified_jsonl(std::string_view file_path,
                                                  const SessionMetadata& meta,
                                                  std::string* out_entries_sha256,
                                                  std::string* out_payload_sha256) const {
    if (meta.format_version != 1 || meta.target_uri.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid session metadata", "recorder", "export_verified_jsonl"));
    }
    std::vector<RecordedEntry> snap;
    {
        std::lock_guard lk(mu_);
        snap.assign(entries_.begin(), entries_.end());
    }

    JsonValue hdr = JsonValue::object();
    hdr["record_type"] = "pl_session_header";
    hdr["format_version"] = static_cast<int64_t>(meta.format_version);
    hdr["target_uri"] = meta.target_uri;
    hdr["profile_id"] = meta.profile_id;
    hdr["sim_seed"] = static_cast<int64_t>(meta.sim_seed);
    hdr["sdk_version"] = meta.sdk_version;

    std::string body;
    body += hdr.dump();
    body.push_back('\n');
    for (const auto& e : snap) {
        body += e.to_json().dump();
        body.push_back('\n');
    }

    std::string entries_sha = sha256_hex_impl(reinterpret_cast<const uint8_t*>(body.data()), body.size());
    std::string payload_sha = compute_payload_sha256(snap);

    JsonValue ftr = JsonValue::object();
    ftr["record_type"] = "pl_session_footer";
    ftr["entry_count"] = static_cast<int64_t>(snap.size());
    ftr["entries_sha256"] = entries_sha;
    ftr["payload_sha256"] = payload_sha;

    std::ofstream f{std::string(file_path), std::ios::binary | std::ios::trunc};
    if (!f) {
        return std::unexpected(Error::make(ErrorCode::Io, "Cannot open verified JSONL file for write", "recorder", "export_verified_jsonl"));
    }
    f.write(body.data(), static_cast<std::streamsize>(body.size()));
    std::string ftr_line = ftr.dump();
    ftr_line.push_back('\n');
    f.write(ftr_line.data(), static_cast<std::streamsize>(ftr_line.size()));
    f.flush();
    if (!f) {
        return std::unexpected(Error::make(ErrorCode::Io, "Failed writing verified JSONL file", "recorder", "export_verified_jsonl"));
    }

    if (out_entries_sha256) *out_entries_sha256 = entries_sha;
    if (out_payload_sha256) *out_payload_sha256 = payload_sha;
    return {};
}

Result<VerifiedSession> TrafficRecorder::import_verified_jsonl(std::string_view file_path) {
    std::ifstream f{std::string(file_path), std::ios::binary};
    if (!f) {
        return std::unexpected(Error::make(ErrorCode::NotFound, "Cannot open verified JSONL file for read", "recorder", "import_verified_jsonl"));
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string raw = ss.str();
    if (raw.empty()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Recording file is empty", "recorder", "import_verified_jsonl"));
    }
    if (raw.back() == '\n') raw.pop_back();

    std::vector<std::string> lines;
    size_t start = 0;
    while (true) {
        size_t nl = raw.find('\n', start);
        std::string line = (nl == std::string::npos) ? raw.substr(start) : raw.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unexpected CR line ending in verified JSONL", "recorder", "import_verified_jsonl"));
        }
        if (line.empty()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Empty line in verified JSONL recording", "recorder", "import_verified_jsonl"));
        }
        lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    if (lines.size() < 2) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Recording missing header or footer", "recorder", "import_verified_jsonl"));
    }

    auto hdr_j = parse_json(lines.front());
    if (!hdr_j || !hdr_j->is_object()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid session header JSON", "recorder", "import_verified_jsonl"));
    }
    auto* hdr_rt = hdr_j->find("record_type");
    auto* hdr_ver = hdr_j->find("format_version");
    auto* hdr_uri = hdr_j->find("target_uri");
    if (!hdr_rt || !hdr_rt->is_string() || hdr_rt->as_string() != "pl_session_header" ||
        !hdr_ver || !hdr_ver->is_int() || hdr_ver->as_int() != 1 ||
        !hdr_uri || !hdr_uri->is_string() || hdr_uri->as_string().empty()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed or unsupported session header", "recorder", "import_verified_jsonl"));
    }

    auto ftr_j = parse_json(lines.back());
    if (!ftr_j || !ftr_j->is_object()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid session footer JSON", "recorder", "import_verified_jsonl"));
    }
    auto* ftr_rt = ftr_j->find("record_type");
    auto* ftr_cnt = ftr_j->find("entry_count");
    auto* ftr_esha = ftr_j->find("entries_sha256");
    auto* ftr_psha = ftr_j->find("payload_sha256");
    if (!ftr_rt || !ftr_rt->is_string() || ftr_rt->as_string() != "pl_session_footer" ||
        !ftr_cnt || !ftr_cnt->is_int() || ftr_cnt->as_int() < 0 ||
        !ftr_esha || !ftr_esha->is_string() || !is_lower_hex_64(ftr_esha->as_string()) ||
        !ftr_psha || !ftr_psha->is_string() || !is_lower_hex_64(ftr_psha->as_string())) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed session footer or SHA-256 field", "recorder", "import_verified_jsonl"));
    }

    std::string body;
    for (size_t i = 0; i + 1 < lines.size(); ++i) {
        body += lines[i];
        body.push_back('\n');
    }
    std::string actual_esha = sha256_hex_impl(reinterpret_cast<const uint8_t*>(body.data()), body.size());
    if (actual_esha != ftr_esha->as_string()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Session entries_sha256 mismatch (tampered recording)", "recorder", "import_verified_jsonl"));
    }

    size_t entry_lines = lines.size() - 2;
    if (static_cast<size_t>(ftr_cnt->as_int()) != entry_lines) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Session entry_count mismatch", "recorder", "import_verified_jsonl"));
    }

    VerifiedSession out;
    out.meta.format_version = 1;
    out.meta.target_uri = hdr_uri->as_string();
    if (auto* v = hdr_j->find("profile_id"); v && v->is_string()) out.meta.profile_id = v->as_string();
    if (auto* v = hdr_j->find("sim_seed"); v && v->is_int() && v->as_int() >= 0) out.meta.sim_seed = static_cast<uint64_t>(v->as_int());
    if (auto* v = hdr_j->find("sdk_version"); v && v->is_string()) out.meta.sdk_version = v->as_string();
    out.entries_sha256 = actual_esha;

    uint64_t prev_seq = 0;
    out.entries.reserve(entry_lines);
    for (size_t i = 1; i + 1 < lines.size(); ++i) {
        auto ej = parse_json(lines[i]);
        if (!ej || !ej->is_object()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid entry JSON in recording", "recorder", "import_verified_jsonl"));
        }
        if (ej->find("record_type") != nullptr) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unexpected record_type inside entry list", "recorder", "import_verified_jsonl"));
        }
        auto* dv = ej->find("direction");
        if (!dv || !dv->is_int() || dv->as_int() < 0 || dv->as_int() > 3) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid direction in recorded entry", "recorder", "import_verified_jsonl"));
        }
        auto* pv = ej->find("payload_hex");
        if (!pv || !pv->is_string()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Missing payload_hex in recorded entry", "recorder", "import_verified_jsonl"));
        }
        std::vector<uint8_t> strict_payload;
        if (!hex_to_bytes_strict(pv->as_string(), strict_payload)) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid hex in payload_hex", "recorder", "import_verified_jsonl"));
        }
        auto e = RecordedEntry::from_json(*ej);
        if (!e) return std::unexpected(e.error());
        e->payload = std::move(strict_payload);
        if (i > 1 && e->seq <= prev_seq) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Non-monotonic seq in recorded entry", "recorder", "import_verified_jsonl"));
        }
        prev_seq = e->seq;
        out.entries.push_back(std::move(*e));
    }

    std::string actual_psha = compute_payload_sha256(out.entries);
    if (actual_psha != ftr_psha->as_string()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Session payload_sha256 mismatch (tampered payload)", "recorder", "import_verified_jsonl"));
    }
    out.payload_sha256 = actual_psha;
    return out;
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
