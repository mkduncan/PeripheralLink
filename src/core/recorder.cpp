#include "pl/recorder.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <new>
#include <stdexcept>
#include <system_error>

#ifdef __APPLE__
  #include <malloc/malloc.h>
#endif

#include "pl/diagnostics.hpp"
#include "pl/recording_limits.hpp"
#include "replace_file.hpp"

namespace pl {
namespace {

void append_hex(std::string& out, std::span<const uint8_t> b) {
    static const char kHex[] = "0123456789abcdef";
    for (uint8_t x : b) {
        out.push_back(kHex[x >> 4]);
        out.push_back(kHex[x & 0x0Fu]);
    }
}

std::string bytes_to_hex(std::span<const uint8_t> b) {
    std::string out;
    out.reserve(b.size() * 2);
    append_hex(out, b);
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

/* Self-contained FIPS 180-4 SHA-256 (zero third-party dependencies). It takes the data in parts, and keeps no copy of it. */
class Sha256 {
public:
    void add(std::span<const uint8_t> data) {
        length_ += data.size();
        if (waiting_ > 0) {
            const size_t n = std::min(data.size(), block_.size() - waiting_);
            std::ranges::copy(data.first(n), block_.begin() + static_cast<ptrdiff_t>(waiting_));
            waiting_ += n;
            data = data.subspan(n);
            if (waiting_ < block_.size()) return;
            take(block_);
            waiting_ = 0;
        }
        for (; data.size() >= block_.size(); data = data.subspan(block_.size())) take(data.first(block_.size()));
        std::ranges::copy(data, block_.begin());
        waiting_ = data.size();
    }
    void add(std::string_view text) { add(std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size())); }

    /* To be called once, at the end. */
    [[nodiscard]] std::string hex() {
        std::vector<uint8_t> end{0x80u};
        end.resize(1u + (119u - length_ % 64u) % 64u);
        write_be64(end, length_ * 8u);
        add(end);
        std::vector<uint8_t> digest;
        digest.reserve(32);
        for (uint32_t word : h_) write_be32(digest, word);
        return bytes_to_hex(digest);
    }

private:
    void take(std::span<const uint8_t> block) {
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
        uint32_t w[64] = {};
        for (size_t i = 0; i < 16u; ++i) {
            const size_t j = i * 4u;
            w[i] = (static_cast<uint32_t>(block[j]) << 24) |
                   (static_cast<uint32_t>(block[j + 1]) << 16) |
                   (static_cast<uint32_t>(block[j + 2]) << 8) |
                   static_cast<uint32_t>(block[j + 3]);
        }
        for (size_t i = 16u; i < 64u; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], hh = h_[7];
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
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += hh;
    }

    std::array<uint32_t, 8> h_{
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    std::array<uint8_t, 64> block_{};
    size_t waiting_{0};
    uint64_t length_{0};
};

template <typename Entries>
std::string compute_payload_sha256(const Entries& entries) {
    Sha256 sha;
    for (const auto& e : entries) {
        std::vector<uint8_t> before{static_cast<uint8_t>(e.direction)};
        write_be32(before, static_cast<uint32_t>(e.payload.size()));
        sha.add(before);
        sha.add(e.payload);
    }
    return sha.hex();
}

constexpr size_t kMaxRulesPerEntry = 256;
constexpr size_t kMaxValuesPerRule = 256;
constexpr size_t kMaxGrownLength = 65536;
constexpr int64_t kMaxCountFrom = 9999999999;
constexpr uint32_t kNewestFormat = 3;

bool is_allowed_key(std::string_view k, std::initializer_list<std::string_view> allowed) {
    for (std::string_view a : allowed) {
        if (k == a) return true;
    }
    return false;
}

VoidResult check_only_keys(const JsonValue& obj,
                           std::initializer_list<std::string_view> allowed,
                           std::string_view context) {
    for (const auto& [k, _] : obj.as_object()) {
        if (!is_allowed_key(k, allowed)) {
            return std::unexpected(Error::make(
                ErrorCode::Protocol,
                "Unknown field '" + k + "' in " + std::string(context),
                "recorder", "validate"));
        }
    }
    return {};
}

uint32_t reflect_bits(uint32_t val, unsigned width) noexcept {
    uint32_t out = 0;
    for (unsigned i = 0; i < width; ++i) {
        out = (out << 1) | (val & 1u);
        val >>= 1;
    }
    return out;
}

bool is_ascii_digit(uint8_t b) noexcept {
    return b >= static_cast<uint8_t>('0') && b <= static_cast<uint8_t>('9');
}

bool is_ascii_hex(uint8_t b, HexCase c) noexcept {
    if (is_ascii_digit(b)) return true;
    if (c == HexCase::Upper) return b >= static_cast<uint8_t>('A') && b <= static_cast<uint8_t>('F');
    if (c == HexCase::Lower) return b >= static_cast<uint8_t>('a') && b <= static_cast<uint8_t>('f');
    return (b >= static_cast<uint8_t>('A') && b <= static_cast<uint8_t>('F')) ||
           (b >= static_cast<uint8_t>('a') && b <= static_cast<uint8_t>('f'));
}

std::string bytes_to_hex_case(std::span<const uint8_t> b, bool upper) {
    const char* kHex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t x : b) {
        out.push_back(kHex[x >> 4]);
        out.push_back(kHex[x & 0x0Fu]);
    }
    return out;
}

std::string_view rule_kind_str(RuleKind k) noexcept {
    switch (k) {
        case RuleKind::Any:      return "any";
        case RuleKind::Digits:   return "digits";
        case RuleKind::Hex:      return "hex";
        case RuleKind::Values:   return "values";
        case RuleKind::Checksum: return "checksum";
    }
    return "unknown";
}

std::string_view hex_case_str(HexCase c) noexcept {
    switch (c) {
        case HexCase::Any:   return "any";
        case HexCase::Upper: return "upper";
        case HexCase::Lower: return "lower";
    }
    return "any";
}

std::string_view checksum_alg_str(ChecksumAlgorithm a) noexcept {
    switch (a) {
        case ChecksumAlgorithm::Xor:   return "xor";
        case ChecksumAlgorithm::Sum:   return "sum";
        case ChecksumAlgorithm::Crc8:  return "crc8";
        case ChecksumAlgorithm::Crc16: return "crc16";
    }
    return "unknown";
}

std::string_view checksum_enc_str(ChecksumEncoding e) noexcept {
    switch (e) {
        case ChecksumEncoding::Binary:   return "binary";
        case ChecksumEncoding::Be:       return "be";
        case ChecksumEncoding::Le:       return "le";
        case ChecksumEncoding::HexUpper: return "hex_upper";
        case ChecksumEncoding::HexLower: return "hex_lower";
    }
    return "unknown";
}

std::string_view time_format_str(TimeFormat f) noexcept {
    switch (f) {
        case TimeFormat::Iso8601Utc:    return "iso8601_utc";
        case TimeFormat::HmsUtc:        return "hms_utc";
        case TimeFormat::YmdUtc:        return "ymd_utc";
        case TimeFormat::YmdhmsCompact: return "ymdhms_compact";
        case TimeFormat::EpochS10:      return "epoch_s_10";
    }
    return "unknown";
}

bool ranges_overlap(size_t a_off, size_t a_len, size_t b_off, size_t b_len) noexcept {
    if (a_len == 0 || b_len == 0) return false;
    return a_off < b_off + b_len && b_off < a_off + a_len;
}

bool checksum_width_ok(ChecksumAlgorithm alg, ChecksumEncoding enc, size_t len) noexcept {
    const bool is16 = (alg == ChecksumAlgorithm::Crc16);
    if (!is16) {
        if (enc == ChecksumEncoding::Binary) return len == 1;
        if (enc == ChecksumEncoding::HexUpper || enc == ChecksumEncoding::HexLower) return len == 2;
        return false;
    }
    if (enc == ChecksumEncoding::Be || enc == ChecksumEncoding::Le) return len == 2;
    if (enc == ChecksumEncoding::HexUpper || enc == ChecksumEncoding::HexLower) return len == 4;
    return false;
}

bool is_printable_ascii_bytes(std::span<const uint8_t> data) noexcept {
    for (uint8_t b : data) {
        if (b < 0x20u || b > 0x7Eu) return false;
    }
    return true;
}

} // namespace

size_t time_format_length(TimeFormat fmt) noexcept {
    switch (fmt) {
        case TimeFormat::Iso8601Utc:    return 20;
        case TimeFormat::HmsUtc:        return 8;
        case TimeFormat::YmdUtc:        return 10;
        case TimeFormat::YmdhmsCompact: return 14;
        case TimeFormat::EpochS10:      return 10;
    }
    return 0;
}

std::string format_utc_time(TimeFormat fmt, int64_t unix_seconds) {
    constexpr int64_t kMaxTime = 253402300799LL; // 9999-12-31T23:59:59Z
    const int64_t clamped = std::clamp<int64_t>(unix_seconds, 0, kMaxTime);
    if (fmt == TimeFormat::EpochS10) {
        char buf[32];
        const int64_t mod10 = clamped % 10000000000LL;
        std::snprintf(buf, sizeof(buf), "%010lld", static_cast<long long>(mod10));
        return std::string(buf, 10);
    }
    std::time_t tt = static_cast<std::time_t>(clamped);
    std::tm tm_utc{};
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &tt) != 0) {
        tm_utc = std::tm{};
        tm_utc.tm_year = 70;
        tm_utc.tm_mday = 1;
    }
#else
    if (gmtime_r(&tt, &tm_utc) == nullptr) {
        tm_utc = std::tm{};
        tm_utc.tm_year = 70;
        tm_utc.tm_mday = 1;
    }
#endif
    const int year = std::clamp(tm_utc.tm_year + 1900, 1970, 9999);
    const int mon  = std::clamp(tm_utc.tm_mon + 1, 1, 12);
    const int mday = std::clamp(tm_utc.tm_mday, 1, 31);
    const int hour = std::clamp(tm_utc.tm_hour, 0, 23);
    const int min  = std::clamp(tm_utc.tm_min, 0, 59);
    const int sec  = std::clamp(tm_utc.tm_sec, 0, 59);
    char buf[32];
    switch (fmt) {
        case TimeFormat::Iso8601Utc:
            std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ", year, mon, mday, hour, min, sec);
            return std::string(buf, 20);
        case TimeFormat::HmsUtc:
            std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", hour, min, sec);
            return std::string(buf, 8);
        case TimeFormat::YmdUtc:
            std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", year, mon, mday);
            return std::string(buf, 10);
        case TimeFormat::YmdhmsCompact:
            std::snprintf(buf, sizeof(buf), "%04d%02d%02d%02d%02d%02d", year, mon, mday, hour, min, sec);
            return std::string(buf, 14);
        case TimeFormat::EpochS10:
            break;
    }
    return {};
}

uint8_t compute_xor(std::span<const uint8_t> data, uint8_t init) noexcept {
    uint8_t acc = init;
    for (uint8_t b : data) acc ^= b;
    return acc;
}

uint8_t compute_sum8(std::span<const uint8_t> data, uint8_t init) noexcept {
    uint8_t acc = init;
    for (uint8_t b : data) acc = static_cast<uint8_t>(acc + b);
    return acc;
}

uint8_t compute_crc8(std::span<const uint8_t> data,
                     uint8_t poly,
                     uint8_t init,
                     bool ref_in,
                     bool ref_out,
                     uint8_t xor_out) noexcept {
    uint8_t crc = init;
    for (uint8_t b : data) {
        const uint8_t x = ref_in ? static_cast<uint8_t>(reflect_bits(b, 8)) : b;
        crc ^= x;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x80u) ? static_cast<uint8_t>((crc << 1) ^ poly) : static_cast<uint8_t>(crc << 1);
        }
    }
    if (ref_out) crc = static_cast<uint8_t>(reflect_bits(crc, 8));
    return static_cast<uint8_t>(crc ^ xor_out);
}

uint16_t compute_crc16(std::span<const uint8_t> data,
                       uint16_t poly,
                       uint16_t init,
                       bool ref_in,
                       bool ref_out,
                       uint16_t xor_out) noexcept {
    uint16_t crc = init;
    for (uint8_t b : data) {
        const uint8_t x = ref_in ? static_cast<uint8_t>(reflect_bits(b, 8)) : b;
        crc ^= static_cast<uint16_t>(static_cast<uint16_t>(x) << 8);
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x8000u) ? static_cast<uint16_t>((crc << 1) ^ poly) : static_cast<uint16_t>(crc << 1);
        }
    }
    if (ref_out) crc = static_cast<uint16_t>(reflect_bits(crc, 16));
    return static_cast<uint16_t>(crc ^ xor_out);
}

std::vector<uint8_t> encode_checksum(const FieldRule& rule, std::span<const uint8_t> payload) {
    if (rule.cover_offset > payload.size() || rule.cover_length > payload.size() - rule.cover_offset) {
        return {};
    }
    const auto slice = payload.subspan(rule.cover_offset, rule.cover_length);
    if (rule.checksum_alg == ChecksumAlgorithm::Crc16) {
        const uint16_t v = compute_crc16(slice, rule.crc_poly, rule.crc_init, rule.crc_ref_in, rule.crc_ref_out, rule.crc_xor_out);
        if (rule.checksum_encoding == ChecksumEncoding::Be) {
            return {static_cast<uint8_t>((v >> 8) & 0xFFu), static_cast<uint8_t>(v & 0xFFu)};
        }
        if (rule.checksum_encoding == ChecksumEncoding::Le) {
            return {static_cast<uint8_t>(v & 0xFFu), static_cast<uint8_t>((v >> 8) & 0xFFu)};
        }
        const std::array<uint8_t, 2> be{static_cast<uint8_t>((v >> 8) & 0xFFu), static_cast<uint8_t>(v & 0xFFu)};
        const std::string hex = bytes_to_hex_case(be, rule.checksum_encoding == ChecksumEncoding::HexUpper);
        return std::vector<uint8_t>(hex.begin(), hex.end());
    }

    uint8_t v8 = 0;
    if (rule.checksum_alg == ChecksumAlgorithm::Xor) {
        v8 = compute_xor(slice, static_cast<uint8_t>(rule.crc_init & 0xFFu));
    } else if (rule.checksum_alg == ChecksumAlgorithm::Sum) {
        v8 = compute_sum8(slice, static_cast<uint8_t>(rule.crc_init & 0xFFu));
    } else {
        v8 = compute_crc8(slice,
                          static_cast<uint8_t>(rule.crc_poly & 0xFFu),
                          static_cast<uint8_t>(rule.crc_init & 0xFFu),
                          rule.crc_ref_in,
                          rule.crc_ref_out,
                          static_cast<uint8_t>(rule.crc_xor_out & 0xFFu));
    }
    if (rule.checksum_encoding == ChecksumEncoding::Binary) {
        return {v8};
    }
    const std::array<uint8_t, 1> b1{v8};
    const std::string hex = bytes_to_hex_case(b1, rule.checksum_encoding == ChecksumEncoding::HexUpper);
    return std::vector<uint8_t>(hex.begin(), hex.end());
}

JsonValue FieldRule::to_json() const {
    JsonValue j = JsonValue::object();
    j["offset"] = static_cast<int64_t>(offset);
    j["length"] = static_cast<int64_t>(length);
    if (grows()) {
        j["min_length"] = static_cast<int64_t>(min_length);
        j["max_length"] = static_cast<int64_t>(max_length);
    }
    j["kind"] = std::string(rule_kind_str(kind));

    if (kind == RuleKind::Hex && hex_case != HexCase::Any) {
        j["case"] = std::string(hex_case_str(hex_case));
    } else if (kind == RuleKind::Values) {
        const bool use_hex = values_as_hex ||
            std::ranges::any_of(values, [](const auto& v) { return !is_printable_ascii_bytes(v); });
        JsonValue arr = JsonValue::array();
        for (const auto& v : values) {
            if (use_hex) {
                arr.push_back(bytes_to_hex(v));
            } else {
                arr.push_back(std::string(reinterpret_cast<const char*>(v.data()), v.size()));
            }
        }
        j[use_hex ? "values_hex" : "values"] = std::move(arr);
    } else if (kind == RuleKind::Checksum) {
        j["algorithm"] = std::string(checksum_alg_str(checksum_alg));
        j["encoding"] = std::string(checksum_enc_str(checksum_encoding));
        j["cover_offset"] = static_cast<int64_t>(cover_offset);
        j["cover_length"] = static_cast<int64_t>(cover_length);
        if (checksum_alg == ChecksumAlgorithm::Xor || checksum_alg == ChecksumAlgorithm::Sum) {
            if (crc_init != 0) j["init"] = static_cast<int64_t>(crc_init);
        } else {
            j["poly"] = static_cast<int64_t>(crc_poly);
            j["init"] = static_cast<int64_t>(crc_init);
            j["ref_in"] = crc_ref_in;
            j["ref_out"] = crc_ref_out;
            j["xor_out"] = static_cast<int64_t>(crc_xor_out);
        }
    }

    if (fill == FillKind::Request) {
        j["fill"] = "request";
        j["from_offset"] = static_cast<int64_t>(from_offset);
    } else if (fill == FillKind::Time) {
        j["fill"] = "time";
        j["time_format"] = std::string(time_format_str(time_format));
    } else if (fill == FillKind::Counter) {
        j["fill"] = "counter";
        j["count_from"] = static_cast<int64_t>(count_from);
    }
    return j;
}

Result<FieldRule> FieldRule::from_json(const JsonValue& j) {
    if (!j.is_object()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Rule must be a JSON object", "recorder", "parse_rule"));
    }
    auto* off_v = j.find("offset");
    auto* len_v = j.find("length");
    auto* kind_v = j.find("kind");
    if (!off_v || !off_v->is_int() || off_v->as_int() < 0 ||
        !len_v || !len_v->is_int() || len_v->as_int() <= 0 ||
        !kind_v || !kind_v->is_string()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Rule requires non-negative offset, positive length, and string kind", "recorder", "parse_rule"));
    }

    FieldRule r;
    r.offset = static_cast<size_t>(off_v->as_int());
    r.length = static_cast<size_t>(len_v->as_int());
    const std::string& ks = kind_v->as_string();
    if (ks == "any") r.kind = RuleKind::Any;
    else if (ks == "digits") r.kind = RuleKind::Digits;
    else if (ks == "hex") r.kind = RuleKind::Hex;
    else if (ks == "values") r.kind = RuleKind::Values;
    else if (ks == "checksum") r.kind = RuleKind::Checksum;
    else {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown rule kind '" + ks + "'", "recorder", "parse_rule"));
    }

    const auto* min_v = j.find("min_length");
    const auto* max_v = j.find("max_length");
    if (min_v || max_v) {
        if (!min_v || !min_v->is_int() || !max_v || !max_v->is_int() ||
            min_v->as_int() < 1 || min_v->as_int() > len_v->as_int() ||
            max_v->as_int() < len_v->as_int() || max_v->as_int() > static_cast<int64_t>(kMaxGrownLength)) {
            return std::unexpected(Error::make(ErrorCode::Protocol,
                "Rule requires both 'min_length' and 'max_length', with 1 <= min_length <= length <= max_length <= 65536", "recorder", "parse_rule"));
        }
        r.min_length = static_cast<size_t>(min_v->as_int());
        r.max_length = static_cast<size_t>(max_v->as_int());
    }

    // Optional fill (disallowed on checksum)
    if (auto* fv = j.find("fill")) {
        if (!fv->is_string()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Rule 'fill' must be a string", "recorder", "parse_rule"));
        }
        if (r.kind == RuleKind::Checksum) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum rules cannot specify 'fill'", "recorder", "parse_rule"));
        }
        const std::string& fs = fv->as_string();
        if (fs == "request") {
            r.fill = FillKind::Request;
            auto* fo = j.find("from_offset");
            if (!fo || !fo->is_int() || fo->as_int() < 0) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Rule fill='request' requires non-negative 'from_offset'", "recorder", "parse_rule"));
            }
            r.from_offset = static_cast<size_t>(fo->as_int());
        } else if (fs == "time") {
            r.fill = FillKind::Time;
            auto* tf = j.find("time_format");
            if (!tf || !tf->is_string()) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Rule fill='time' requires string 'time_format'", "recorder", "parse_rule"));
            }
            const std::string& tfs = tf->as_string();
            if (tfs == "iso8601_utc") r.time_format = TimeFormat::Iso8601Utc;
            else if (tfs == "hms_utc") r.time_format = TimeFormat::HmsUtc;
            else if (tfs == "ymd_utc") r.time_format = TimeFormat::YmdUtc;
            else if (tfs == "ymdhms_compact") r.time_format = TimeFormat::YmdhmsCompact;
            else if (tfs == "epoch_s_10") r.time_format = TimeFormat::EpochS10;
            else {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown time_format '" + tfs + "'", "recorder", "parse_rule"));
            }
            if (r.length != time_format_length(r.time_format)) {
                return std::unexpected(Error::make(ErrorCode::Protocol,
                    "Rule length " + std::to_string(r.length) + " does not match time_format '" + tfs + "' length " + std::to_string(time_format_length(r.time_format)),
                    "recorder", "parse_rule"));
            }
        } else if (fs == "counter") {
            r.fill = FillKind::Counter;
            auto* cf = j.find("count_from");
            if (!cf || !cf->is_int() || cf->as_int() < 0 || cf->as_int() > kMaxCountFrom) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Rule fill='counter' requires 'count_from' (0..9999999999)", "recorder", "parse_rule"));
            }
            r.count_from = static_cast<uint64_t>(cf->as_int());
        } else {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown fill mode '" + fs + "'", "recorder", "parse_rule"));
        }
    } else if (j.contains("from_offset") || j.contains("time_format") || j.contains("count_from")) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "'from_offset'/'time_format'/'count_from' require matching 'fill'", "recorder", "parse_rule"));
    }

    auto allowed_fill_key = [&](std::string_view k) -> bool {
        if (r.fill == FillKind::Request) return k == "fill" || k == "from_offset";
        if (r.fill == FillKind::Time) return k == "fill" || k == "time_format";
        if (r.fill == FillKind::Counter) return k == "fill" || k == "count_from";
        return false;
    };

    if (r.kind == RuleKind::Any || r.kind == RuleKind::Digits) {
        for (const auto& [k, _] : j.as_object()) {
            if (!is_allowed_key(k, {"offset", "length", "min_length", "max_length", "kind"}) && !allowed_fill_key(k)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown field '" + k + "' in " + ks + " rule", "recorder", "parse_rule"));
            }
        }
    } else if (r.kind == RuleKind::Hex) {
        for (const auto& [k, _] : j.as_object()) {
            if (!is_allowed_key(k, {"offset", "length", "min_length", "max_length", "kind", "case"}) && !allowed_fill_key(k)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown field '" + k + "' in hex rule", "recorder", "parse_rule"));
            }
        }
        if (auto* cv = j.find("case")) {
            if (!cv->is_string()) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Hex rule 'case' must be a string", "recorder", "parse_rule"));
            }
            if (cv->as_string() == "any") r.hex_case = HexCase::Any;
            else if (cv->as_string() == "upper") r.hex_case = HexCase::Upper;
            else if (cv->as_string() == "lower") r.hex_case = HexCase::Lower;
            else {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown hex case '" + cv->as_string() + "'", "recorder", "parse_rule"));
            }
        }
    } else if (r.kind == RuleKind::Values) {
        for (const auto& [k, _] : j.as_object()) {
            if (!is_allowed_key(k, {"offset", "length", "kind", "values", "values_hex"}) && !allowed_fill_key(k)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown field '" + k + "' in values rule", "recorder", "parse_rule"));
            }
        }
        const auto* vv = j.find("values");
        const auto* vh = j.find("values_hex");
        if ((vv != nullptr) == (vh != nullptr)) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Values rule requires exactly one of 'values' or 'values_hex'", "recorder", "parse_rule"));
        }
        const JsonValue* arr_v = vv ? vv : vh;
        if (!arr_v->is_array() || arr_v->as_array().empty() || arr_v->as_array().size() > kMaxValuesPerRule) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Values rule array must have 1..256 items", "recorder", "parse_rule"));
        }
        r.values_as_hex = (vh != nullptr);
        r.values.reserve(arr_v->as_array().size());
        for (const auto& item : arr_v->as_array()) {
            if (!item.is_string()) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Values rule entry must be a string", "recorder", "parse_rule"));
            }
            std::vector<uint8_t> bytes;
            if (r.values_as_hex) {
                if (!hex_to_bytes_strict(item.as_string(), bytes)) {
                    return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid hex in values_hex", "recorder", "parse_rule"));
                }
            } else {
                const auto& s = item.as_string();
                bytes.assign(s.begin(), s.end());
            }
            if (bytes.size() != r.length) {
                return std::unexpected(Error::make(ErrorCode::Protocol,
                    "Values rule entry length " + std::to_string(bytes.size()) + " does not match rule length " + std::to_string(r.length),
                    "recorder", "parse_rule"));
            }
            r.values.push_back(std::move(bytes));
        }
    } else if (r.kind == RuleKind::Checksum) {
        auto* av = j.find("algorithm");
        auto* ev = j.find("encoding");
        auto* cov = j.find("cover_offset");
        auto* clv = j.find("cover_length");
        if (!av || !av->is_string() || !ev || !ev->is_string() ||
            !cov || !cov->is_int() || cov->as_int() < 0 ||
            !clv || !clv->is_int() || clv->as_int() <= 0) {
            return std::unexpected(Error::make(ErrorCode::Protocol,
                "Checksum rule requires algorithm, encoding, non-negative cover_offset, and positive cover_length",
                "recorder", "parse_rule"));
        }
        const std::string& as = av->as_string();
        if (as == "xor") {
            r.checksum_alg = ChecksumAlgorithm::Xor;
            r.crc_poly = 0; r.crc_init = 0; r.crc_ref_in = false; r.crc_ref_out = false; r.crc_xor_out = 0;
        } else if (as == "sum") {
            r.checksum_alg = ChecksumAlgorithm::Sum;
            r.crc_poly = 0; r.crc_init = 0; r.crc_ref_in = false; r.crc_ref_out = false; r.crc_xor_out = 0;
        } else if (as == "crc8") {
            r.checksum_alg = ChecksumAlgorithm::Crc8;
            r.crc_poly = 0x07; r.crc_init = 0x00; r.crc_ref_in = false; r.crc_ref_out = false; r.crc_xor_out = 0x00;
        } else if (as == "crc16") {
            r.checksum_alg = ChecksumAlgorithm::Crc16;
            r.crc_poly = 0x1021; r.crc_init = 0xFFFF; r.crc_ref_in = false; r.crc_ref_out = false; r.crc_xor_out = 0x0000;
        } else {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown checksum algorithm '" + as + "'", "recorder", "parse_rule"));
        }

        const bool is_crc = (r.checksum_alg == ChecksumAlgorithm::Crc8 || r.checksum_alg == ChecksumAlgorithm::Crc16);
        for (const auto& [k, _] : j.as_object()) {
            const bool base_ok = is_allowed_key(k, {"offset", "length", "kind", "algorithm", "encoding", "cover_offset", "cover_length", "init"});
            const bool crc_ok = is_crc && is_allowed_key(k, {"poly", "ref_in", "ref_out", "xor_out"});
            if (!base_ok && !crc_ok) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown field '" + k + "' in checksum rule", "recorder", "parse_rule"));
            }
        }

        const std::string& es = ev->as_string();
        if (es == "binary") r.checksum_encoding = ChecksumEncoding::Binary;
        else if (es == "be") r.checksum_encoding = ChecksumEncoding::Be;
        else if (es == "le") r.checksum_encoding = ChecksumEncoding::Le;
        else if (es == "hex_upper") r.checksum_encoding = ChecksumEncoding::HexUpper;
        else if (es == "hex_lower") r.checksum_encoding = ChecksumEncoding::HexLower;
        else {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unknown checksum encoding '" + es + "'", "recorder", "parse_rule"));
        }
        if (!checksum_width_ok(r.checksum_alg, r.checksum_encoding, r.length)) {
            return std::unexpected(Error::make(ErrorCode::Protocol,
                "Checksum encoding '" + es + "' with algorithm '" + as + "' does not match rule length " + std::to_string(r.length),
                "recorder", "parse_rule"));
        }
        r.cover_offset = static_cast<size_t>(cov->as_int());
        r.cover_length = static_cast<size_t>(clv->as_int());

        const int64_t max_param = (r.checksum_alg == ChecksumAlgorithm::Crc16) ? 0xFFFF : 0xFF;
        auto parse_u16_param = [&](std::string_view pname, uint16_t& dst) -> VoidResult {
            if (auto* pv = j.find(pname)) {
                if (!pv->is_int() || pv->as_int() < 0 || pv->as_int() > max_param) {
                    return std::unexpected(Error::make(ErrorCode::Protocol,
                        "Invalid checksum parameter '" + std::string(pname) + "'", "recorder", "parse_rule"));
                }
                dst = static_cast<uint16_t>(pv->as_int());
            }
            return {};
        };
        if (auto ok = parse_u16_param("init", r.crc_init); !ok) return std::unexpected(ok.error());
        if (is_crc) {
            if (auto ok = parse_u16_param("poly", r.crc_poly); !ok) return std::unexpected(ok.error());
            if (auto ok = parse_u16_param("xor_out", r.crc_xor_out); !ok) return std::unexpected(ok.error());
            if (auto* ri = j.find("ref_in")) {
                if (!ri->is_bool()) return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum 'ref_in' must be bool", "recorder", "parse_rule"));
                r.crc_ref_in = ri->as_bool();
            }
            if (auto* ro = j.find("ref_out")) {
                if (!ro->is_bool()) return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum 'ref_out' must be bool", "recorder", "parse_rule"));
                r.crc_ref_out = ro->as_bool();
            }
        }
    }
    return r;
}

std::string FieldRule::describe() const {
    std::string out(rule_kind_str(kind));
    if (kind == RuleKind::Hex && hex_case != HexCase::Any) {
        out += " (";
        out += hex_case_str(hex_case);
        out += ")";
    } else if (kind == RuleKind::Values) {
        out += " {";
        const size_t shown = std::min<size_t>(values.size(), 6);
        for (size_t i = 0; i < shown; ++i) {
            if (i > 0) out += ", ";
            if (is_printable_ascii_bytes(values[i])) {
                out.push_back('\'');
                out.append(reinterpret_cast<const char*>(values[i].data()), values[i].size());
                out.push_back('\'');
            } else {
                out += "0x" + bytes_to_hex(values[i]);
            }
        }
        if (values.size() > shown) out += ", ...";
        out += "}";
    } else if (kind == RuleKind::Checksum) {
        out += " ";
        out += checksum_alg_str(checksum_alg);
        out += "/";
        out += checksum_enc_str(checksum_encoding);
        out += " over [" + std::to_string(cover_offset) + ".." + std::to_string(cover_offset + cover_length) + ")";
    }
    out += " at offset " + std::to_string(offset) + ", length ";
    out += grows() ? std::to_string(min_length) + " to " + std::to_string(max_length) : std::to_string(length);
    return out;
}

Result<std::vector<FieldRule>> parse_rules_from_json(const JsonValue& j) {
    if (!j.is_array()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "'rules' must be a JSON array", "recorder", "parse_rules"));
    }
    if (j.as_array().size() > kMaxRulesPerEntry) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Too many rules on a single entry (max 256)", "recorder", "parse_rules"));
    }
    std::vector<FieldRule> out;
    out.reserve(j.as_array().size());
    for (const auto& item : j.as_array()) {
        auto r = FieldRule::from_json(item);
        if (!r) return std::unexpected(r.error());
        out.push_back(std::move(*r));
    }
    return out;
}

namespace {

VoidResult validate_growing_field(std::span<const uint8_t> payload, const FieldRule& r) {
    const auto refuse = [](std::string why) {
        return std::unexpected(Error::make(ErrorCode::Protocol, std::move(why), "recorder", "validate_rules"));
    };
    const std::string field = "The field at offset " + std::to_string(r.offset) + ", which grows,";
    if (r.kind != RuleKind::Any && r.kind != RuleKind::Digits && r.kind != RuleKind::Hex) {
        return refuse(field + " must be of kind any, digits, or hex");
    }
    if (r.min_length < 1 || r.min_length > r.length || r.max_length < r.length || r.max_length > kMaxGrownLength) {
        return refuse(field + " needs 1 <= min_length <= length <= max_length <= 65536");
    }
    if (r.fill == FillKind::Time) return refuse(field + " cannot be filled with the time, whose length is fixed");
    const size_t end = r.offset + r.length;
    if (end == payload.size()) return refuse(field + " needs a byte after it in the same message, which ends it");
    const uint8_t delimiter = payload[end];
    if (r.kind != RuleKind::Any && field_takes(r, delimiter, delimiter)) return refuse(field + " could contain the byte that follows it");
    for (const uint8_t b : payload.subspan(r.offset, r.length)) {
        if (!field_takes(r, b, delimiter)) {
            return refuse(field + (r.kind == RuleKind::Any ? " contains the byte that ends it" : " contains a byte that its kind does not accept"));
        }
    }
    return {};
}

/* Digits of the longest number that fits into a counter. */
size_t counter_width(const FieldRule& r) { return r.grows() ? r.max_length : r.length; }

std::string counter_text(const FieldRule& r, uint64_t answered_before) {
    uint64_t value = r.count_from + answered_before;
    if (counter_width(r) < 20) { // every number of 64 bits has at most 20 digits
        uint64_t limit = 1;
        for (size_t i = 0; i < counter_width(r); ++i) limit *= 10;
        value %= limit;
    }
    std::string text = std::to_string(value);
    const size_t shortest = r.grows() ? r.min_length : r.length;
    if (text.size() < shortest) text.insert(0, shortest - text.size(), '0');
    return text;
}

bool begins_or_ends_inside(size_t offset, size_t length, const FieldRule& field) {
    const auto inside = [&](size_t at) { return at > field.offset && at < field.offset + field.length; };
    return inside(offset) || inside(offset + length);
}

/* Where the places of a recorded message are in a live one, whose growing fields can have another length. */
class Moved {
public:
    void field_ends(size_t recorded, size_t live) { ends_.emplace_back(recorded, live); }

    /* For every place that is not inside a growing field. */
    [[nodiscard]] size_t at(size_t recorded) const {
        size_t live = recorded;
        for (const auto& [end, live_end] : ends_) {
            if (end > recorded) break;
            live = live_end + (recorded - end);
        }
        return live;
    }

    [[nodiscard]] FieldRule at(FieldRule checksum) const {
        const size_t cover_end = at(checksum.cover_offset + checksum.cover_length);
        checksum.offset = at(checksum.offset);
        checksum.cover_offset = at(checksum.cover_offset);
        checksum.cover_length = cover_end - checksum.cover_offset;
        return checksum;
    }

private:
    std::vector<std::pair<size_t, size_t>> ends_;
};

std::vector<const FieldRule*> in_order(std::span<const FieldRule> rules) {
    std::vector<const FieldRule*> sorted;
    sorted.reserve(rules.size());
    for (const auto& r : rules) sorted.push_back(&r);
    std::ranges::sort(sorted, {}, &FieldRule::offset);
    return sorted;
}

size_t count_differences(std::span<const uint8_t> recorded, std::span<const uint8_t> live) {
    const size_t common = std::min(recorded.size(), live.size());
    size_t n = std::max(recorded.size(), live.size()) - common;
    for (size_t i = 0; i < common; ++i) n += recorded[i] != live[i] ? 1u : 0u;
    return n;
}

/* `open` is the growing field in which `data` ends. */
RuleCompareResult match(std::span<const uint8_t> expected, std::span<const FieldRule> rules, std::span<const uint8_t> data,
                        Moved& moved, const FieldRule*& open) {
    RuleCompareResult res;
    const auto fail = [&](size_t at, const FieldRule* rule) {
        res.ok = false;
        res.mismatch_offset = at;
        if (rule) res.failed_rule = *rule;
        return res;
    };
    if (!validate_entry_rules(expected, RecordDirection::Rx, rules, false)) return fail(0, nullptr);

    const auto sorted = in_order(rules);
    size_t next = 0;
    size_t rec = 0;  // up to here all has arrived
    size_t live = 0; // and here it ends in `data`
    while (rec < expected.size()) {
        if (next == sorted.size() || rec < sorted[next]->offset) {
            const size_t end = next < sorted.size() ? sorted[next]->offset : expected.size();
            const size_t n = std::min(end - rec, data.size() - live);
            const auto want = expected.subspan(rec, n);
            const auto got = data.subspan(live, n);
            if (!std::equal(want.begin(), want.end(), got.begin())) { // which takes whole words at a time
                return fail(live + static_cast<size_t>(std::ranges::mismatch(want, got).in1 - want.begin()), nullptr);
            }
            rec += n;
            live += n;
            if (rec < end) break;
            continue;
        }
        const FieldRule& r = *sorted[next];
        const auto rest = data.subspan(live);
        if (r.grows()) {
            const uint8_t delimiter = expected[rec + r.length];
            size_t n = 0;
            while (n < rest.size() && n <= r.max_length && field_takes(r, rest[n], delimiter)) ++n;
            if (n > r.max_length) return fail(live + r.max_length, &r);
            if (n < rest.size() && (n < r.min_length || rest[n] != delimiter)) return fail(live + n, &r);
            res.allowed_differences += count_differences(expected.subspan(rec, r.length), rest.first(n));
            live += n;
            if (n == rest.size()) {
                open = &r;
                res.missing = std::max(r.min_length, n) - n;
                if (res.missing == 0) {
                    res.open_field = r;
                    res.open_room = r.max_length - n;
                }
                break;
            }
            moved.field_ends(rec + r.length, live);
        } else {
            const size_t n = std::min(r.length, rest.size());
            const auto field = rest.first(n);
            if (r.kind == RuleKind::Digits || r.kind == RuleKind::Hex) {
                const auto wrong = std::ranges::find_if_not(field, [&](uint8_t b) { return field_takes(r, b, 0); });
                if (wrong != field.end()) return fail(live + static_cast<size_t>(wrong - field.begin()), &r);
            } else if (r.kind == RuleKind::Values && n > 0 &&
                       std::ranges::none_of(r.values, [&](const auto& v) { return std::ranges::equal(field, std::span(v).first(n)); })) {
                return fail(live, &r);
            }
            res.allowed_differences += count_differences(expected.subspan(rec, n), field);
            live += n;
            if (n < r.length) {
                rec += n;
                break;
            }
        }
        rec += r.length;
        ++next;
    }
    res.length = live;

    for (const auto& r : rules) {
        if (r.kind != RuleKind::Checksum) continue;
        if (r.offset + r.length > rec || r.cover_offset + r.cover_length > rec) continue;
        const FieldRule here = moved.at(r);
        std::vector<uint8_t> want = encode_checksum(here, data);
        const auto got = data.subspan(here.offset, here.length);
        if (!std::ranges::equal(want, got)) {
            const auto differ = std::ranges::mismatch(want, got);
            res.expected_checksum = want;
            return fail(here.offset + static_cast<size_t>(differ.in1 - want.begin()), &r);
        }
    }

    size_t rest_at = rec;
    if (open) {
        rest_at += open->length;
        ++next;
    }
    res.missing += expected.size() - rest_at;
    for (; next < sorted.size(); ++next) {
        if (sorted[next]->grows()) res.missing -= sorted[next]->length - sorted[next]->min_length;
    }
    res.incomplete = res.missing > 0;
    return res;
}

} // namespace

VoidResult validate_entry_rules(std::span<const uint8_t> payload,
                                RecordDirection dir,
                                std::span<const FieldRule> rules,
                                bool enforce_max_rules) {
    if (enforce_max_rules && rules.size() > kMaxRulesPerEntry) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Too many rules on a single entry (max 256)", "recorder", "validate_rules"));
    }
    std::vector<std::pair<size_t, size_t>> spans;
    spans.reserve(rules.size());
    for (const auto& r : rules) {
        if (r.length == 0 || r.offset > payload.size() || r.length > payload.size() - r.offset) {
            return std::unexpected(Error::make(ErrorCode::Protocol,
                "Rule range [" + std::to_string(r.offset) + ", +" + std::to_string(r.length) +
                ") out of bounds for payload of length " + std::to_string(payload.size()),
                "recorder", "validate_rules"));
        }
        if (r.fill != FillKind::None) {
            if (dir != RecordDirection::Rx) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Rule 'fill' is only valid on Rx (reply) entries", "recorder", "validate_rules"));
            }
            if (r.kind == RuleKind::Checksum) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum rules cannot specify 'fill'", "recorder", "validate_rules"));
            }
            if (r.fill == FillKind::Time && r.length != time_format_length(r.time_format)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Time fill length mismatch", "recorder", "validate_rules"));
            }
            if (r.fill == FillKind::Counter && (r.kind != RuleKind::Digits || std::to_string(r.count_from).size() > counter_width(r))) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "A counter needs a field of kind digits in which its first number fits", "recorder", "validate_rules"));
            }
        }
        if (r.grows() || r.min_length != 0) {
            if (auto ok = validate_growing_field(payload, r); !ok) return ok;
        }
        if (r.kind == RuleKind::Values) {
            if (r.values.empty() || r.values.size() > kMaxValuesPerRule) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Values rule must have 1..256 entries", "recorder", "validate_rules"));
            }
            for (const auto& v : r.values) {
                if (v.size() != r.length) {
                    return std::unexpected(Error::make(ErrorCode::Protocol, "Values rule member length mismatch", "recorder", "validate_rules"));
                }
            }
        } else if (r.kind == RuleKind::Checksum) {
            if (!checksum_width_ok(r.checksum_alg, r.checksum_encoding, r.length)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum encoding/length mismatch", "recorder", "validate_rules"));
            }
            if (r.cover_length == 0 || r.cover_offset > payload.size() || r.cover_length > payload.size() - r.cover_offset) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum cover range out of payload bounds", "recorder", "validate_rules"));
            }
            if (ranges_overlap(r.offset, r.length, r.cover_offset, r.cover_length)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum cover range overlaps checksum field", "recorder", "validate_rules"));
            }
        }
        spans.emplace_back(r.offset, r.offset + r.length);
    }
    std::ranges::sort(spans);
    for (size_t i = 1; i < spans.size(); ++i) {
        if (spans[i].first < spans[i - 1].second) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Overlapping rules on the same entry", "recorder", "validate_rules"));
        }
    }
    for (const auto& r : rules) {
        if (r.grows() && std::ranges::binary_search(spans, r.offset + r.length, {}, &std::pair<size_t, size_t>::first)) {
            return std::unexpected(Error::make(ErrorCode::Protocol,
                "The byte that ends the field at offset " + std::to_string(r.offset) + ", which grows, has a rule of its own", "recorder", "validate_rules"));
        }
    }
    // Checksum cover range must not overlap any checksum field (prevents circular/order-dependent checksums).
    for (const auto& r : rules) {
        if (r.kind != RuleKind::Checksum) continue;
        for (const auto& other : rules) {
            if (other.kind == RuleKind::Checksum && ranges_overlap(r.cover_offset, r.cover_length, other.offset, other.length)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, "Checksum cover range overlaps a checksum field", "recorder", "validate_rules"));
            }
            if (other.grows() && begins_or_ends_inside(r.cover_offset, r.cover_length, other)) {
                return std::unexpected(Error::make(ErrorCode::Protocol,
                    "Checksum cover range begins or ends inside the field at offset " + std::to_string(other.offset) + ", which grows", "recorder", "validate_rules"));
            }
        }
    }
    return {};
}

VoidResult validate_request_copies(size_t request_len,
                                   std::span<const FieldRule> request_rules,
                                   std::span<const FieldRule> reply_rules) {
    for (const auto& r : reply_rules) {
        if (r.fill != FillKind::Request) continue;
        const std::string range = "reply fill='request' range [" + std::to_string(r.from_offset) + ", +" + std::to_string(r.length) + ")";
        if (r.from_offset > request_len || r.length > request_len - r.from_offset) {
            return std::unexpected(Error::make(ErrorCode::Protocol, range + " exceeds request length " + std::to_string(request_len), "recorder", "validate_rules"));
        }
        for (const auto& field : request_rules) {
            if (!field.grows() || !ranges_overlap(r.from_offset, r.length, field.offset, field.length)) continue;
            const std::string where = " the request's field at offset " + std::to_string(field.offset) + ", which grows";
            if (begins_or_ends_inside(r.from_offset, r.length, field)) {
                return std::unexpected(Error::make(ErrorCode::Protocol, range + " begins or ends inside" + where, "recorder", "validate_rules"));
            }
            if (!r.grows()) {
                return std::unexpected(Error::make(ErrorCode::Protocol, range + " holds" + where + ", so the reply's field must grow too", "recorder", "validate_rules"));
            }
        }
    }
    return {};
}

uint32_t format_version_for(std::span<const FieldRule> rules) noexcept {
    if (rules.empty()) return 1u;
    return std::ranges::any_of(rules, [](const FieldRule& r) { return r.grows() || r.fill == FillKind::Counter; }) ? 3u : 2u;
}

bool field_takes(const FieldRule& rule, uint8_t byte, uint8_t delimiter) noexcept {
    if (rule.kind == RuleKind::Digits) return is_ascii_digit(byte);
    if (rule.kind == RuleKind::Hex) return is_ascii_hex(byte, rule.hex_case);
    return byte != delimiter;
}

RuleCompareResult match_with_rules(std::span<const uint8_t> expected,
                                   std::span<const FieldRule> rules,
                                   std::span<const uint8_t> data) {
    Moved moved;
    const FieldRule* open = nullptr;
    return match(expected, rules, data, moved, open);
}

std::vector<uint8_t> with_recorded_fields(std::span<const uint8_t> expected,
                                          std::span<const FieldRule> rules,
                                          std::span<const uint8_t> data) {
    std::vector<uint8_t> out;
    size_t rec = 0;
    size_t live = 0;
    const auto take = [&](size_t n) {
        n = std::min(n, data.size() - live);
        out.insert(out.end(), data.begin() + static_cast<ptrdiff_t>(live), data.begin() + static_cast<ptrdiff_t>(live + n));
        live += n;
    };
    for (const FieldRule* r : in_order(rules)) {
        if (!r->grows()) continue;
        take(r->offset - rec);
        rec = r->offset + r->length;
        const uint8_t delimiter = expected[rec];
        while (live < data.size() && field_takes(*r, data[live], delimiter)) ++live;
        const auto field = expected.subspan(r->offset, r->length);
        out.insert(out.end(), field.begin(), field.end());
    }
    take(data.size());
    return out;
}

RuleCompareResult check_prefix_with_rules(std::span<const uint8_t> expected,
                                          std::span<const FieldRule> rules,
                                          std::span<const uint8_t> prefix) {
    RuleCompareResult res = match_with_rules(expected, rules, prefix);
    if (res.ok && res.length < prefix.size()) {
        res.ok = false;
        res.mismatch_offset = res.length;
    }
    return res;
}

RuleCompareResult compare_with_rules(std::span<const uint8_t> expected,
                                     std::span<const FieldRule> rules,
                                     std::span<const uint8_t> actual) {
    Moved moved;
    const FieldRule* open = nullptr;
    RuleCompareResult res = match(expected, rules, actual, moved, open);
    if (res.ok && (res.incomplete || res.length < actual.size())) {
        res.ok = false;
        res.mismatch_offset = res.length;
        if (open) res.failed_rule = *open;
    }
    return res;
}

Result<std::vector<uint8_t>> synthesize_reply(std::span<const uint8_t> recorded_reply,
                                              std::span<const FieldRule> reply_rules,
                                              const LiveRequest& request,
                                              int64_t unix_seconds,
                                              bool enforce_max_rules) {
    if (auto valid = validate_entry_rules(recorded_reply, RecordDirection::Rx, reply_rules, enforce_max_rules); !valid) {
        return std::unexpected(valid.error());
    }
    if (auto valid = validate_request_copies(request.recorded.size(), request.rules, reply_rules); !valid) {
        return std::unexpected(valid.error());
    }
    Moved in_request;
    const FieldRule* open = nullptr;
    if (const auto same = match(request.recorded, request.rules, request.received, in_request, open); !same.ok || same.incomplete) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "The request does not match the recorded one", "recorder", "synthesize_reply"));
    }

    std::vector<uint8_t> out;
    out.reserve(recorded_reply.size());
    const auto append = [&](std::span<const uint8_t> bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); };
    Moved in_reply;
    size_t rec = 0;
    for (const FieldRule* r : in_order(reply_rules)) {
        append(recorded_reply.subspan(rec, r->offset - rec));
        rec = r->offset + r->length;
        auto value = recorded_reply.subspan(r->offset, r->length);
        std::string text;
        if (r->fill == FillKind::Request) {
            const size_t from = in_request.at(r->from_offset);
            value = request.received.subspan(from, in_request.at(r->from_offset + r->length) - from);
        } else if (r->fill != FillKind::None) {
            text = r->fill == FillKind::Time ? format_utc_time(r->time_format, unix_seconds) : counter_text(*r, request.answered_before);
            value = std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size());
        }
        if (r->grows()) {
            const uint8_t delimiter = recorded_reply[rec];
            if (value.size() < r->min_length || value.size() > r->max_length ||
                !std::ranges::all_of(value, [&](uint8_t b) { return field_takes(*r, b, delimiter); })) {
                return std::unexpected(Error::make(ErrorCode::Protocol,
                    "What the reply copies from the request does not fit its field: " + r->describe(), "recorder", "synthesize_reply"));
            }
        }
        append(value);
        if (r->grows()) in_reply.field_ends(rec, out.size());
    }
    append(recorded_reply.subspan(rec));

    for (const auto& r : reply_rules) {
        if (r.kind != RuleKind::Checksum) continue;
        const FieldRule here = in_reply.at(r);
        std::ranges::copy(encode_checksum(here, out), out.begin() + static_cast<ptrdiff_t>(here.offset));
    }
    return out;
}

namespace {

constexpr std::string_view kPayloadKey = "payload_hex";
constexpr int64_t kLongestReplyUs = 366ll * 24 * 3600 * 1'000'000; // so that it can be added to a timestamp

JsonValue without_payload(const RecordedEntry& e) {
    JsonValue j = JsonValue::object();
    j["seq"] = static_cast<int64_t>(e.seq);
    j["timestamp_ns"] = e.timestamp_ns;
    j["correlation_id"] = e.correlation_id;
    j["device_id"] = e.device_id;
    j["transport"] = e.transport;
    j["direction"] = static_cast<int64_t>(e.direction);
    j["summary"] = e.summary;
    j[std::string(kPayloadKey)] = "";
    j["redacted"] = e.redacted;
    if (!e.rules.empty()) {
        JsonValue arr = JsonValue::array();
        for (const auto& r : e.rules) arr.push_back(r.to_json());
        j["rules"] = std::move(arr);
    }
    if (!e.pieces.empty()) {
        JsonValue arr = JsonValue::array();
        for (const auto& piece : e.pieces) {
            JsonValue both = JsonValue::array();
            both.push_back(static_cast<int64_t>(piece.bytes));
            both.push_back(piece.after_us);
            arr.push_back(std::move(both));
        }
        j["pieces"] = std::move(arr);
    }
    return j;
}

VoidResult refuse_pieces(const std::string& why) {
    return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid 'pieces' in recorded entry: " + why, "recorder", "validate_pieces"));
}

VoidResult parse_pieces(const JsonValue& j, std::vector<MessagePiece>& out) {
    if (!j.is_array()) return refuse_pieces("it must be a list");
    for (const auto& both : j.as_array()) {
        if (!both.is_array() || both.as_array().size() != 2 || !both.as_array()[0].is_int() || !both.as_array()[1].is_int() ||
            both.as_array()[0].as_int() < 1) {
            return refuse_pieces("each one must be [bytes, microseconds], with a byte at least");
        }
        out.push_back({static_cast<size_t>(both.as_array()[0].as_int()), both.as_array()[1].as_int()});
    }
    return {};
}

VoidResult validate_pieces(const RecordedEntry& e) {
    constexpr const char* kAllBytes = "together they must have the bytes of the payload";
    if (e.pieces.empty()) return {};
    if (e.direction != RecordDirection::Rx) return refuse_pieces("only a reply can have them");
    if (e.pieces.size() > kMaxMessagePieces) return refuse_pieces("there are more than " + std::to_string(kMaxMessagePieces));
    if (e.pieces.front().after_us != 0) return refuse_pieces("the first one must have the time 0");
    size_t rest = e.payload.size();
    int64_t last_us = 0;
    for (const auto& piece : e.pieces) {
        if (piece.bytes == 0 || piece.bytes > rest) return refuse_pieces(kAllBytes);
        rest -= piece.bytes;
        if (piece.after_us < last_us || piece.after_us > kLongestReplyUs) return refuse_pieces("each one must come after the one before it, within a year");
        last_us = piece.after_us;
    }
    if (rest != 0) return refuse_pieces(kAllBytes);
    return {};
}

/* The line of to_json().dump(), without a second copy of a payload that can be half of the file. */
void append_line(std::string& out, const RecordedEntry& e) {
    const std::string line = without_payload(e).dump();
    // In the text of another value the quotes have a backslash before them.
    const std::string begins = "\"" + std::string(kPayloadKey) + "\":\"";
    const size_t at = line.find(begins) + begins.size();
    out.append(line, 0, at);
    append_hex(out, e.payload);
    out.append(line, at);
    out.push_back('\n');
}

/* About as long as the lines of these entries. So much is reserved, because a long text must not be copied as it grows. */
template <typename Entries>
size_t expected_size(const Entries& entries) {
    constexpr size_t kRest = 256;
    size_t size = 1024;
    for (const auto& e : entries) {
        size += kRest + 24u * e.pieces.size() + 2u * e.payload.size() + e.correlation_id.size() + e.device_id.size() + e.transport.size() + e.summary.size();
    }
    return size;
}

Result<RecordedEntry> entry_without_payload(const JsonValue& j) {
    if (!j.is_object()) return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "RecordedEntry must be object", "recorder", "parse"));
    RecordedEntry e;
    if (auto* v = j.find("seq"); v && v->is_int()) e.seq = static_cast<uint64_t>(v->as_int());
    if (auto* v = j.find("timestamp_ns"); v && v->is_int()) e.timestamp_ns = v->as_int();
    if (auto* v = j.find("correlation_id"); v && v->is_string()) e.correlation_id = v->as_string();
    if (auto* v = j.find("device_id"); v && v->is_string()) e.device_id = v->as_string();
    if (auto* v = j.find("transport"); v && v->is_string()) e.transport = v->as_string();
    if (auto* v = j.find("direction"); v && v->is_int()) e.direction = static_cast<RecordDirection>(v->as_int());
    if (auto* v = j.find("summary"); v && v->is_string()) e.summary = v->as_string();
    if (auto* v = j.find("redacted"); v && v->is_bool()) e.redacted = v->as_bool();
    if (auto* rv = j.find("rules")) {
        auto parsed_rules = parse_rules_from_json(*rv);
        if (!parsed_rules) return std::unexpected(parsed_rules.error());
        e.rules = std::move(*parsed_rules);
    }
    if (auto* pv = j.find("pieces")) {
        if (auto ok = parse_pieces(*pv, e.pieces); !ok) return std::unexpected(ok.error());
    }
    return e;
}

/* One line of a recording, which can be longer than any other JSON. */
Result<JsonValue> parse_entry(std::string_view line) {
    return parse_json(line, JsonLimits{.max_bytes = kMaxMessageLine});
}

} // namespace

JsonValue RecordedEntry::to_json() const {
    JsonValue j = without_payload(*this);
    j[std::string(kPayloadKey)] = bytes_to_hex(payload);
    return j;
}

Result<RecordedEntry> RecordedEntry::from_json(const JsonValue& j) {
    auto e = entry_without_payload(j);
    if (!e) return e;
    if (auto* v = j.find(kPayloadKey); v && v->is_string()) e->payload = hex_to_bytes(v->as_string());
    if (auto ok = validate_pieces(*e); !ok) return std::unexpected(ok.error());
    return e;
}

TrafficRecorder::TrafficRecorder(size_t max_entries)
    : max_entries_(max_entries == 0 ? 1000 : max_entries) {}

std::string TrafficRecorder::sha256_hex(std::span<const uint8_t> data) {
    Sha256 sha;
    sha.add(data);
    return sha.hex();
}

void TrafficRecorder::record(std::string correlation_id,
                             std::string device_id,
                             std::string transport,
                             RecordDirection dir,
                             std::string summary,
                             std::span<const uint8_t> payload,
                             int64_t timestamp_ns,
                             std::vector<MessagePiece> pieces) {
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
        const std::string_view as_text(reinterpret_cast<const char*>(payload.data()), payload.size());
        const std::string red_pay = DiagnosticsBus::redact_sensitive(as_text);
        if (red_pay != as_text) {
            e.redacted = true;
            e.payload.assign(red_pay.begin(), red_pay.end());
            pieces.clear();
        } else {
            e.payload.assign(payload.begin(), payload.end());
        }
    } else {
        e.summary = std::move(summary);
        e.payload.assign(payload.begin(), payload.end());
    }
    e.pieces = std::move(pieces);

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
        auto j = parse_entry(line);
        if (!j) return std::unexpected(j.error());
        auto e = RecordedEntry::from_json(*j);
        if (!e) return std::unexpected(e.error());
        if (entries_.size() >= max_entries_) entries_.pop_front();
        entries_.push_back(std::move(*e));
        ++count;
    }
    return count;
}

namespace {

/* macOS keeps freed memory for a request of about the same size. */
void give_back_freed_memory() {
#ifdef __APPLE__
    malloc_zone_pressure_relief(nullptr, 0);
#endif
}

struct SessionText {
    std::string text;
    std::string entries_sha256;
    std::string payload_sha256;
};

template <typename Entries>
Result<SessionText> session_text(const SessionMetadata& meta, const Entries& entries) {
    if (meta.format_version < 1 || meta.format_version > kNewestFormat || meta.target_uri.empty()) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid session metadata", "recorder", "write_verified_jsonl"));
    }
    uint32_t out_ver = 1;
    for (const auto& e : entries) {
        if (e.payload.size() > kMaxMessageBytes) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit,
                "The message with seq " + std::to_string(e.seq) + " has " + std::to_string(e.payload.size()) + " bytes, and a recording takes at most " +
                std::to_string(kMaxMessageBytes) + " in one message", "recorder", "write_verified_jsonl"));
        }
        out_ver = std::max(out_ver, format_version_for(e.rules));
        if (!e.rules.empty()) {
            if (auto ok = validate_entry_rules(e.payload, e.direction, e.rules); !ok) {
                return std::unexpected(ok.error());
            }
        }
        if (auto ok = validate_pieces(e); !ok) return std::unexpected(ok.error());
    }

    JsonValue hdr = JsonValue::object();
    hdr["record_type"] = "pl_session_header";
    hdr["format_version"] = static_cast<int64_t>(out_ver);
    hdr["target_uri"] = meta.target_uri;
    hdr["profile_id"] = meta.profile_id;
    hdr["sim_seed"] = static_cast<int64_t>(meta.sim_seed);
    hdr["sdk_version"] = meta.sdk_version;

    SessionText out;
    const size_t size = expected_size(entries);
    if (size > kMaxRecordingBytes / 8) give_back_freed_memory(); // the copies of a long message
    out.text.reserve(size);
    out.text += hdr.dump();
    out.text.push_back('\n');
    for (const auto& e : entries) append_line(out.text, e);

    Sha256 sha;
    sha.add(out.text);
    out.entries_sha256 = sha.hex();
    out.payload_sha256 = compute_payload_sha256(entries);

    JsonValue ftr = JsonValue::object();
    ftr["record_type"] = "pl_session_footer";
    ftr["entry_count"] = static_cast<int64_t>(entries.size());
    ftr["entries_sha256"] = out.entries_sha256;
    ftr["payload_sha256"] = out.payload_sha256;

    out.text += ftr.dump();
    out.text.push_back('\n');
    return out;
}

VoidResult write_session(std::string_view file_path, Result<SessionText> session, detail::IfBlocked if_blocked,
                         std::string* out_entries_sha256, std::string* out_payload_sha256) {
    if (!session) return std::unexpected(session.error());
    if (auto written = detail::replace_file(std::string(file_path), session->text, if_blocked); !written) return written;
    if (out_entries_sha256) *out_entries_sha256 = std::move(session->entries_sha256);
    if (out_payload_sha256) *out_payload_sha256 = std::move(session->payload_sha256);
    return {};
}

} // namespace

VoidResult TrafficRecorder::write_verified_jsonl(std::string_view file_path,
                                                 const VerifiedSession& session,
                                                 std::string* out_entries_sha256,
                                                 std::string* out_payload_sha256) {
    return write_session(file_path, session_text(session.meta, session.entries), detail::IfBlocked::DropNew,
                         out_entries_sha256, out_payload_sha256);
}

VoidResult TrafficRecorder::export_verified_jsonl(std::string_view file_path,
                                                  const SessionMetadata& meta,
                                                  std::string* out_entries_sha256,
                                                  std::string* out_payload_sha256) const {
    auto session = [&] {
        std::lock_guard lk(mu_);
        return session_text(meta, entries_);
    }();
    return write_session(file_path, std::move(session), detail::IfBlocked::KeepNew, out_entries_sha256, out_payload_sha256);
}

namespace {

Result<VerifiedSession> parse_verified_jsonl_impl(std::string_view raw, bool seal_mode, bool accept_edited_bytes) {
    if (raw.empty()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Recording file is empty", "recorder", "import_verified_jsonl"));
    }
    std::string normalized;
    if (seal_mode && raw.find('\r') != std::string_view::npos) {
        normalized.reserve(raw.size());
        for (size_t i = 0; i < raw.size(); ++i) {
            if (raw[i] == '\r' && i + 1 < raw.size() && raw[i + 1] == '\n') continue;
            normalized.push_back(raw[i]);
        }
        raw = normalized;
    }
    if (!raw.empty() && raw.back() == '\n') raw.remove_suffix(1);
    if (raw.empty()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Recording file is empty", "recorder", "import_verified_jsonl"));
    }

    std::vector<std::string_view> lines;
    size_t start = 0;
    while (true) {
        size_t nl = raw.find('\n', start);
        std::string_view line = (nl == std::string_view::npos) ? raw.substr(start) : raw.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unexpected CR line ending in verified JSONL", "recorder", "import_verified_jsonl"));
        }
        if (line.empty()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Empty line in verified JSONL recording", "recorder", "import_verified_jsonl"));
        }
        lines.push_back(line);
        if (nl == std::string_view::npos) break;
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
        !hdr_ver || !hdr_ver->is_int() || hdr_ver->as_int() < 1 || hdr_ver->as_int() > static_cast<int64_t>(kNewestFormat) ||
        !hdr_uri || !hdr_uri->is_string() || hdr_uri->as_string().empty()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed or unsupported session header", "recorder", "import_verified_jsonl"));
    }
    const uint32_t fmt_ver = static_cast<uint32_t>(hdr_ver->as_int());
    if (fmt_ver == 1 && hdr_j->contains("rules")) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Format 1 recording cannot contain rules", "recorder", "import_verified_jsonl"));
    }
    if (fmt_ver >= 2) {
        if (auto ok = check_only_keys(*hdr_j, {"record_type", "format_version", "target_uri", "profile_id", "sim_seed", "sdk_version"}, "session header"); !ok) {
            return std::unexpected(ok.error());
        }
    }

    auto ftr_j = parse_json(lines.back());
    if (!ftr_j || !ftr_j->is_object()) {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid session footer JSON", "recorder", "import_verified_jsonl"));
    }
    auto* ftr_rt = ftr_j->find("record_type");
    if (!ftr_rt || !ftr_rt->is_string() || ftr_rt->as_string() != "pl_session_footer") {
        return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed session footer or SHA-256 field", "recorder", "import_verified_jsonl"));
    }
    if (fmt_ver >= 2) {
        if (auto ok = check_only_keys(*ftr_j, {"record_type", "entry_count", "entries_sha256", "payload_sha256"}, "session footer"); !ok) {
            return std::unexpected(ok.error());
        }
    }

    std::string actual_esha;
    size_t entry_lines = lines.size() - 2;
    if (!seal_mode) {
        auto* ftr_cnt = ftr_j->find("entry_count");
        auto* ftr_esha = ftr_j->find("entries_sha256");
        auto* ftr_psha = ftr_j->find("payload_sha256");
        if (!ftr_cnt || !ftr_cnt->is_int() || ftr_cnt->as_int() < 0 ||
            !ftr_esha || !ftr_esha->is_string() || !is_lower_hex_64(ftr_esha->as_string()) ||
            !ftr_psha || !ftr_psha->is_string() || !is_lower_hex_64(ftr_psha->as_string())) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Malformed session footer or SHA-256 field", "recorder", "import_verified_jsonl"));
        }

        Sha256 sha;
        sha.add(raw.substr(0, raw.size() - lines.back().size())); // all lines before the footer
        actual_esha = sha.hex();
        if (actual_esha != ftr_esha->as_string()) {
            return std::unexpected(Error::make(ErrorCode::Security, "Session entries_sha256 mismatch (tampered recording)", "recorder", "import_verified_jsonl"));
        }
        if (static_cast<size_t>(ftr_cnt->as_int()) != entry_lines) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Session entry_count mismatch", "recorder", "import_verified_jsonl"));
        }
    }

    VerifiedSession out;
    out.meta.format_version = fmt_ver;
    out.meta.target_uri = hdr_uri->as_string();
    if (auto* v = hdr_j->find("profile_id"); v && v->is_string()) out.meta.profile_id = v->as_string();
    if (auto* v = hdr_j->find("sim_seed"); v && v->is_int() && v->as_int() >= 0) out.meta.sim_seed = static_cast<uint64_t>(v->as_int());
    if (auto* v = hdr_j->find("sdk_version"); v && v->is_string()) out.meta.sdk_version = v->as_string();
    out.entries_sha256 = actual_esha;

    uint64_t prev_seq = 0;
    uint32_t needed_version = 1;
    out.entries.reserve(entry_lines);
    for (size_t i = 1; i + 1 < lines.size(); ++i) {
        const auto ej = parse_entry(lines[i]);
        if (!ej && ej.error().code == ErrorCode::ResourceLimit) {
            return std::unexpected(Error::make(ErrorCode::ResourceLimit,
                "Entry " + std::to_string(i) + " of the recording is too long to be read: " + ej.error().message + " (" +
                std::to_string(lines[i].size()) + " bytes)", "recorder", "import_verified_jsonl"));
        }
        if (!ej || !ej->is_object()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Invalid entry JSON in recording", "recorder", "import_verified_jsonl"));
        }
        if (ej->find("record_type") != nullptr) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Unexpected record_type inside entry list", "recorder", "import_verified_jsonl"));
        }
        const bool has_rules = ej->contains("rules");
        if (has_rules && fmt_ver == 1 && !seal_mode) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Format 1 recording cannot contain rules", "recorder", "import_verified_jsonl"));
        }
        if (fmt_ver >= 2 || (seal_mode && has_rules)) {
            if (auto ok = check_only_keys(*ej,
                {"seq", "timestamp_ns", "correlation_id", "device_id", "transport", "direction", "summary", "payload_hex", "redacted", "rules", "pieces"},
                "entry with rules"); !ok) {
                return std::unexpected(ok.error());
            }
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
        auto e = entry_without_payload(*ej);
        if (!e) return std::unexpected(e.error());
        e->payload = std::move(strict_payload);
        needed_version = std::max(needed_version, format_version_for(e->rules));
        if (needed_version > fmt_ver && !seal_mode) {
            return std::unexpected(Error::make(ErrorCode::Protocol,
                "Format 2 recording cannot contain fields that grow or counters", "recorder", "import_verified_jsonl"));
        }
        if (!e->rules.empty()) {
            if (auto ok = validate_entry_rules(e->payload, e->direction, e->rules); !ok) {
                return std::unexpected(ok.error());
            }
        }
        if (auto ok = validate_pieces(*e); !ok) return std::unexpected(ok.error());
        if (i > 1 && e->seq <= prev_seq) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Non-monotonic seq in recorded entry", "recorder", "import_verified_jsonl"));
        }
        prev_seq = e->seq;
        out.entries.push_back(std::move(*e));
    }

    if (seal_mode) {
        if (needed_version > 1) {
            if (auto ok = check_only_keys(*hdr_j, {"record_type", "format_version", "target_uri", "profile_id", "sim_seed", "sdk_version"}, "session header"); !ok) {
                return std::unexpected(ok.error());
            }
            if (auto ok = check_only_keys(*ftr_j, {"record_type", "entry_count", "entries_sha256", "payload_sha256"}, "session footer"); !ok) {
                return std::unexpected(ok.error());
            }
        }
        out.meta.format_version = needed_version;
        JsonValue hdr = JsonValue::object();
        hdr["record_type"] = "pl_session_header";
        hdr["format_version"] = static_cast<int64_t>(out.meta.format_version);
        hdr["target_uri"] = out.meta.target_uri;
        hdr["profile_id"] = out.meta.profile_id;
        hdr["sim_seed"] = static_cast<int64_t>(out.meta.sim_seed);
        hdr["sdk_version"] = out.meta.sdk_version;
        Sha256 sha;
        sha.add(hdr.dump() + "\n");
        for (const auto& e : out.entries) {
            std::string line;
            line.reserve(expected_size(std::span(&e, 1)));
            append_line(line, e);
            sha.add(line);
        }
        out.entries_sha256 = sha.hex();
        out.payload_sha256 = compute_payload_sha256(out.entries);
        const JsonValue* recorded = ftr_j->find("payload_sha256");
        if (!accept_edited_bytes && (!recorded || !recorded->is_string() || recorded->as_string() != out.payload_sha256)) {
            return std::unexpected(Error::make(ErrorCode::Security,
                "Recorded bytes were changed since the file was written: its payload_sha256 is wrong or missing",
                "recorder", "seal_verified_jsonl"));
        }
        return out;
    }

    std::string actual_psha = compute_payload_sha256(out.entries);
    if (actual_psha != ftr_j->find("payload_sha256")->as_string()) {
        return std::unexpected(Error::make(ErrorCode::Security, "Session payload_sha256 mismatch (tampered payload)", "recorder", "import_verified_jsonl"));
    }
    out.payload_sha256 = actual_psha;
    return out;
}

} // namespace

Result<VerifiedSession> TrafficRecorder::import_verified_jsonl_text(std::string_view raw) {
    return parse_verified_jsonl_impl(raw, false, false);
}

Result<VerifiedSession> TrafficRecorder::seal_verified_jsonl_text(std::string_view raw, bool accept_edited_bytes) {
    return parse_verified_jsonl_impl(raw, true, accept_edited_bytes);
}

Result<VerifiedSession> TrafficRecorder::import_verified_jsonl(std::string_view file_path) try {
    const std::string path(file_path);
    std::ifstream f{path, std::ios::binary};
    if (!f) {
        return std::unexpected(Error::make(ErrorCode::NotFound, "Cannot open verified JSONL file for read", "recorder", "import_verified_jsonl"));
    }
    std::string text;
    std::error_code no_size; // a pipe has none
    if (const auto size = std::filesystem::file_size(path, no_size); !no_size) text.reserve(static_cast<size_t>(std::min<uint64_t>(size, SIZE_MAX)));
    std::array<char, 65536> piece;
    while (f.read(piece.data(), static_cast<std::streamsize>(piece.size())) || f.gcount() > 0) text.append(piece.data(), static_cast<size_t>(f.gcount()));
    if (f.bad()) return std::unexpected(Error::make(ErrorCode::Io, "Failed reading " + path, "recorder", "import_verified_jsonl"));
    auto session = import_verified_jsonl_text(text);
    std::string{}.swap(text);
    give_back_freed_memory(); // of a long message, twice the size of the file
    return session;
} catch (const std::bad_alloc&) {
    return std::unexpected(Error::make(ErrorCode::ResourceLimit, "There is not enough memory to read the recording", "recorder", "import_verified_jsonl"));
} catch (const std::length_error&) {
    return std::unexpected(Error::make(ErrorCode::ResourceLimit, "The recording is too large for this program", "recorder", "import_verified_jsonl"));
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
