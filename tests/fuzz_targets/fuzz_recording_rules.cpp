#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "pl/json.hpp"
#include "pl/recorder.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 65536) return 0;

    std::string_view input(reinterpret_cast<const char*>(data), size);

    /* 1. Full in-memory verified JSONL import and seal paths */
    (void)pl::TrafficRecorder::import_verified_jsonl_text(input);
    (void)pl::TrafficRecorder::seal_verified_jsonl_text(input, true);

    /* 2. Direct rule JSON parsing, validation, streaming prefix compare, full compare, and reply synthesis */
    const size_t split = std::min<size_t>(size, (size > 2 ? (static_cast<size_t>(data[0]) + 1u) : size));
    std::string_view json_part(reinterpret_cast<const char*>(data + (size > 2 ? 1 : 0)),
                               split > 1 ? split - 1 : 0);
    auto parsed = pl::parse_json(json_part, pl::JsonLimits{16, 16384, 1024});
    if (parsed) {
        std::vector<pl::FieldRule> rules;
        if (parsed->is_array()) {
            if (auto rs = pl::parse_rules_from_json(*parsed)) rules = std::move(*rs);
        } else if (parsed->is_object()) {
            if (auto r = pl::FieldRule::from_json(*parsed)) rules.push_back(std::move(*r));
        }

        const size_t rem = size - split;
        const size_t half = rem / 2;
        std::span<const uint8_t> expected(data + split, half);
        std::span<const uint8_t> actual(data + split + half, rem - half);

        auto dir = (data[0] & 1u) ? pl::RecordDirection::Rx : pl::RecordDirection::Tx;
        if (pl::validate_entry_rules(expected.size(), dir, rules).has_value()) {
            for (size_t k = 0; k <= actual.size() && k <= 64; ++k) {
                (void)pl::check_prefix_with_rules(expected, rules, actual.subspan(0, k));
            }
            (void)pl::compare_with_rules(expected, rules, actual);
            if (dir == pl::RecordDirection::Rx) {
                int64_t ts = static_cast<int64_t>(data[0]) * 10000000LL;
                (void)pl::synthesize_reply(expected, rules, actual, ts);
            }
            for (const auto& r : rules) {
                (void)r.to_json();
                (void)r.describe();
            }
        }
    }

    /* 3. Direct checksum/time helpers on arbitrary payloads */
    std::span<const uint8_t> bytes(data, size);
    (void)pl::compute_xor(bytes, data[0]);
    (void)pl::compute_sum8(bytes, data[0]);
    (void)pl::compute_crc8(bytes, data[0], size > 1 ? data[1] : 0, (data[0] & 1u) != 0, (data[0] & 2u) != 0, size > 2 ? data[2] : 0);
    const uint16_t poly = size > 1 ? static_cast<uint16_t>((data[0] << 8) | data[1]) : 0x1021u;
    const uint16_t init = size > 3 ? static_cast<uint16_t>((data[2] << 8) | data[3]) : 0xFFFFu;
    (void)pl::compute_crc16(bytes, poly, init, (data[0] & 1u) != 0, (data[0] & 2u) != 0, poly ^ init);
    (void)pl::format_utc_time(static_cast<pl::TimeFormat>(data[0] % 5u), static_cast<int64_t>(data[0]) * 86400LL - 50000LL);
    return 0;
}
