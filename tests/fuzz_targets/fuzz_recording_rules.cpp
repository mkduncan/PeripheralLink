#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/json.hpp"
#include "pl/recorder.hpp"

namespace {

unsigned long long g_compared_growing = 0; // inputs in which a field that grows was compared

/* The bytes of the input, one choice each */
class Choices {
public:
    explicit Choices(std::span<const uint8_t> data) : data_(data) {}
    size_t below(size_t n) {
        if (at_ == data_.size()) return 0;
        return data_[at_++] % n;
    }
    uint8_t one_of(std::string_view s) { return static_cast<uint8_t>(s[below(s.size())]); }

private:
    std::span<const uint8_t> data_;
    size_t at_{0};
};

void must(bool ok) {
    if (!ok) std::abort();
}

/* A recorded message with fields, and a live one that its rules allow. The rules have to say so for every part of it. */
void check_made_up_message(Choices choose) {
    std::vector<uint8_t> recorded;
    std::vector<uint8_t> live;
    std::vector<pl::FieldRule> rules;
    bool grows = false;
    for (size_t field = 0, fields = 1 + choose.below(5); field < fields; ++field) {
        for (size_t i = 0, n = choose.below(4); i < n; ++i) {
            const uint8_t b = choose.one_of("AZ 09=af;");
            recorded.push_back(b);
            live.push_back(b);
        }
        pl::FieldRule r;
        r.offset = recorded.size();
        r.length = 1 + choose.below(4);
        const size_t kind = choose.below(3);
        r.kind = kind == 0 ? pl::RuleKind::Digits : kind == 1 ? pl::RuleKind::Hex : pl::RuleKind::Any;
        const std::string_view alphabet = kind == 0 ? "0123456789" : kind == 1 ? "0123456789abcdefABCDEF" : "019afAFxyz \r=";
        size_t live_length = r.length;
        if (choose.below(4) != 0) {
            grows = true;
            r.min_length = 1 + choose.below(r.length);
            r.max_length = r.length + choose.below(5);
            live_length = r.min_length + choose.below(r.max_length - r.min_length + 1);
        }
        for (size_t i = 0; i < r.length; ++i) recorded.push_back(choose.one_of(alphabet));
        for (size_t i = 0; i < live_length; ++i) live.push_back(choose.one_of(alphabet));
        const uint8_t delimiter = choose.one_of(";,/\n");
        recorded.push_back(delimiter);
        live.push_back(delimiter);
        rules.push_back(r);
    }
    if (choose.below(2) == 1) {
        pl::FieldRule r;
        r.kind = pl::RuleKind::Checksum;
        r.checksum_alg = pl::ChecksumAlgorithm::Crc16;
        r.checksum_encoding = pl::ChecksumEncoding::HexLower;
        r.crc_poly = 0x1021;
        r.crc_init = 0xFFFF;
        r.length = 4;
        for (auto* message : {&live, &recorded}) {
            r.offset = r.cover_length = message->size();
            const auto sum = pl::encode_checksum(r, *message);
            message->insert(message->end(), sum.begin(), sum.end());
        }
        rules.push_back(r);
    }
    if (grows) ++g_compared_growing;

    must(pl::validate_entry_rules(recorded, pl::RecordDirection::Rx, rules).has_value());
    must(pl::compare_with_rules(recorded, rules, recorded).ok);
    must(pl::compare_with_rules(recorded, rules, live).ok);
    must(pl::with_recorded_fields(recorded, rules, live).size() == recorded.size());
    for (size_t k = 0; k < live.size(); ++k) {
        const auto part = pl::check_prefix_with_rules(recorded, rules, std::span(live).first(k));
        must(part.ok && part.incomplete && part.length == k && part.missing > 0 && k + part.missing <= live.size());
        must(!pl::compare_with_rules(recorded, rules, std::span(live).first(k)).ok);
        // What an open field takes changes nothing else, so nothing else has to be compared again.
        if (part.open_field && part.open_room > 0 &&
            pl::field_takes(*part.open_field, live[k], recorded[part.open_field->offset + part.open_field->length])) {
            const auto next = pl::check_prefix_with_rules(recorded, rules, std::span(live).first(k + 1));
            must(next.ok && next.missing == part.missing && next.open_field == part.open_field && next.open_room + 1 == part.open_room);
        }
    }
    auto more = live;
    more.push_back(choose.one_of("0a;"));
    const auto whole = pl::match_with_rules(recorded, rules, more);
    must(whole.ok && !whole.incomplete && whole.length == live.size());
    must(!pl::compare_with_rules(recorded, rules, more).ok);

    auto broken = live;
    broken[choose.below(broken.size())] = choose.one_of("0a;,");
    (void)pl::compare_with_rules(recorded, rules, broken);

    // As a reply: numbers become counters, and the rules must accept what comes out.
    for (auto& r : rules) {
        if (r.kind == pl::RuleKind::Digits && choose.below(2) == 1) {
            r.fill = pl::FillKind::Counter;
            r.count_from = choose.below(10);
        }
    }
    const pl::LiveRequest request{{}, {}, {}, choose.below(256) * 1000 + choose.below(256)};
    const auto reply = pl::synthesize_reply(recorded, rules, request, 0);
    must(reply.has_value() && pl::compare_with_rules(recorded, rules, *reply).ok);
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    std::atexit([] { std::printf("COMPARED_UNDER_A_GROWING_FIELD=%llu\n", g_compared_growing); });
    return 0;
}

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
        if (pl::validate_entry_rules(expected, dir, rules).has_value()) {
            for (size_t k = 0; k <= actual.size() && k <= 64; ++k) {
                (void)pl::check_prefix_with_rules(expected, rules, actual.subspan(0, k));
            }
            (void)pl::compare_with_rules(expected, rules, actual);
            if (dir == pl::RecordDirection::Rx) {
                int64_t ts = static_cast<int64_t>(data[0]) * 10000000LL;
                (void)pl::synthesize_reply(expected, rules, {actual, {}, actual}, ts);
            }
            for (const auto& r : rules) {
                (void)r.to_json();
                (void)r.describe();
            }
        }
    }

    /* 3. Messages that are right by construction */
    check_made_up_message(Choices(std::span<const uint8_t>(data, size)));

    /* 4. Direct checksum/time helpers on arbitrary payloads */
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
