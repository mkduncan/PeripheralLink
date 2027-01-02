#include "exchanges.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>

int64_t RecordedExchange::SourceSlice::ended_ns() const {
    const int64_t took_ns = pieces.empty() ? 0 : pieces.back().after_us * 1000; // the reader lets it be a year at most
    return timestamp_ns > std::numeric_limits<int64_t>::max() - took_ns ? std::numeric_limits<int64_t>::max() : timestamp_ns + took_ns;
}

std::vector<std::vector<RecordedPiece>> reply_pieces(const RecordedExchange& ex) {
    // A file can hold any time. Nobody waits for longer than this.
    constexpr uint64_t kLongestPauseNs = 24u * 3600u * uint64_t{1'000'000'000};
    std::optional<int64_t> before;
    if (!ex.request_slices.empty()) before = ex.request_slices.back().timestamp_ns;
    std::vector<std::vector<RecordedPiece>> out;
    for (const auto& slices : ex.reply_slices) {
        auto& pieces = out.emplace_back();
        for (const auto& slice : slices) {
            const int64_t at_ns = slice.timestamp_ns;
            const uint64_t after = before && at_ns > *before ? static_cast<uint64_t>(at_ns) - static_cast<uint64_t>(*before) : 0u;
            pieces.push_back({slice.offset, std::chrono::nanoseconds(std::min(after, kLongestPauseNs))});
            size_t at = slice.offset;
            for (size_t p = 1; p < slice.pieces.size(); ++p) {
                at += slice.pieces[p - 1u].bytes;
                const auto pause = static_cast<uint64_t>(slice.pieces[p].after_us - slice.pieces[p - 1u].after_us) * 1000u;
                pieces.push_back({at, std::chrono::nanoseconds(std::min(pause, kLongestPauseNs))});
            }
            before = slice.ended_ns();
        }
    }
    return out;
}

bool is_udp_target_uri(std::string_view uri) {
    return uri.starts_with("udp:") || uri.starts_with("sim-udp:");
}

static bool has_several_lines(const std::vector<uint8_t>& data) {
    const auto ends_line = [](uint8_t b) { return b == '\r' || b == '\n'; };
    const auto end = std::find_if(data.begin(), data.end(), ends_line);
    return std::find_if_not(end, data.end(), ends_line) != data.end();
}

static void append_shifted_rules(std::vector<pl::FieldRule>& dst,
                                 const std::vector<pl::FieldRule>& src,
                                 size_t shift) {
    for (pl::FieldRule r : src) {
        r.offset += shift;
        if (r.kind == pl::RuleKind::Checksum) r.cover_offset += shift;
        dst.push_back(std::move(r));
    }
}

bool group_exchanges(const std::vector<pl::RecordedEntry>& entries, bool datagrams, std::vector<RecordedExchange>& out, std::string& error) {
    for (const auto& e : entries) {
        const bool request = e.direction == pl::RecordDirection::Tx;
        if (!request && e.direction != pl::RecordDirection::Rx) {
            error = "Recording holds an entry that is neither a request nor a reply (seq " + std::to_string(e.seq) + ")";
            return false;
        }
        if (!e.rules.empty()) {
            if (auto ok = pl::validate_entry_rules(e.payload, e.direction, e.rules, true); !ok) {
                error = "Entry seq " + std::to_string(e.seq) + " rules invalid: " + ok.error().message;
                return false;
            }
        }
        if (out.empty() || (request && (datagrams || !out.back().replies.empty()))) {
            if (!request && datagrams) {
                error = "The recording begins with data from the device; over UDP the client has to speak first";
                return false;
            }
            out.emplace_back();
        }
        RecordedExchange& ex = out.back();
        ex.last_seq = e.seq;
        if (request) {
            ex.several_requests = !datagrams && (!ex.request.empty() || has_several_lines(e.payload));
            const size_t shift = ex.request.size();
            ex.request.insert(ex.request.end(), e.payload.begin(), e.payload.end());
            ex.request_slices.push_back({e.seq, shift, e.payload.size(), e.timestamp_ns});
            append_shifted_rules(ex.request_rules, e.rules, shift);
        } else if (datagrams || ex.replies.empty()) {
            ex.replies.push_back(e.payload);
            ex.reply_rules.push_back(e.rules);
            ex.reply_slices.push_back({RecordedExchange::SourceSlice{e.seq, 0u, e.payload.size(), e.timestamp_ns, e.pieces}});
        } else {
            const size_t shift = ex.replies.front().size();
            ex.replies.front().insert(ex.replies.front().end(), e.payload.begin(), e.payload.end());
            ex.reply_slices.front().push_back({e.seq, shift, e.payload.size(), e.timestamp_ns, e.pieces});
            append_shifted_rules(ex.reply_rules.front(), e.rules, shift);
        }
    }
    if (out.empty()) {
        error = "Recording is empty";
        return false;
    }
    for (size_t i = 0; i < out.size(); ++i) {
        const auto& ex = out[i];
        if (!ex.request_rules.empty()) {
            if (auto ok = pl::validate_entry_rules(ex.request, pl::RecordDirection::Tx, ex.request_rules, false); !ok) {
                error = "Exchange " + std::to_string(i + 1) + " request rules invalid: " + ok.error().message;
                return false;
            }
        }
        for (size_t r = 0; r < ex.replies.size(); ++r) {
            const auto& rrules = ex.reply_rules[r];
            if (rrules.empty()) continue;
            if (auto ok = pl::validate_entry_rules(ex.replies[r], pl::RecordDirection::Rx, rrules, false); !ok) {
                error = "Exchange " + std::to_string(i + 1) + " reply rules invalid: " + ok.error().message;
                return false;
            }
            if (auto ok = pl::validate_request_copies(ex.request.size(), ex.request_rules, rrules); !ok) {
                error = "Exchange " + std::to_string(i + 1) + " " + ok.error().message;
                return false;
            }
        }
    }
    return true;
}

namespace {

bool same_request(const RecordedExchange& a, const RecordedExchange& b) {
    return pl::compare_with_rules(a.request, a.request_rules, b.request).ok;
}

bool same_exchange(const RecordedExchange& a, const RecordedExchange& b) {
    if (!same_request(a, b) || a.replies.size() != b.replies.size()) return false;
    for (size_t r = 0; r < a.replies.size(); ++r) {
        if (!pl::compare_with_rules(a.replies[r], a.reply_rules[r], b.replies[r]).ok) return false;
    }
    return true;
}

/* A stretch of both recordings: [old_at, old_at + old_n) and [new_at, new_at + new_n). */
struct Stretch {
    size_t old_at{0};
    size_t old_n{0};
    size_t new_at{0};
    size_t new_n{0};
};

constexpr size_t kAbsent = ExchangeAlignment::kAbsent;

/* Pairs exchanges with the same request, and as many as possible. */
void align_by_request(const std::vector<RecordedExchange>& old_ex, const std::vector<RecordedExchange>& new_ex,
                      const Stretch& s, ExchangeAlignment& out) {
    constexpr size_t kMaxCells = 40000;
    if (s.old_n > 0 && s.new_n > kMaxCells / s.old_n) {
        out.by_position = true;
        for (size_t k = 0; k < std::max(s.old_n, s.new_n); ++k) {
            out.pairs.emplace_back(k < s.old_n ? s.old_at + k : kAbsent, k < s.new_n ? s.new_at + k : kAbsent);
        }
        return;
    }
    const auto same = [&](size_t i, size_t j) { return same_request(old_ex[s.old_at + i], new_ex[s.new_at + j]); };
    const size_t cols = s.new_n + 1;
    std::vector<uint32_t> longest((s.old_n + 1) * cols, 0);
    for (size_t i = s.old_n; i-- > 0;) {
        for (size_t j = s.new_n; j-- > 0;) {
            longest[i * cols + j] = same(i, j) ? longest[(i + 1) * cols + (j + 1)] + 1u
                                               : std::max(longest[(i + 1) * cols + j], longest[i * cols + (j + 1)]);
        }
    }
    size_t i = 0;
    size_t j = 0;
    while (i < s.old_n || j < s.new_n) {
        if (i < s.old_n && j < s.new_n && same(i, j)) {
            out.pairs.emplace_back(s.old_at + i++, s.new_at + j++);
        } else if (j == s.new_n || (i < s.old_n && longest[(i + 1) * cols + j] >= longest[i * cols + (j + 1)])) {
            out.pairs.emplace_back(s.old_at + i++, kAbsent);
        } else {
            out.pairs.emplace_back(kAbsent, s.new_at + j++);
        }
    }
}

/*
 * The stretches between the exchanges that are the same in both (E. W. Myers, "An O(ND) Difference Algorithm and Its
 * Variations", 1986). Nothing if more than kMostChanges exchanges are only in one of them.
 */
std::optional<std::vector<Stretch>> changed_stretches(const std::vector<RecordedExchange>& old_ex,
                                                      const std::vector<RecordedExchange>& new_ex, const Stretch& s) {
    constexpr int64_t kMostChanges = 1000;
    const auto n = static_cast<int64_t>(s.old_n);
    const auto m = static_cast<int64_t>(s.new_n);
    const int64_t most = std::min(kMostChanges, n + m);
    // reached[k + most + 1]: how far into the old recording the best path on the diagonal old - new = k has come.
    std::vector<int64_t> reached(static_cast<size_t>(2 * most + 3), -1);
    const auto at = [&](std::vector<int64_t>& v, int64_t k) -> int64_t& { return v[static_cast<size_t>(k + most + 1)]; };
    const auto start = [&](std::vector<int64_t>& v, int64_t d, int64_t k) -> std::pair<int64_t, bool> {
        if (d == 0) return {0, false};
        const int64_t removed = at(v, k - 1) >= 0 && at(v, k - 1) < n ? at(v, k - 1) + 1 : -1;
        const int64_t added = at(v, k + 1) >= 0 && at(v, k + 1) - k <= m ? at(v, k + 1) : -1;
        return {std::max(removed, added), removed > added};
    };
    std::vector<std::vector<int64_t>> before; // reached[] before each round
    for (int64_t d = 0; d <= most; ++d) {
        before.push_back(reached);
        for (int64_t k = -d; k <= d; k += 2) {
            int64_t x = start(before.back(), d, k).first;
            if (x < 0) continue;
            while (x < n && x - k < m &&
                   same_exchange(old_ex[s.old_at + static_cast<size_t>(x)], new_ex[s.new_at + static_cast<size_t>(x - k)])) ++x;
            at(reached, k) = x;
            if (x < n || x - k < m) continue;

            std::vector<Stretch> changed;
            int64_t old_end = n; // of the stretch that is being put together, from the back
            int64_t new_end = m;
            int64_t old_begin = n;
            int64_t new_begin = m;
            const auto close = [&] {
                if (old_end > old_begin || new_end > new_begin) {
                    changed.push_back({s.old_at + static_cast<size_t>(old_begin), static_cast<size_t>(old_end - old_begin),
                                       s.new_at + static_cast<size_t>(new_begin), static_cast<size_t>(new_end - new_begin)});
                }
            };
            for (int64_t round = d; round >= 0; --round) {
                const auto [from, removed] = start(before[static_cast<size_t>(round)], round, k);
                if (from < x) { // the same from here to x
                    close();
                    old_end = old_begin = from;
                    new_end = new_begin = from - k;
                }
                if (round == 0) break;
                k += removed ? -1 : 1;
                x = removed ? from - 1 : from;
                old_begin = x;
                new_begin = x - k;
            }
            close();
            std::ranges::reverse(changed);
            return changed;
        }
    }
    return std::nullopt;
}

} // namespace

ExchangeAlignment align_exchanges(const std::vector<RecordedExchange>& old_ex, const std::vector<RecordedExchange>& new_ex) {
    ExchangeAlignment out;
    const size_t shorter = std::min(old_ex.size(), new_ex.size());
    size_t prefix = 0;
    while (prefix < shorter && same_exchange(old_ex[prefix], new_ex[prefix])) ++prefix;
    size_t suffix = 0;
    while (prefix + suffix < shorter && same_exchange(old_ex[old_ex.size() - 1 - suffix], new_ex[new_ex.size() - 1 - suffix])) ++suffix;

    const Stretch middle{prefix, old_ex.size() - prefix - suffix, prefix, new_ex.size() - prefix - suffix};
    std::optional<std::vector<Stretch>> stretches;
    if (middle.old_n > 0 && middle.new_n > 200 * 200 / middle.old_n) stretches = changed_stretches(old_ex, new_ex, middle);
    if (!stretches) stretches = {middle};
    for (const Stretch& s : *stretches) align_by_request(old_ex, new_ex, s, out);
    return out;
}
