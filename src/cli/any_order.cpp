#include "any_order.hpp"

#include <algorithm>
#include <array>
#include <bitset>
#include <compare>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <string_view>
#include <utility>

namespace {

/* What comes this long after the piece before it is no longer the reply: the device has sent it on its own. */
constexpr int64_t kUnaskedAfterNs = 1'000'000'000;

/* The bytes from `from` to `to`, with their rules. Every rule lies on one side of both. */
RecordedMessage part_of(const std::vector<uint8_t>& bytes, const std::vector<pl::FieldRule>& rules, size_t from, size_t to) {
    RecordedMessage part;
    part.bytes.assign(bytes.begin() + static_cast<ptrdiff_t>(from), bytes.begin() + static_cast<ptrdiff_t>(to));
    for (pl::FieldRule r : rules) {
        if (r.offset < from || r.offset >= to) continue;
        r.offset -= from;
        if (r.kind == pl::RuleKind::Checksum) r.cover_offset -= from;
        part.rules.push_back(std::move(r));
    }
    return part;
}

bool ends_line(uint8_t b) { return b == '\r' || b == '\n'; }

/* Where the requests begin that were sent before the reply: after each entry that ends a line. */
std::vector<size_t> request_starts(const RecordedExchange& ex) {
    // What the reply copies from the request must stay in one piece with it.
    size_t last_start = std::numeric_limits<size_t>::max();
    for (const auto& rules : ex.reply_rules) {
        for (const auto& r : rules) {
            if (r.fill == pl::FillKind::Request) last_start = std::min(last_start, r.from_offset);
        }
    }
    std::vector<size_t> starts{0};
    for (const auto& slice : ex.request_slices) {
        const size_t end = slice.offset + slice.length;
        if (end > starts.back() && end < ex.request.size() && end <= last_start && ends_line(ex.request[end - 1])) starts.push_back(end);
    }
    return starts;
}

/* The replies of an exchange, and what came after a pause. */
void take_replies(const RecordedExchange& ex, std::vector<RecordedMessage>& replies, std::vector<RecordedMessage>& unasked) {
    bool paused = false;
    std::optional<int64_t> last_ns;
    const auto is_late = [&](const RecordedExchange::SourceSlice& slice) {
        paused = paused || (last_ns && slice.timestamp_ns - *last_ns > kUnaskedAfterNs);
        last_ns = slice.timestamp_ns;
        return paused;
    };
    const auto pieces = reply_pieces(ex);
    for (size_t r = 0; r < ex.replies.size(); ++r) {
        const auto& bytes = ex.replies[r];
        const auto& slices = ex.reply_slices[r];
        const auto part = [&](size_t from, size_t to) {
            RecordedMessage message = part_of(bytes, ex.reply_rules[r], from, to);
            for (const RecordedPiece& piece : pieces[r]) {
                if (piece.at >= from && (piece.at < to || bytes.empty())) message.pieces.push_back({piece.at - from, piece.after});
            }
            return message;
        };
        const auto late = std::ranges::find_if(slices, is_late); // over a stream the pieces are in one message
        const size_t cut = late == slices.end() ? bytes.size() : late->offset;
        if (cut > 0 || late == slices.end()) replies.push_back(part(0, cut));
        if (late != slices.end()) unasked.push_back(part(cut, bytes.size()));
    }
}

/* The rules as if every field that grows were as short as it may be, and with values in one order and one notation, so that
   they depend neither on what was recorded nor on how they were written. */
std::vector<pl::FieldRule> in_one_form(std::vector<pl::FieldRule> rules) {
    std::ranges::sort(rules, {}, &pl::FieldRule::offset);
    const std::vector<pl::FieldRule> recorded = rules;
    const auto moved = [&](size_t at) {
        size_t longer = 0;
        for (const auto& r : recorded) {
            if (r.grows() && r.offset + r.length <= at) longer += r.length - r.min_length;
        }
        return at - longer;
    };
    for (auto& r : rules) {
        if (r.kind == pl::RuleKind::Checksum) {
            const size_t cover_end = moved(r.cover_offset + r.cover_length);
            r.cover_offset = moved(r.cover_offset);
            r.cover_length = cover_end - r.cover_offset;
        }
        r.offset = moved(r.offset);
        if (r.grows()) r.length = r.min_length;
        std::ranges::sort(r.values);
        const auto twice = std::ranges::unique(r.values);
        r.values.erase(twice.begin(), twice.end());
        r.values_as_hex = true;
    }
    return rules;
}

/* The same for two messages that differ only in what their rules allow. */
std::string identity_of(const RecordedMessage& message) {
    std::string key;
    key.reserve(message.bytes.size() + 1);
    std::vector<bool> in_field(message.bytes.size());
    for (const auto& r : message.rules) std::fill_n(in_field.begin() + static_cast<ptrdiff_t>(r.offset), r.length, true);
    for (const auto& r : in_one_form(message.rules)) key += r.to_json().dump(-1);
    key.push_back('\0');
    for (size_t i = 0; i < message.bytes.size(); ++i) {
        if (!in_field[i]) key.push_back(static_cast<char>(message.bytes[i]));
    }
    return key;
}

using Bytes = std::bitset<256>;

/* A byte of a message, or all of a field that grows. */
struct Place {
    uint8_t byte{0};
    bool in_field{false};
    int64_t least{1}; // so many bytes stand here
    int64_t most{1};
    Bytes takes; // if in a field
    std::vector<size_t> next{}; // the places that can follow

    [[nodiscard]] bool meets(const Place& other) const {
        if (!in_field && !other.in_field) return byte == other.byte;
        if (!in_field) return other.takes.test(byte);
        return other.in_field ? (takes & other.takes).any() : takes.test(other.byte);
    }
};

Bytes bytes_that(auto&& accepts) {
    Bytes out;
    for (size_t b = 0; b < out.size(); ++b) out.set(b, accepts(static_cast<uint8_t>(b)));
    return out;
}

/* What can stand at each byte of a field. Of a checksum over other fields only its digits are known. */
Bytes taken_at(const pl::FieldRule& r, size_t at, uint8_t delimiter) {
    pl::FieldRule digits;
    digits.kind = pl::RuleKind::Hex;
    switch (r.kind) {
        case pl::RuleKind::Values:
            return bytes_that([&](uint8_t b) { return std::ranges::any_of(r.values, [&](const auto& v) { return v[at] == b; }); });
        case pl::RuleKind::Checksum:
            if (r.checksum_encoding == pl::ChecksumEncoding::HexUpper) digits.hex_case = pl::HexCase::Upper;
            else if (r.checksum_encoding == pl::ChecksumEncoding::HexLower) digits.hex_case = pl::HexCase::Lower;
            else return Bytes{}.set();
            return bytes_that([&](uint8_t b) { return pl::field_takes(digits, b, 0); });
        case pl::RuleKind::Any:
            if (!r.grows()) return Bytes{}.set();
            [[fallthrough]];
        default:
            return bytes_that([&](uint8_t b) { return pl::field_takes(r, b, delimiter); });
    }
}

/* Every message that fits is a way from a place in `first` to the end, whose number is the number of places. */
struct Places {
    std::vector<Place> all;
    std::vector<size_t> first;
    size_t length{0};     // of the messages, if no field grows
    bool grows{false};
    bool branches{false}; // a field takes one of several values
};

Places places_of(const RecordedMessage& message) {
    Places places;
    places.length = message.bytes.size();
    std::vector<size_t> ends; // the places before the one that is added next
    const auto follow_with = [&](const std::vector<size_t>& starts) {
        if (places.first.empty()) places.first = starts;
        for (const size_t end : ends) places.all[end].next = starts;
    };
    const auto add = [&](Place place) {
        follow_with({places.all.size()});
        ends = {places.all.size()};
        places.all.push_back(std::move(place));
    };
    /* Values with the same beginning share its places. So there is one way for each value. */
    const auto add_values = [&](std::vector<std::vector<uint8_t>> values) {
        std::ranges::sort(values);
        const auto twice = std::ranges::unique(values);
        values.erase(twice.begin(), twice.end());
        std::vector<size_t> starts;
        std::vector<size_t> last;
        std::vector<size_t> way;
        for (size_t v = 0; v < values.size(); ++v) {
            const auto same = v == 0 ? 0u : static_cast<size_t>(std::ranges::mismatch(values[v - 1u], values[v]).in2 - values[v].begin());
            way.resize(same);
            for (size_t at = same; at < values[v].size(); ++at) {
                (at == 0 ? starts : places.all[way.back()].next).push_back(places.all.size());
                way.push_back(places.all.size());
                places.all.push_back({.byte = 0, .in_field = true, .takes = Bytes{}.set(values[v][at])});
            }
            last.push_back(way.back());
        }
        follow_with(starts);
        ends = last;
        places.branches = true;
    };
    std::vector<pl::FieldRule> rules = message.rules;
    std::ranges::sort(rules, {}, &pl::FieldRule::offset);
    const auto covers_no_field = [&](const pl::FieldRule& checksum) {
        return std::ranges::none_of(rules, [&](const pl::FieldRule& r) {
            return r.offset < checksum.cover_offset + checksum.cover_length && checksum.cover_offset < r.offset + r.length;
        });
    };
    auto rule = rules.begin();
    for (size_t i = 0; i < message.bytes.size();) {
        if (rule == rules.end() || i < rule->offset) {
            add({.byte = message.bytes[i++], .in_field = false, .takes = {}});
            continue;
        }
        const size_t end = rule->offset + rule->length;
        const uint8_t delimiter = end < message.bytes.size() ? message.bytes[end] : uint8_t{0};
        if (rule->kind == pl::RuleKind::Values && rule->length > 1u) {
            add_values(rule->values);
        } else if (rule->kind == pl::RuleKind::Checksum && covers_no_field(*rule)) {
            for (const uint8_t b : pl::encode_checksum(*rule, message.bytes)) add({.byte = 0, .in_field = true, .takes = Bytes{}.set(b)});
        } else if (rule->grows()) {
            add({.byte = 0,
                 .in_field = true,
                 .least = static_cast<int64_t>(rule->min_length),
                 .most = static_cast<int64_t>(rule->max_length),
                 .takes = taken_at(*rule, 0, delimiter)});
        } else {
            for (size_t at = 0; at < rule->length; ++at) add({.byte = 0, .in_field = true, .takes = taken_at(*rule, at, delimiter)});
        }
        places.grows = places.grows || rule->grows();
        i = end;
        ++rule;
    }
    follow_with({places.all.size()});
    return places;
}

/* The fewest and the most bytes of a message that fits. */
std::pair<size_t, size_t> lengths_of(const RecordedMessage& message) {
    std::pair<size_t, size_t> lengths{message.bytes.size(), message.bytes.size()};
    for (const auto& r : message.rules) {
        if (!r.grows()) continue;
        lengths.first -= r.length - r.min_length;
        lengths.second += r.max_length - r.length;
    }
    return lengths;
}

struct Span {
    int64_t low{1};
    int64_t high{1};

    auto operator<=>(const Span&) const = default;

    [[nodiscard]] Span plus_one() const { return {low + 1, high + 1}; }
    void meet(int64_t from, int64_t to) {
        low = std::max(low, from);
        high = std::min(high, to);
    }
};

/*
 * A place in each of two messages that the same byte can have reached. It is the first, second ... byte there: `in_a` and
 * `in_b` say which it can be, and `apart` by how much the two can differ.
 */
struct Pair {
    size_t a{0};
    size_t b{0};
    Span in_a{};
    Span in_b{};
    Span apart{0, 0};

    auto operator<=>(const Pair&) const = default;

    /* What is left when no more than these are possible. Each of the three follows from the other two. */
    [[nodiscard]] std::optional<Pair> within(Span a_only, Span b_only) const {
        Pair out = *this;
        out.in_a.meet(a_only.low, a_only.high);
        out.in_b.meet(b_only.low, b_only.high);
        out.in_a.meet(out.in_b.low + out.apart.low, out.in_b.high + out.apart.high);
        out.in_b.meet(out.in_a.low - out.apart.high, out.in_a.high - out.apart.low);
        out.apart.meet(out.in_a.low - out.in_b.high, out.in_a.high - out.in_b.low);
        if (out.in_a.low > out.in_a.high || out.in_b.low > out.in_b.high || out.apart.low > out.apart.high) return std::nullopt;
        return out;
    }
};

enum class BothFit { Never, FirstWins, SecondWins, Undecided };

/* Whether one message can fit both, and which of them it then means: the one that has no field where the other has one. */
BothFit both_fit(const Places& places_a, const Places& places_b) {
    const auto& a = places_a.all;
    const auto& b = places_b.all;
    if (!places_a.grows && !places_b.grows && places_a.length != places_b.length) return BothFit::Never;
    bool a_is_exact = false; // somewhere where b has a field
    bool b_is_exact = false;
    const auto compare = [&](const Place& at_a, const Place& at_b) {
        a_is_exact = a_is_exact || (!at_a.in_field && at_b.in_field);
        b_is_exact = b_is_exact || (at_a.in_field && !at_b.in_field);
    };
    if (!places_a.grows && !places_b.grows && !places_a.branches && !places_b.branches) {
        for (size_t i = 0; i < a.size(); ++i) {
            if (!a[i].meets(b[i])) return BothFit::Never;
        }
        for (size_t i = 0; i < a.size(); ++i) compare(a[i], b[i]);
    } else {
        // Every pair of places that the next byte of one message can have reached, and from where.
        std::map<Pair, std::vector<Pair>> reached_from;
        std::vector<Pair> open;
        for (const size_t i : places_a.first) {
            for (const size_t j : places_b.first) {
                open.push_back({.a = i, .b = j});
                reached_from[open.back()];
            }
        }
        while (!open.empty()) {
            const Pair at = open.back();
            open.pop_back();
            if (at.a == a.size() || at.b == b.size() || !a[at.a].meets(b[at.b])) continue;
            const Place& in_a = a[at.a];
            const Place& in_b = b[at.b];
            const auto step = [&](Pair to) {
                const auto [next, is_new] = reached_from.try_emplace(to);
                next->second.push_back(at);
                if (is_new) open.push_back(to);
            };
            Pair here = at;
            if (in_a.most > 1 && in_b.most > 1) { // more bytes can follow that stand here in both
                here.in_a.high = in_a.most;
                here.in_b.high = in_b.most;
            }
            if (here.within({in_a.least, in_a.most}, {in_b.least, in_b.most})) {
                for (const size_t i : in_a.next) {
                    for (const size_t j : in_b.next) step({.a = i, .b = j});
                }
            }
            if (const auto left = here.within({1, in_a.most - 1}, {in_b.least, in_b.most})) {
                const Span more = left->in_a.plus_one();
                for (const size_t j : in_b.next) step({.a = at.a, .b = j, .in_a = more, .in_b = {}, .apart = {more.low - 1, more.high - 1}});
            }
            if (const auto left = here.within({in_a.least, in_a.most}, {1, in_b.most - 1})) {
                const Span more = left->in_b.plus_one();
                for (const size_t i : in_a.next) step({.a = i, .b = at.b, .in_a = {}, .in_b = more, .apart = {1 - more.high, 1 - more.low}});
            }
        }
        const Pair end{.a = a.size(), .b = b.size()};
        if (!reached_from.contains(end)) return BothFit::Never;
        // Only the ways that lead to the end of both count.
        std::map<Pair, bool> seen{{end, true}};
        open = {end};
        while (!open.empty()) {
            const Pair at = open.back();
            open.pop_back();
            for (const Pair& from : reached_from[at]) {
                compare(a[from.a], b[from.b]);
                if (seen.try_emplace(from, true).second) open.push_back(from);
            }
        }
    }
    if (a_is_exact == b_is_exact) return BothFit::Undecided;
    return a_is_exact ? BothFit::FirstWins : BothFit::SecondWins;
}

std::vector<size_t> all_but(std::vector<size_t> requests, size_t one) {
    std::erase(requests, one);
    return requests;
}

} // namespace

RequestBook::RequestBook(const std::vector<RecordedExchange>& exchanges, bool datagrams) : datagrams_(datagrams) {
    std::vector<size_t> before; // over UDP, a request without a reply is an exchange of its own
    for (size_t i = 0; i < exchanges.size(); ++i) (void)take(exchanges[i], i + 1u, before);
}

std::vector<size_t> RequestBook::add(std::span<const RecordedExchange> added, size_t number) {
    for (auto& request : requests_) {
        for (auto& answer : request.answers) answer.exchange += answer.exchange >= number ? added.size() : 0u;
    }
    std::vector<size_t> before;
    std::vector<size_t> requests;
    for (const auto& ex : added) std::ranges::copy(take(ex, number++, before), std::back_inserter(requests));
    return requests;
}

std::vector<size_t> RequestBook::take(const RecordedExchange& ex, size_t number, std::vector<size_t>& before) {
    if (ex.request.empty() && !datagrams_) { // the device spoke first
        for (size_t r = 0; r < ex.replies.size(); ++r) greeting_.push_back({ex.replies[r], ex.reply_rules[r]});
        return {};
    }
    const std::vector<size_t> starts = datagrams_ ? std::vector<size_t>{0} : request_starts(ex);
    std::vector<size_t> requests;
    for (size_t s = 0; s < starts.size(); ++s) {
        const bool last = s + 1u == starts.size();
        RecordedAnswer answer;
        answer.exchange = number;
        answer.request = part_of(ex.request, ex.request_rules, starts[s], last ? ex.request.size() : starts[s + 1u]);
        if (last) {
            take_replies(ex, answer.replies, answer.unasked);
            for (auto* messages : {&answer.replies, &answer.unasked}) {
                for (auto& message : *messages) {
                    for (auto& r : message.rules) {
                        if (r.fill == pl::FillKind::Request) r.from_offset -= starts[s];
                    }
                }
            }
        }
        const size_t request = known_.try_emplace(identity_of(answer.request), requests_.size()).first->second;
        if (request == requests_.size()) requests_.emplace_back();
        answer.before = all_but(before, request);
        longest_before_ = std::max(longest_before_, answer.before.size());
        if (answer.replies.empty()) before.push_back(request);
        else before.clear();
        requests_[request].answers.push_back(std::move(answer));
        requests.push_back(request);
    }
    return requests;
}

std::optional<RequestBook::Ambiguous> RequestBook::ambiguous() const {
    // The places of a message need a hundred times its memory. So they are made only for two that can have the same length.
    std::vector<std::pair<size_t, size_t>> lengths;
    lengths.reserve(requests_.size());
    for (const auto& request : requests_) lengths.push_back(lengths_of(request.message()));
    std::vector<std::optional<Places>> places(requests_.size());
    const auto places_at = [&](size_t i) -> const Places& {
        if (!places[i]) places[i] = places_of(requests_[i].message());
        return *places[i];
    };
    for (size_t i = 0; i < requests_.size(); ++i) {
        if (requests_[i].message().rules.empty()) continue; // two without rules are different
        for (size_t j = 0; j < requests_.size(); ++j) {
            if (j == i || (j < i && !requests_[j].message().rules.empty())) continue;
            if (lengths[i].second < lengths[j].first || lengths[j].second < lengths[i].first) continue;
            if (both_fit(places_at(i), places_at(j)) == BothFit::Undecided) {
                return Ambiguous{&requests_[std::min(i, j)].answers.front(), &requests_[std::max(i, j)].answers.front()};
            }
        }
    }
    return std::nullopt;
}

RequestBook::Match RequestBook::find(std::span<const uint8_t> data) const {
    Match whole;
    Match nearest;
    bool more_can_come = false;
    for (size_t i = 0; i < requests_.size(); ++i) {
        const RecordedMessage& message = requests_[i].message();
        auto cmp = datagrams_ ? pl::compare_with_rules(message.bytes, message.rules, data) : pl::match_with_rules(message.bytes, message.rules, data);
        if (cmp.ok && !cmp.incomplete) {
            const size_t length = datagrams_ ? data.size() : cmp.length;
            const bool better = whole.found == Found::Unknown || length > whole.length ||
                                (length == whole.length && both_fit(places_of(message), places_of(requests_[whole.request].message())) == BothFit::FirstWins);
            if (better) whole = {Found::Whole, i, length, {}};
            continue;
        }
        const bool part = !datagrams_ && cmp.ok;
        more_can_come = more_can_come || part;
        if (whole.found == Found::Unknown && (i == 0 || (part && nearest.found == Found::Unknown) ||
                                              (part == (nearest.found == Found::Part) && cmp.mismatch_offset > nearest.why.mismatch_offset))) {
            nearest = {part ? Found::Part : Found::Unknown, i, 0, std::move(cmp)};
        }
    }
    if (whole.found == Found::Unknown) return nearest;
    if (more_can_come) whole.found = Found::WholeOrMore;
    return whole;
}

ClientMemory::ClientMemory(const RequestBook& book) : book_(book) {}

const RecordedAnswer& ClientMemory::ask(size_t request) {
    const auto& answers = book_.requests()[request].answers;
    if (asked_.size() <= request) { // the book can have grown
        asked_.resize(request + 1u);
        told_.resize(request + 1u);
    }
    told_[request].resize(answers.size());
    const std::vector<size_t> before = all_but(before_, request);
    const auto fits = [&](const RecordedAnswer& a) { return a.before == before; };
    const bool any_fits = std::ranges::any_of(answers, fits);
    request_ = request;
    for (size_t i = 0; i < answers.size(); ++i) {
        if (any_fits && !fits(answers[i])) continue;
        answer_ = i;
        if (!told_[request][i]) break;
    }
    asked_[request] = true;
    return answers[answer_];
}

bool ClientMemory::told() {
    const bool first_time = !told_[request_][answer_];
    told_[request_][answer_] = true;
    if (book_.requests()[request_].answers[answer_].replies.empty()) {
        // When there is one more of a request than in the longest, no answer of another request fits any more.
        if (static_cast<size_t>(std::ranges::count(before_, request_)) <= book_.longest_before()) before_.push_back(request_);
    } else {
        before_.clear();
    }
    return first_time;
}
