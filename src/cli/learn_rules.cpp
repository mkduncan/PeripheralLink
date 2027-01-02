#include "learn_rules.hpp"

#include "exchanges.hpp"
#include "piece_times.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <utility>

namespace {

using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;

bool is_digit(uint8_t b) { return b >= '0' && b <= '9'; }
bool is_letter(uint8_t b) { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'); }
bool is_hex(uint8_t b) { return is_digit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F'); }

Bytes copy_of(View v) { return {v.begin(), v.end()}; }

bool all_equal(const std::vector<View>& values) {
    return std::ranges::all_of(values, [&](View v) { return std::ranges::equal(v, values.front()); });
}

bool same_length(const std::vector<View>& values) {
    return std::ranges::all_of(values, [&](View v) { return v.size() == values.front().size(); });
}

SeenValues seen_values(const std::vector<View>& values) {
    const auto other = std::ranges::find_if(values, [&](View v) { return !std::ranges::equal(v, values.front()); });
    return {copy_of(values.front()), copy_of(other == values.end() ? values.front() : *other)};
}

// ---------------------------------------------------------------------------------------------------------------------
// Checksums

/* Where a checksum stands, counted so that it fits messages of every length. */
struct ChecksumPlace {
    pl::FieldRule rule;  // algorithm and encoding
    size_t cover_from{0};
    size_t between{0};   // bytes between the range and the checksum
    size_t after{0};     // bytes after the checksum
    unsigned bits{0};
    bool text{false};
};

/* The rule for a message of this length, or nothing if it is too short. */
std::optional<pl::FieldRule> place_checksum(const ChecksumPlace& p, size_t message_length) {
    if (message_length < p.cover_from + 1u + p.between + p.rule.length + p.after) return std::nullopt;
    pl::FieldRule r = p.rule;
    r.offset = message_length - p.after - r.length;
    r.cover_offset = p.cover_from;
    r.cover_length = r.offset - p.between - p.cover_from;
    return r;
}

std::vector<ChecksumPlace> known_checksums() {
    using Alg = pl::ChecksumAlgorithm;
    using Enc = pl::ChecksumEncoding;
    struct Kind {
        Alg algorithm;
        uint16_t poly, init;
        bool reflected;
        uint16_t xor_out;
    };
    constexpr std::array<Kind, 11> kinds{{
        {Alg::Xor, 0, 0, false, 0},
        {Alg::Sum, 0, 0, false, 0},
        {Alg::Crc8, 0x07, 0x00, false, 0},        // SMBus
        {Alg::Crc8, 0x31, 0x00, true, 0},         // 1-Wire
        {Alg::Crc8, 0x31, 0xFF, false, 0},        // NRSC-5
        {Alg::Crc16, 0x1021, 0xFFFF, false, 0},   // CCITT-FALSE
        {Alg::Crc16, 0x1021, 0x0000, false, 0},   // XMODEM
        {Alg::Crc16, 0x8005, 0xFFFF, true, 0},    // Modbus
        {Alg::Crc16, 0x8005, 0x0000, true, 0},    // ARC
        {Alg::Crc16, 0x1021, 0x0000, true, 0},    // Kermit
        {Alg::Crc16, 0x1021, 0xFFFF, true, 0xFFFF} // X-25
    }};
    std::vector<ChecksumPlace> out;
    for (const Kind& k : kinds) {
        const bool wide = k.algorithm == Alg::Crc16;
        for (const Enc enc : {Enc::HexUpper, Enc::HexLower, Enc::Binary, Enc::Be, Enc::Le}) {
            const bool text = enc == Enc::HexUpper || enc == Enc::HexLower;
            if (!text && (enc == Enc::Binary) == wide) continue;
            ChecksumPlace p;
            p.rule.kind = pl::RuleKind::Checksum;
            p.rule.checksum_alg = k.algorithm;
            p.rule.checksum_encoding = enc;
            p.rule.crc_poly = k.poly;
            p.rule.crc_init = k.init;
            p.rule.crc_ref_in = p.rule.crc_ref_out = k.reflected;
            p.rule.crc_xor_out = k.xor_out;
            p.rule.length = (wide ? 2u : 1u) * (text ? 2u : 1u);
            p.bits = wide ? 16u : 8u;
            p.text = text;
            for (p.cover_from = 0; p.cover_from <= 2; ++p.cover_from) {
                for (p.between = 0; p.between <= 2; ++p.between) {
                    for (p.after = 0; p.after <= 2; ++p.after) out.push_back(p);
                }
            }
        }
    }
    return out;
}

/* Finds what is right in every message, and in so many different ones that it cannot be chance. */
class ChecksumSearch {
public:
    /* All versions of one message */
    void add(const std::vector<View>& versions) {
        for (const View v : versions) {
            auto [it, is_new] = right_in_.try_emplace(copy_of(v));
            if (!is_new) continue;
            for (size_t i = 0; i < known_.size(); ++i) {
                const auto rule = place_checksum(known_[i], v.size());
                if (!rule) continue;
                const View there = v.subspan(rule->offset, rule->length);
                if (known_[i].text && !std::ranges::all_of(there, is_hex)) continue;
                if (!std::ranges::equal(there, pl::encode_checksum(*rule, v))) continue;
                it->second.insert(i);
                evidence_[i] += known_[i].bits;
            }
        }
    }

    [[nodiscard]] std::optional<ChecksumPlace> find(const std::vector<View>& versions) const {
        std::optional<size_t> best;
        for (const size_t i : right_in_.at(copy_of(versions.front()))) {
            // About a thousand places are tried: 24 bits leave one chance in ten thousand.
            if (evidence_[i] < (known_[i].text ? 16u : 24u)) continue;
            if (best && evidence_[i] <= evidence_[*best]) continue;
            if (std::ranges::all_of(versions, [&](View v) { return right_in_.at(copy_of(v)).contains(i); })) best = i;
        }
        return best ? std::optional(known_[*best]) : std::nullopt;
    }

private:
    std::vector<ChecksumPlace> known_ = known_checksums();
    std::map<Bytes, std::set<size_t>> right_in_;
    std::vector<unsigned> evidence_ = std::vector<unsigned>(known_.size(), 0u);
};

// ---------------------------------------------------------------------------------------------------------------------
// Fields

enum class Kind { Digits, Letters, Word, Other };

/* A part of a message, for each version where it is. A Word has letters and digits that are not the same in all. */
struct Part {
    Kind kind{Kind::Other};
    std::vector<size_t> at;
    std::vector<View> values;
    [[nodiscard]] bool differs() const { return !all_equal(values); }
    [[nodiscard]] bool is(char c) const { return kind == Kind::Other && values.front().front() == static_cast<uint8_t>(c); }
};

/* Runs of letters and of digits, or of both together, and every other byte by itself. */
std::vector<std::pair<size_t, size_t>> split(View v, bool words) {
    const auto class_of = [&](uint8_t b) { return is_digit(b) ? 1 : !is_letter(b) ? 0 : words ? 1 : 2; };
    std::vector<std::pair<size_t, size_t>> out;
    for (size_t i = 0; i < v.size();) {
        size_t end = i + 1;
        const int c = class_of(v[i]);
        while (c != 0 && end < v.size() && class_of(v[end]) == c) ++end;
        out.emplace_back(i, end - i);
        i = end;
    }
    return out;
}

/* Divides all versions alike. False if they have not the same parts. */
bool split_alike(const std::vector<View>& versions, const std::vector<size_t>& at, bool words, std::vector<Part>& out) {
    std::vector<std::vector<std::pair<size_t, size_t>>> splits;
    for (const View v : versions) splits.push_back(split(v, words));
    if (std::ranges::any_of(splits, [&](const auto& s) { return s.size() != splits.front().size(); })) return false;
    std::vector<Part> parts;
    for (size_t p = 0; p < splits.front().size(); ++p) {
        Part part;
        for (size_t k = 0; k < versions.size(); ++k) {
            part.at.push_back(at[k] + splits[k][p].first);
            part.values.push_back(versions[k].subspan(splits[k][p].first, splits[k][p].second));
        }
        const auto all = [&](auto&& pred) {
            return std::ranges::all_of(part.values, [&](View v) { return std::ranges::all_of(v, pred); });
        };
        part.kind = all(is_digit)                                              ? Kind::Digits
                    : all(is_letter)                                           ? Kind::Letters
                    : all([](uint8_t b) { return is_digit(b) || is_letter(b); }) ? Kind::Word
                                                                               : Kind::Other;
        // Digits and hexadecimal digits that differ have a rule for them; everything else must be the same.
        if (part.differs() && !(part.kind == Kind::Digits || (words && part.kind != Kind::Other))) return false;
        parts.push_back(std::move(part));
    }
    out.insert(out.end(), std::make_move_iterator(parts.begin()), std::make_move_iterator(parts.end()));
    return true;
}

/* Whether these are the same request, apart from numbers. */
bool asks_the_same(const std::vector<View>& versions) {
    std::vector<Part> words;
    return split_alike(versions, std::vector<size_t>(versions.size(), 0), true, words) &&
           std::ranges::none_of(words, [](const Part& w) { return w.kind == Kind::Letters && w.differs(); });
}

struct FoundRule {
    pl::FieldRule rule; // places count in the message of the first recording
    std::vector<Bytes> values;
};

struct Message {
    size_t exchange{0};
    bool request{false};
    size_t reply{0};
    std::vector<View> versions;
    std::vector<FoundRule> found;
};

class MessageRules {
public:
    MessageRules(Message& m, std::vector<Unexplained>& left) : m_(m), left_(left) {}

    void find(const std::optional<ChecksumPlace>& checksum) {
        const size_t n = m_.versions.size();
        std::vector<View> before = m_.versions;
        std::vector<View> after(n);
        std::vector<size_t> after_at(n);
        if (checksum) {
            FoundRule f;
            f.rule = *place_checksum(*checksum, m_.versions.front().size());
            for (size_t k = 0; k < n; ++k) {
                const size_t at = m_.versions[k].size() - checksum->after - f.rule.length;
                before[k] = m_.versions[k].first(at);
                f.values.push_back(copy_of(m_.versions[k].subspan(at, f.rule.length)));
                after_at[k] = at + f.rule.length;
                after[k] = m_.versions[k].subspan(after_at[k]);
            }
            checksum_ = f.rule;
            m_.found.push_back(std::move(f));
        }
        fields_of(before, std::vector<size_t>(n, 0));
        fields_of(after, after_at);
    }

private:
    void name(size_t offset, std::string why, SeenValues seen) {
        left_.push_back({m_.exchange, m_.request, offset, std::move(why), std::move(seen)});
    }

    void fields_of(const std::vector<View>& versions, const std::vector<size_t>& at) {
        if (all_equal(versions)) return;
        std::vector<Part> words;
        if (!split_alike(versions, at, true, words)) {
            const auto other = *std::ranges::find_if(versions, [&](View v) { return !std::ranges::equal(v, versions.front()); });
            const auto first = static_cast<size_t>(std::ranges::mismatch(versions.front(), other).in1 - versions.front().begin());
            const auto rest = [&](View v) { return copy_of(v.subspan(std::min(first, v.size()))); };
            return name(at.front() + first, "the text is another one", {rest(versions.front()), rest(other)});
        }
        std::vector<Part> parts;
        for (Part& w : words) {
            if (w.kind != Kind::Word && (w.kind != Kind::Letters || !w.differs())) {
                parts.push_back(std::move(w));
            } else if (!split_alike(w.values, w.at, false, parts)) {
                parts.push_back(std::move(w));
            }
        }
        for (size_t i = 0; i < parts.size();) {
            if (parts[i].kind == Kind::Digits) {
                i = numbers(parts, i);
            } else {
                if (parts[i].differs()) hexadecimal(parts[i]);
                ++i;
            }
        }
    }

    void hexadecimal(const Part& p) {
        const auto all = [&](auto&& pred) {
            return std::ranges::all_of(p.values, [&](View v) { return std::ranges::all_of(v, pred); });
        };
        if (!all(is_hex) || !same_length(p.values)) return name(p.at.front(), "the text is another one", seen_values(p.values));
        pl::FieldRule r;
        r.offset = p.at.front();
        r.length = p.values.front().size();
        r.kind = pl::RuleKind::Hex;
        r.hex_case = all([](uint8_t b) { return b < 'a'; })                 ? pl::HexCase::Upper
                     : all([](uint8_t b) { return is_digit(b) || b >= 'a'; }) ? pl::HexCase::Lower
                                                                            : pl::HexCase::Any;
        add(std::move(r), p.values);
    }

    /* Numbers that belong together: the parts of a clock, of a decimal number, of a version. Returns the end of it. */
    static size_t joined_end(const std::vector<Part>& parts, size_t i, std::string_view joints) {
        size_t end = i + 1;
        while (end + 1 < parts.size() && parts[end + 1].kind == Kind::Digits &&
               std::ranges::any_of(joints, [&](char c) { return parts[end].is(c); })) end += 2;
        return end;
    }

    /* A date such as 2026-12-29 ends at the result; without one, that is `i`. */
    static size_t date_end(const std::vector<Part>& parts, size_t i) {
        const size_t end = joined_end(parts, i, "-/");
        return end == i + 5 && joined_end(parts, end - 1, ":.") == end ? end : i;
    }

    size_t numbers(const std::vector<Part>& parts, size_t i) {
        size_t end = date_end(parts, i);
        if (end == i) {
            end = joined_end(parts, i, ":.");
        } else if (end + 3 < parts.size() && parts[end + 1].kind == Kind::Digits && parts[end + 2].is(':') &&
                   (parts[end].is(' ') || (parts[end].kind == Kind::Letters && parts[end].values.front().size() == 1 &&
                                           parts[end].values.front().front() == 'T'))) {
            end = joined_end(parts, end + 1, ":."); // a clock after the date
        }
        bool differs = false;
        size_t dots = 0;
        for (size_t p = i; p < end; ++p) {
            differs = differs || parts[p].differs();
            dots += parts[p].is('.') ? 1u : 0u;
        }
        if (!differs) return end;
        if (dots >= 2) {
            std::vector<View> whole;
            for (size_t k = 0; k < m_.versions.size(); ++k) {
                const size_t to = parts[end - 1].at[k] + parts[end - 1].values[k].size();
                whole.push_back(m_.versions[k].subspan(parts[i].at[k], to - parts[i].at[k]));
            }
            name(parts[i].at.front(), "a version or an address is not a number", seen_values(whole));
            return end;
        }
        for (size_t p = i; p < end; ++p) {
            if (parts[p].kind == Kind::Digits) number(parts[p], p + 1 < parts.size());
        }
        return end;
    }

    void number(const Part& p, bool has_delimiter) {
        size_t longest = 0;
        bool leading_zero = false;
        for (const View v : p.values) {
            longest = std::max(longest, v.size());
            leading_zero = leading_zero || (v.size() > 1 && v.front() == '0');
        }
        pl::FieldRule r;
        r.offset = p.at.front();
        r.length = p.values.front().size();
        r.kind = pl::RuleKind::Digits;
        const auto divides = [&](size_t at) { return checksum_ && at > r.offset && at < r.offset + r.length; };
        const bool divided = checksum_ && (divides(checksum_->cover_offset) || divides(checksum_->cover_offset + checksum_->cover_length));
        if (!leading_zero && has_delimiter && !divided) {
            r.min_length = 1;
            r.max_length = std::max<size_t>(longest, 10);
        } else if (!same_length(p.values)) {
            return name(r.offset, leading_zero ? "a number with leading zeros has another length" : "a number has another length, and no byte ends it",
                        seen_values(p.values));
        }
        add(std::move(r), p.values);
    }

    void add(pl::FieldRule rule, const std::vector<View>& values) {
        FoundRule f;
        f.rule = std::move(rule);
        for (const View v : values) f.values.push_back(copy_of(v));
        m_.found.push_back(std::move(f));
    }

    Message& m_;
    std::vector<Unexplained>& left_;
    std::optional<pl::FieldRule> checksum_;
};

/* A field of the reply that is the same as one of the request in every recording comes from there. */
void find_copies(const Message& request, Message& reply) {
    for (FoundRule& f : reply.found) {
        if (f.rule.kind == pl::RuleKind::Checksum || std::ranges::all_of(f.values, [&](const Bytes& v) { return v == f.values.front(); })) continue;
        const auto from = std::ranges::find_if(request.found, [&](const FoundRule& q) {
            return q.rule.kind == f.rule.kind && q.values == f.values && (f.rule.grows() || !q.rule.grows());
        });
        if (from == request.found.end()) continue;
        f.rule.fill = pl::FillKind::Request;
        f.rule.from_offset = from->rule.offset;
    }
}

/* Puts the rules into the entries that hold the message, which become one if a rule needs more than one of them. */
void add_to_entries(const Message& m, const std::vector<RecordedExchange::SourceSlice>& pieces,
                    std::vector<pl::RecordedEntry>& entries, std::vector<LearnedRule>& learned) {
    if (m.found.empty()) return;
    const auto entry_of = [&](const RecordedExchange::SourceSlice& piece) {
        return std::ranges::find(entries, piece.seq, &pl::RecordedEntry::seq);
    };
    const auto piece_of = [&](const pl::FieldRule& r) {
        const bool covers = r.kind == pl::RuleKind::Checksum;
        const size_t from = covers ? std::min(r.offset, r.cover_offset) : r.offset;
        const size_t to = std::max(r.offset + r.length + (r.grows() ? 1u : 0u), covers ? r.cover_offset + r.cover_length : 0u);
        return std::ranges::find_if(pieces, [&](const auto& piece) { return from >= piece.offset && to <= piece.offset + piece.length; });
    };
    const bool as_one = std::ranges::any_of(m.found, [&](const FoundRule& f) { return piece_of(f.rule) == pieces.end(); });
    if (as_one) {
        const auto whole = entry_of(pieces.front());
        pl::cli::PieceTimes times;
        bool has_times = false;
        const auto keep_times = [&](const pl::RecordedEntry& e) {
            has_times = has_times || !e.pieces.empty();
            if (e.pieces.empty()) times.add(e.payload.size(), e.timestamp_ns / 1000);
            for (const auto& piece : e.pieces) times.add(piece.bytes, e.timestamp_ns / 1000 + piece.after_us);
        };
        keep_times(*whole);
        for (size_t p = 1; p < pieces.size(); ++p) {
            const auto more = entry_of(pieces[p]);
            keep_times(*more);
            whole->payload.insert(whole->payload.end(), more->payload.begin(), more->payload.end());
            whole->redacted = whole->redacted || more->redacted;
            entries.erase(more);
        }
        whole->pieces = has_times ? times.pieces() : std::vector<pl::MessagePiece>{};
    }
    for (const FoundRule& f : m.found) {
        const auto& piece = as_one ? pieces.front() : *piece_of(f.rule);
        LearnedRule l{m.exchange, m.request, piece.seq, f.rule, {}};
        l.rule.offset -= piece.offset;
        if (l.rule.kind == pl::RuleKind::Checksum) l.rule.cover_offset -= piece.offset;
        l.seen = seen_values(std::vector<View>(f.values.begin(), f.values.end()));
        entry_of(piece)->rules.push_back(l.rule);
        learned.push_back(std::move(l));
    }
}

} // namespace

pl::Result<LearnedRules> learn_rules(std::vector<pl::VerifiedSession>& recordings) {
    const auto fail = [](std::string why) {
        return std::unexpected(pl::Error::make(pl::ErrorCode::InvalidArg, std::move(why), "cli", "learn_rules"));
    };
    const bool datagrams = is_udp_target_uri(recordings.front().meta.target_uri);
    std::vector<std::vector<RecordedExchange>> all(recordings.size());
    size_t fewest = SIZE_MAX;
    for (size_t k = 0; k < recordings.size(); ++k) {
        const std::string which = "Recording " + std::to_string(k + 1);
        if (is_udp_target_uri(recordings[k].meta.target_uri) != datagrams) return fail(which + " and the first one have different transports");
        if (std::ranges::any_of(recordings[k].entries, [](const auto& e) { return !e.rules.empty(); })) return fail(which + " has rules already");
        if (std::string error; !group_exchanges(recordings[k].entries, datagrams, all[k], error)) return fail(which + ": " + error);
        fewest = std::min(fewest, all[k].size());
    }

    LearnedRules out;
    const auto counts_differ = [&](auto&& count) {
        return std::ranges::any_of(all, [&](const auto& exchanges) { return count(exchanges) != count(all.front()); });
    };
    const auto name_counts = [&](size_t exchange, bool request, const char* what, auto&& count) {
        std::string why = "the recordings have " + std::to_string(count(all.front()));
        for (size_t k = 1; k < all.size(); ++k) why += (k + 1 == all.size() ? " and " : ", ") + std::to_string(count(all[k]));
        out.left.push_back({exchange, request, 0, why + " " + what, {}});
    };

    std::vector<std::vector<Message>> conversation(fewest); // for each exchange the request, and then the replies
    for (size_t i = 0; i < fewest; ++i) {
        Message request{i + 1, true, 0, {}, {}};
        for (const auto& exchanges : all) request.versions.emplace_back(exchanges[i].request);
        conversation[i].push_back(std::move(request));
        const auto replies = [&](const auto& exchanges) { return exchanges[i].replies.size(); };
        if (counts_differ(replies)) name_counts(i + 1, false, "replies here", replies);
        for (size_t r = 0; std::ranges::all_of(all, [&](const auto& exchanges) { return r < replies(exchanges); }); ++r) {
            Message reply{i + 1, false, r, {}, {}};
            for (const auto& exchanges : all) reply.versions.emplace_back(exchanges[i].replies[r]);
            conversation[i].push_back(std::move(reply));
        }
    }
    const auto exchanges_of = [](const auto& exchanges) { return exchanges.size(); };
    if (counts_differ(exchanges_of)) {
        // Only up to the first exchange that is another one do the recordings belong together.
        const auto parts_here = std::ranges::find_if_not(conversation, [&](const auto& messages) { return asks_the_same(messages.front().versions); });
        fewest = static_cast<size_t>(parts_here - conversation.begin());
        conversation.resize(fewest);
        std::erase_if(out.left, [&](const Unexplained& u) { return u.exchange > fewest; });
        name_counts(fewest + 1, true, "exchanges", exchanges_of);
    }

    ChecksumSearch checksums;
    for (const auto& messages : conversation) {
        for (const Message& m : messages) {
            if (!all_equal(m.versions)) checksums.add(m.versions);
        }
    }
    for (auto& messages : conversation) {
        for (Message& m : messages) {
            if (all_equal(m.versions)) continue;
            MessageRules(m, out.left).find(checksums.find(m.versions));
            std::ranges::sort(m.found, {}, [](const FoundRule& f) { return f.rule.offset; });
            if (!m.request) find_copies(messages.front(), m);
        }
    }

    // The messages in `all` are what the views above show, so only the entries change.
    std::vector<RecordedExchange> first;
    for (size_t i = 0; i < fewest; ++i) {
        for (const Message& m : conversation[i]) {
            const auto& ex = all.front()[i];
            add_to_entries(m, m.request ? ex.request_slices : ex.reply_slices[m.reply], recordings.front().entries, out.rules);
        }
    }

    // What the rules do not explain is named, whatever the reason.
    if (std::string error; !group_exchanges(recordings.front().entries, datagrams, first, error)) return fail(error);
    const auto check = [&](size_t i, bool request, View expected, const std::vector<pl::FieldRule>& rules, View actual) {
        const auto cmp = pl::compare_with_rules(expected, rules, actual);
        if (cmp.ok || std::ranges::any_of(out.left, [&](const Unexplained& u) { return u.exchange == i + 1 && u.request == request; })) return;
        const auto rest = [&](View v) { return copy_of(v.subspan(std::min(cmp.mismatch_offset, v.size()))); };
        out.left.push_back({i + 1, request, cmp.mismatch_offset, "no rule explains this", {rest(expected), rest(actual)}});
    };
    for (size_t k = 1; k < all.size(); ++k) {
        for (size_t i = 0; i < fewest; ++i) {
            check(i, true, first[i].request, first[i].request_rules, all[k][i].request);
            for (size_t r = 0; r < std::min(first[i].replies.size(), all[k][i].replies.size()); ++r) {
                check(i, false, first[i].replies[r], first[i].reply_rules[r], all[k][i].replies[r]);
            }
        }
    }
    std::ranges::stable_sort(out.left, [](const Unexplained& a, const Unexplained& b) {
        return std::pair(a.exchange, !a.request) < std::pair(b.exchange, !b.request);
    });
    return out;
}
