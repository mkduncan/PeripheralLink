#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/json.hpp"
#include "pl/profile.hpp"
#include "pl/reply_framing.hpp"

/*
 * Where a reply ends, as a profile or an option says it, and what a device sends. What the framer makes of that is
 * compared with the plainest way to cut all of it at once (`cut` below), in pieces of several sizes.
 */
namespace {

using pl::ReplyFraming;
using Kind = ReplyFraming::Kind;

unsigned long long g_cut_into_replies = 0; // inputs of which at least two replies were cut

void must_be(bool ok, int line) {
    if (ok) return;
    std::fprintf(stderr, "fuzz_reply_framing.cpp:%d: this must not happen\n", line);
    std::abort();
}
#define MUST(...) must_be((__VA_ARGS__), __LINE__)

bool same(const ReplyFraming& a, const ReplyFraming& b) {
    return a.kind == b.kind && a.length == b.length && a.end == b.end && a.offset == b.offset && a.field_bytes == b.field_bytes &&
           a.big_endian == b.big_endian && a.more == b.more;
}

struct Reply {
    std::optional<std::string> content; // nothing: what has come cannot be a reply
    size_t known_at{0};                 // after so many bytes of all that the device sends
};
struct Cut {
    std::vector<Reply> replies;
    std::string rest;
    bool gives_up{false}; // after the last one of `replies`, what is dropped depends on the pieces
};

std::optional<std::string> open_slip(std::string_view frame) {
    std::string out;
    while (!frame.empty()) {
        size_t taken = 2;
        if (frame.starts_with("\xDB\xDC")) {
            out += '\xC0';
        } else if (frame.starts_with("\xDB\xDD")) {
            out += '\xDB';
        } else if (frame.front() == '\xDB') {
            return std::nullopt;
        } else {
            out += frame.front();
            taken = 1;
        }
        frame.remove_prefix(taken);
    }
    return out;
}

std::optional<std::string> open_cobs(std::string_view frame) {
    std::string out;
    while (!frame.empty()) {
        const size_t block = static_cast<unsigned char>(frame.front());
        if (block > frame.size()) return std::nullopt;
        out += frame.substr(1, block - 1);
        frame.remove_prefix(block);
        if (block < 255 && !frame.empty()) out += '\0';
    }
    return out;
}

Cut cut(const ReplyFraming& framing, std::string_view data) {
    constexpr size_t kMax = ReplyFraming::kMaxReply;
    Cut out;
    size_t from = 0;
    const auto give_up = [&](size_t known_at) {
        out.replies.push_back({std::nullopt, known_at});
        out.gives_up = true;
        return out;
    };
    const std::string end = framing.kind == Kind::Until ? framing.end : framing.kind == Kind::Slip ? "\xC0" : std::string(1, '\0');
    while (true) {
        const std::string_view rest = data.substr(from);
        size_t size = 0;
        if (framing.kind == Kind::Length) {
            size = framing.length;
        } else if (framing.kind == Kind::LengthAt) {
            const size_t head = framing.offset + framing.field_bytes;
            if (rest.size() < head) break;
            int64_t all = static_cast<int64_t>(head) + framing.more;
            for (size_t i = 0; i < framing.field_bytes; ++i) {
                const size_t place = framing.big_endian ? framing.field_bytes - 1 - i : i;
                all += static_cast<int64_t>(static_cast<unsigned char>(rest[framing.offset + i])) << (8 * place);
            }
            if (all < static_cast<int64_t>(head) || all > static_cast<int64_t>(kMax)) return give_up(from + head);
            size = static_cast<size_t>(all);
        } else {
            const size_t at = rest.find(end);
            if (at == std::string_view::npos ? rest.size() > kMax : at + end.size() > kMax) return give_up(from + kMax + 1);
            if (at == std::string_view::npos) break;
            size = at + end.size();
        }
        if (rest.size() < size) break;
        from += size;
        const std::string_view reply = rest.substr(0, size);
        if (framing.kind == Kind::Slip || framing.kind == Kind::Cobs) {
            const std::string_view frame = reply.substr(0, size - 1);
            if (!frame.empty()) out.replies.push_back({framing.kind == Kind::Slip ? open_slip(frame) : open_cobs(frame), from});
        } else {
            out.replies.push_back({std::string(reply), from});
        }
    }
    out.rest = data.substr(from);
    return out;
}

/* Each reply comes as soon as its last byte is there, and not before; what is no reply yet keeps waiting. */
void check_cut(const ReplyFraming& framing, std::string_view data, const Cut& want, size_t piece) {
    pl::ReplyFramer framer(framing);
    size_t got = 0;
    for (size_t at = 0; at < data.size(); at += piece) {
        const std::string_view part = data.substr(at, piece);
        framer.add(std::as_bytes(std::span(part)));
        const size_t there = at + part.size();
        while (true) {
            const auto next = framer.next();
            const bool is_due = got < want.replies.size() && want.replies[got].known_at <= there;
            if (next && !next->has_value()) {
                MUST(!is_due);
                break;
            }
            MUST(is_due);
            const auto& reply = want.replies[got++];
            MUST(next.has_value() == reply.content.has_value());
            if (next) MUST(**next == *reply.content);
            if (want.gives_up && got == want.replies.size()) return;
        }
    }
    MUST(got == want.replies.size());
    MUST(framer.waiting() == want.rest);
}

/* What a device packs into frames comes out of them unchanged. */
void check_frames(const ReplyFraming& framing, std::string_view data) {
    std::string sent;
    if (framing.kind == Kind::Slip) {
        for (const char c : data) {
            if (c == '\xC0') sent += "\xDB\xDC";
            else if (c == '\xDB') sent += "\xDB\xDD";
            else sent += c;
        }
        sent += '\xC0';
    } else {
        std::string block;
        const auto close = [&] {
            sent += static_cast<char>(block.size() + 1);
            sent += block;
            block.clear();
        };
        for (const char c : data) {
            if (c == '\0') {
                close();
                continue;
            }
            if (block.size() == 254) close();
            block += c;
        }
        close();
        sent += '\0';
    }
    pl::ReplyFramer framer(framing);
    framer.add(std::as_bytes(std::span(sent)));
    const auto reply = framer.next();
    MUST(reply.has_value());
    if (framing.kind == Kind::Slip && data.empty()) {
        MUST(!reply->has_value()); // it cannot be told from an end before a frame
    } else {
        MUST(reply->has_value() && **reply == data);
    }
    MUST(framer.waiting().empty());
}

pl::JsonValue profile_with(std::string_view name, pl::JsonValue value) {
    pl::JsonValue session = pl::JsonValue::object();
    session[std::string(name)] = std::move(value);
    pl::JsonValue profile = pl::JsonValue::object();
    profile["profile_id"] = "fuzz";
    profile["name"] = "Fuzz";
    profile["session"] = std::move(session);
    return profile;
}

/* The same value as an option, in a profile that is read, and in one that was written and is read again */
std::optional<ReplyFraming> check_value(std::string_view name, const std::string& value) {
    const auto framing = ReplyFraming::parse(name, value);
    auto profile = profile_with(name, value);
    const auto loaded = pl::DeviceProfile::from_json(profile);
    MUST(loaded.has_value() == framing.has_value());
    if (!framing) {
        MUST(loaded.error().message == framing.error().message);
        return std::nullopt;
    }
    MUST(static_cast<bool>(*framing) && same(loaded->session.reply_framing, *framing));

    std::string_view key;
    const std::string written = framing->format(key);
    MUST(key == name);
    const auto again = ReplyFraming::parse(key, written);
    MUST(again.has_value() && same(*again, *framing) && again->format(key) == written);

    const auto text = pl::parse_json(loaded->to_json().dump());
    MUST(text.has_value());
    const auto reloaded = pl::DeviceProfile::from_json(*text);
    MUST(reloaded.has_value() && same(reloaded->session.reply_framing, *framing));

    if (framing->kind == Kind::Length) {
        const auto as_number = pl::DeviceProfile::from_json(profile_with(name, static_cast<int64_t>(framing->length)));
        MUST(as_number.has_value() && same(as_number->session.reply_framing, *framing));
    }
    const bool is_frame = name == "reply_frame";
    profile["session"][is_frame ? "reply_until" : "reply_frame"] = is_frame ? "0A" : "slip";
    MUST(!pl::DeviceProfile::from_json(profile).has_value()); // a reply has only one end
    return *framing;
}

/* The bytes of the input, one choice each */
class Choices {
public:
    explicit Choices(std::string_view data) : data_(data) {}
    size_t below(size_t n) {
        if (data_.empty()) return 0;
        const size_t choice = static_cast<unsigned char>(data_.front()) % n;
        data_.remove_prefix(1);
        return choice;
    }
    [[nodiscard]] std::string_view rest() const { return data_; }

private:
    std::string_view data_;
};

/* One that is right by construction, and the text for it */
ReplyFraming make_up(Choices& choose) {
    ReplyFraming framing;
    std::string_view name = "reply_frame";
    std::string value;
    switch (choose.below(5)) {
        case 0:
            framing.kind = Kind::Length;
            framing.length = 1 + choose.below(40);
            name = "reply_length";
            value = std::to_string(framing.length);
            break;
        case 1:
            framing.kind = Kind::Until;
            name = "reply_until";
            for (size_t i = 0, n = 1 + choose.below(4); i < n; ++i) {
                char hex[4];
                framing.end += "\r\n;\x03"[choose.below(4)];
                std::snprintf(hex, sizeof(hex), choose.below(2) == 1 ? "%02x " : "%02X", static_cast<unsigned>(framing.end.back()));
                value += hex;
            }
            break;
        case 2:
            framing.kind = Kind::Slip;
            value = "slip";
            break;
        case 3:
            framing.kind = Kind::Cobs;
            value = "cobs";
            break;
        default:
            framing.kind = Kind::LengthAt;
            framing.offset = choose.below(4);
            framing.field_bytes = 1 + choose.below(4);
            framing.big_endian = choose.below(2) == 1;
            framing.more = static_cast<int64_t>(choose.below(16)) - 8;
            name = "reply_length_at";
            value = std::to_string(framing.offset) + ":" + std::to_string(framing.field_bytes) + (framing.big_endian ? ":be" : ":le");
            if (framing.more != 0 || choose.below(2) == 1) value += ":" + std::to_string(framing.more);
    }
    const auto read = check_value(name, value);
    MUST(read.has_value() && same(*read, framing));
    return framing;
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    std::atexit([] { std::printf("CUT_INTO_REPLIES=%llu\n", g_cut_into_replies); });
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* bytes, size_t size) {
    if (size < 2) return 0;
    const unsigned how = bytes[0];
    std::string_view data(reinterpret_cast<const char*>(bytes) + 1, size - 1);

    std::optional<ReplyFraming> framing;
    if (how % 2 == 1) {
        Choices choose(data);
        framing = make_up(choose);
        data = choose.rest();
    } else {
        constexpr std::string_view kNames[] = {"reply_length", "reply_until", "reply_frame", "reply_length_at"};
        const size_t line = std::min(data.find('\n'), data.size());
        framing = check_value(kNames[how / 2 % 4], std::string(data.substr(0, line)));
        data.remove_prefix(std::min(line + 1, data.size()));
        if (!framing) return 0;
    }

    const Cut want = cut(*framing, data);
    if (want.replies.size() > 1) ++g_cut_into_replies;
    for (const size_t piece : {data.size(), size_t{1}, size_t{1} + how / 8}) check_cut(*framing, data, want, std::max<size_t>(piece, 1));
    if (framing->kind == Kind::Slip || framing->kind == Kind::Cobs) check_frames(*framing, data);

    // A device that sends and sends without an end. These are a megabyte each, so there are few of them.
    if (how == 255 && (framing->kind == Kind::Until || framing->kind == Kind::Slip || framing->kind == Kind::Cobs)) {
        std::string much(ReplyFraming::kMaxReply - std::min<size_t>(data.size(), 8), 'x');
        much += data;
        check_cut(*framing, much, cut(*framing, much), 65536);
    }
    return 0;
}
