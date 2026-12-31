#include "pl/reply_framing.hpp"

#include <algorithm>
#include <charconv>
#include <vector>

namespace pl {
namespace {

std::unexpected<Error> wrong(ErrorCode code, std::string message) {
    return std::unexpected(Error::make(code, std::move(message), "session", "reply_framing"));
}

template <typename Number>
bool read_number(std::string_view text, Number& out) {
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), out);
    return error == std::errc{} && end == text.data() + text.size() && !text.empty();
}

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool read_hex(std::string_view text, std::string& out) {
    int high = -1;
    for (const char c : text) {
        if (c == ' ' && high < 0) continue;
        const int digit = hex_digit(c);
        if (digit < 0) return false;
        if (high < 0) {
            high = digit;
        } else {
            out += static_cast<char>(high * 16 + digit);
            high = -1;
        }
    }
    return high < 0 && !out.empty();
}

std::string as_hex(std::string_view bytes) {
    constexpr std::string_view kDigits = "0123456789ABCDEF";
    std::string out;
    for (const char c : bytes) {
        const auto b = static_cast<uint8_t>(c);
        out += {kDigits[b >> 4], kDigits[b & 15]};
    }
    return out;
}

constexpr char kSlipEnd = '\xC0';

Result<std::string> from_slip(std::string_view frame) {
    std::string out;
    for (size_t i = 0; i < frame.size(); ++i) {
        if (frame[i] != '\xDB') {
            out += frame[i];
            continue;
        }
        const char next = ++i < frame.size() ? frame[i] : '\0';
        if (next != '\xDC' && next != '\xDD') return wrong(ErrorCode::Protocol, "This is no SLIP frame: " + as_hex(frame.substr(0, 64)) + " (byte " + std::to_string(i) + ")");
        out += next == '\xDC' ? '\xC0' : '\xDB';
    }
    return out;
}

Result<std::string> from_cobs(std::string_view frame) {
    std::string out;
    for (size_t i = 0; i < frame.size();) {
        const auto block = static_cast<uint8_t>(frame[i]);
        if (i + block > frame.size()) return wrong(ErrorCode::Protocol, "This is no COBS frame: " + as_hex(frame.substr(0, 64)) + " (byte " + std::to_string(i) + ")");
        out += frame.substr(i + 1, block - 1u);
        i += block;
        if (block != 255u && i < frame.size()) out += '\0';
    }
    return out;
}

} // namespace

Result<ReplyFraming> ReplyFraming::parse(std::string_view name, std::string_view value) {
    ReplyFraming framing;
    const auto refuse = [&](std::string_view takes) {
        return wrong(ErrorCode::InvalidArg, std::string(name) + " takes " + std::string(takes) + ", not \"" + std::string(value) + "\"");
    };
    if (name.ends_with("length")) {
        framing.kind = Kind::Length;
        if (!read_number(value, framing.length) || framing.length == 0 || framing.length > kMaxReply) return refuse("a number of bytes from 1 to 1048576");
    } else if (name.ends_with("until")) {
        framing.kind = Kind::Until;
        if (!read_hex(value, framing.end)) return refuse("bytes as hexadecimal numbers, such as 0D0A");
    } else if (name.ends_with("frame")) {
        if (value != "slip" && value != "cobs") return refuse("slip or cobs");
        framing.kind = value == "slip" ? Kind::Slip : Kind::Cobs;
    } else {
        framing.kind = Kind::LengthAt;
        std::vector<std::string_view> parts;
        for (std::string_view rest = value;;) {
            const size_t colon = rest.find(':');
            parts.push_back(rest.substr(0, colon));
            if (colon == std::string_view::npos) break;
            rest.remove_prefix(colon + 1);
        }
        const bool right = (parts.size() == 3 || parts.size() == 4) && read_number(parts[0], framing.offset) && framing.offset <= 65536u &&
                           read_number(parts[1], framing.field_bytes) && framing.field_bytes >= 1 && framing.field_bytes <= 4 &&
                           (parts[2] == "be" || parts[2] == "le") && (parts.size() == 3 || read_number(parts[3], framing.more)) &&
                           framing.more >= -65536 && framing.more <= 65536;
        if (!right) return refuse("<offset>:<1 to 4 bytes>:<be|le>[:<more>], such as 1:2:be or 0:1:le:-1");
        framing.big_endian = parts[2] == "be";
    }
    return framing;
}

std::string ReplyFraming::format(std::string_view& name) const {
    switch (kind) {
        case Kind::None: break;
        case Kind::Length: name = "reply_length"; return std::to_string(length);
        case Kind::Until: name = "reply_until"; return as_hex(end);
        case Kind::Slip: name = "reply_frame"; return "slip";
        case Kind::Cobs: name = "reply_frame"; return "cobs";
        case Kind::LengthAt:
            name = "reply_length_at";
            return std::to_string(offset) + ":" + std::to_string(field_bytes) + (big_endian ? ":be" : ":le") + (more != 0 ? ":" + std::to_string(more) : "");
    }
    name = {};
    return {};
}

std::optional<std::string> ReplyFramer::take(size_t size) {
    std::string out = waiting_.substr(0, size);
    waiting_.erase(0, size);
    looked_at_ = 0;
    return out;
}

Result<std::optional<std::string>> ReplyFramer::next() {
    using Kind = ReplyFraming::Kind;
    std::optional<std::string> none;
    const auto too_long = [&](size_t size) {
        (void)take(size);
        return wrong(ErrorCode::ResourceLimit, "The reply has more than " + std::to_string(ReplyFraming::kMaxReply) + " bytes");
    };
    switch (framing_.kind) {
        case Kind::None: return none;
        case Kind::Length: return waiting_.size() < framing_.length ? none : take(framing_.length);
        case Kind::LengthAt: {
            const size_t head = framing_.offset + framing_.field_bytes;
            if (waiting_.size() < head) return none;
            uint64_t value = 0;
            for (size_t i = 0; i < framing_.field_bytes; ++i) {
                const size_t at = framing_.offset + (framing_.big_endian ? i : framing_.field_bytes - 1 - i);
                value = value * 256u + static_cast<uint8_t>(waiting_[at]);
            }
            const int64_t follow = static_cast<int64_t>(value) + framing_.more;
            if (follow > static_cast<int64_t>(ReplyFraming::kMaxReply) - static_cast<int64_t>(head)) return too_long(waiting_.size());
            if (follow < 0) {
                const std::string shown = as_hex(std::string_view(waiting_).substr(0, std::min<size_t>(head, 64)));
                waiting_.clear();
                return wrong(ErrorCode::Protocol, "The length in this reply is too small: " + shown);
            }
            const size_t size = head + static_cast<size_t>(follow);
            return waiting_.size() < size ? none : take(size);
        }
        case Kind::Until:
        case Kind::Slip:
        case Kind::Cobs: break;
    }
    const std::string end = framing_.kind == Kind::Until ? framing_.end : std::string(1, framing_.kind == Kind::Slip ? kSlipEnd : '\0');
    while (true) {
        const size_t at = waiting_.find(end, looked_at_);
        if (at == std::string::npos) {
            looked_at_ = waiting_.size() - std::min(waiting_.size(), end.size() - 1);
            if (waiting_.size() > ReplyFraming::kMaxReply) return too_long(waiting_.size());
            return none;
        }
        if (at + end.size() > ReplyFraming::kMaxReply) return too_long(at + end.size());
        std::string reply = *take(at + end.size());
        if (framing_.kind == Kind::Until) return reply;
        reply.pop_back();
        if (reply.empty()) continue; // many devices also send an end before a frame
        auto content = framing_.kind == Kind::Slip ? from_slip(reply) : from_cobs(reply);
        if (!content) return std::unexpected(content.error());
        return std::move(*content);
    }
}

} // namespace pl
