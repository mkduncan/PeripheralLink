/* Replies that are not lines: 1,000 of each kind, in pieces of any size. */
#include "pl/reply_framing.hpp"
#include "pl/session.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_fail = 0;

void check(bool ok, const std::string& what) {
    if (ok) return;
    std::cerr << "FAIL: " << what << "\n";
    ++g_fail;
}

std::span<const std::byte> bytes_of(const std::string& s) { return {reinterpret_cast<const std::byte*>(s.data()), s.size()}; }

std::string slip(const std::string& content, bool end_before) {
    std::string out(end_before ? 1 : 0, '\xC0');
    for (const char c : content) {
        if (c == '\xC0') out += "\xDB\xDC";
        else if (c == '\xDB') out += "\xDB\xDD";
        else out += c;
    }
    return out + '\xC0';
}

std::string cobs(const std::string& content) {
    std::string out;
    std::string block;
    bool open = true;
    for (const char c : content) {
        open = true;
        if (c != '\0') block += c;
        if (c == '\0' || block.size() == 254) {
            out += static_cast<char>(block.size() + 1) + block;
            open = c == '\0';
            block.clear();
        }
    }
    if (open || !block.empty()) out += static_cast<char>(block.size() + 1) + block;
    return out + '\0';
}

struct Way {
    std::string name;
    std::string value;
    /* What a device sends for this content, and whether the content comes out or all that was sent. */
    std::string (*wire)(std::string content, std::mt19937& rng);
    bool gives_content;
};

const std::vector<Way>& ways() {
    static const std::vector<Way> all = {
        {"reply-length", "37", [](std::string c, std::mt19937&) { c.resize(37, 'x'); return c; }, false},
        {"reply-until", "0D 0A 03", [](std::string c, std::mt19937&) {
             for (size_t at; (at = c.find("\r\n\x03")) != std::string::npos;) c.erase(at, 1);
             return c + "\r\n\x03";
         }, false},
        {"reply-frame", "slip", [](std::string c, std::mt19937& rng) { return slip(c, rng() % 2 == 0); }, true},
        {"reply-frame", "cobs", [](std::string c, std::mt19937&) { return cobs(c); }, true},
        {"reply-length-at", "1:2:be", [](std::string c, std::mt19937&) {
             return std::string("\x02") + static_cast<char>(c.size() >> 8) + static_cast<char>(c.size() & 255) + c;
         }, false},
        {"reply-length-at", "2:1:le:-3", [](std::string c, std::mt19937&) {
             c.resize(std::min<size_t>(c.size(), 250));
             return std::string("\xAA\x55") + static_cast<char>(c.size() + 3) + c;
         }, false},
    };
    return all;
}

std::vector<std::string> contents(std::mt19937& rng, size_t count) {
    std::vector<std::string> out;
    for (size_t n = 0; n < count; ++n) {
        std::string c(1 + rng() % 600, '\0');
        // Many of the bytes that a frame has to mark, and long runs without a zero.
        for (char& b : c) b = rng() % 4 == 0 ? std::string("\x00\xC0\xDB\xFF\r\n\x03\x1D", 8)[rng() % 8] : static_cast<char>(1 + rng() % 255);
        out.push_back(c);
    }
    std::string every;
    for (int b = 0; b < 256; ++b) every += static_cast<char>(b);
    out[0] = every;
    out[1] = std::string(254, 'a');
    out[2] = std::string(255, 'a');
    out[3] = std::string(254, 'a') + '\0';
    out[4] = std::string(3, '\0');
    return out;
}

void test_pieces() {
    std::mt19937 rng(20261231);
    for (const Way& way : ways()) {
        auto framing = pl::ReplyFraming::parse(way.name, way.value);
        check(framing.has_value(), way.name + " " + way.value);
        if (!framing) continue;
        std::string stream;
        std::vector<std::string> wanted;
        for (const std::string& c : contents(rng, 1000)) {
            const std::string wire = way.wire(c, rng);
            stream += wire;
            wanted.push_back(way.gives_content ? c : wire);
        }
        pl::ReplyFramer framer(*framing);
        std::vector<std::string> got;
        for (size_t at = 0; at < stream.size();) {
            const size_t n = std::min<size_t>(stream.size() - at, rng() % 3 == 0 ? 1 : 1 + rng() % 900);
            framer.add(bytes_of(stream.substr(at, n)));
            at += n;
            while (true) {
                auto reply = framer.next();
                check(reply.has_value(), way.name + ": " + (reply ? "" : reply.error().message));
                if (!reply || !*reply) break;
                got.push_back(**reply);
            }
        }
        check(got == wanted, way.name + " " + way.value + ": " + std::to_string(got.size()) + " replies came out");
        check(framer.waiting().empty(), way.name + " leaves nothing");
        std::cout << "REPLY_FRAMING " << way.name << "=" << way.value << " replies=" << got.size() << " bytes=" << stream.size() << "\n";
    }
}

void test_wrong() {
    for (const auto& [name, value] : std::vector<std::pair<std::string, std::string>>{
             {"reply-length", "0"}, {"reply-length", "-1"}, {"reply-length", "8x"}, {"reply-length", "1048577"}, {"reply-until", ""},
             {"reply-until", "0D0"}, {"reply-until", "0D 0"}, {"reply-until", "zz"}, {"reply-frame", "hdlc"}, {"reply-length-at", "1:2"},
             {"reply-length-at", "1:5:be"}, {"reply-length-at", "1:0:be"}, {"reply-length-at", "1:2:xe"}, {"reply-length-at", "1:2:be:"},
             {"reply-length-at", "1:2:be:1:2"}, {"reply-length-at", "-1:2:be"}}) {
        const auto r = pl::ReplyFraming::parse(name, value);
        check(!r && r.error().code == pl::ErrorCode::InvalidArg && r.error().message.starts_with(name), name + " takes " + value);
    }
    for (const Way& way : ways()) {
        const auto framing = pl::ReplyFraming::parse(way.name, way.value);
        std::string_view name;
        const std::string text = framing->format(name);
        std::string option(name);
        std::ranges::replace(option, '_', '-');
        const auto again = pl::ReplyFraming::parse(name, text);
        check(option == way.name && again && again->format(name) == text, way.name + " is written as it is read");
    }

    const auto one = [](const char* name, const char* value, const std::string& wire) {
        pl::ReplyFramer framer(*pl::ReplyFraming::parse(name, value));
        framer.add(bytes_of(wire));
        return framer.next();
    };
    check(one("reply-frame", "slip", "a\xDB" "b\xC0").error().code == pl::ErrorCode::Protocol, "a wrong escape is noticed");
    check(one("reply-frame", "slip", "a\xDB\xC0").error().code == pl::ErrorCode::Protocol, "an escape at the end is noticed");
    check(one("reply-frame", "cobs", std::string("\x05" "ab\0", 4)).error().code == pl::ErrorCode::Protocol, "a block that is too long is noticed");
    check(one("reply-length-at", "0:1:be:-3", "\x02").error().code == pl::ErrorCode::Protocol, "a length that is too small is noticed");
    check(one("reply-length-at", "0:4:be", "\xFF\xFF\xFF\xFF").error().code == pl::ErrorCode::ResourceLimit, "a length without measure is refused");
    check(one("reply-until", "03", std::string(pl::ReplyFraming::kMaxReply + 1, 'a')).error().code == pl::ErrorCode::ResourceLimit, "a reply without end is refused");

    // The limit is the same whether the end has come or not, and a reply behind one that is too long is not lost.
    for (const auto& [name, value, end] : std::vector<std::array<std::string, 3>>{
             {"reply-until", "0A", "\n"}, {"reply-frame", "slip", "\xC0"}, {"reply-frame", "cobs", std::string(1, '\0')}}) {
        for (const size_t size : {pl::ReplyFraming::kMaxReply, pl::ReplyFraming::kMaxReply + 1}) {
            // For COBS, blocks of 255 bytes and a shorter one at the end.
            std::string wire;
            while (wire.size() < size - 1) {
                const size_t block = std::min<size_t>(value == "cobs" ? 255 : size, size - 1 - wire.size());
                wire += (value == "cobs" ? static_cast<char>(block) : 'x') + std::string(block - 1, 'x');
            }
            pl::ReplyFramer framer(*pl::ReplyFraming::parse(name, value));
            framer.add(bytes_of(wire + end + "\x02x" + end));
            const auto reply = framer.next();
            if (size > pl::ReplyFraming::kMaxReply) check(!reply && reply.error().code == pl::ErrorCode::ResourceLimit, name + " " + value + ": one byte too many");
            else check(reply && *reply && (*reply)->size() + 5000 > size, name + " " + value + ": the longest reply");
            const auto next = framer.next();
            check(next && *next && framer.waiting().empty(), name + " " + value + ": the reply behind a long one");
        }
    }
    check(one("reply-length-at", "0:4:be", std::string("\x00\x0F\xFF\xFC", 4)).has_value(), "the longest reply with a length");
    check(one("reply-length-at", "0:4:be", std::string("\x00\x0F\xFF\xFD", 4)).error().code == pl::ErrorCode::ResourceLimit, "one byte too many with a length");

    // A bad frame spoils itself only.
    pl::ReplyFramer framer(*pl::ReplyFraming::parse("reply-frame", "slip"));
    framer.add(bytes_of("a\xDB" "b\xC0" "good\xC0"));
    check(!framer.next(), "the bad frame");
    const auto good = framer.next();
    check(good && *good && **good == "good", "the frame behind a bad one");
}

/* Says the next of its pieces after each request. */
class PiecesDevice final : public pl::IDevice, public pl::IStream {
public:
    explicit PiecesDevice(std::vector<std::string> pieces) : pieces_(std::move(pieces)) {}
    const pl::DeviceIdentity& identity() const noexcept override { return identity_; }
    pl::ConnectionState state() const noexcept override { return pl::ConnectionState::Connected; }
    std::vector<std::string> capabilities() const override { return {std::string(pl::cap::kStream)}; }
    pl::VoidResult open(pl::Deadline, std::stop_token) override { return {}; }
    pl::VoidResult close() override { return {}; }
    pl::VoidResult reset(pl::Deadline) override { return {}; }
    pl::ICapability* query_capability(std::string_view name) noexcept override {
        return name == pl::cap::kStream ? static_cast<pl::IStream*>(this) : nullptr;
    }

    pl::Result<size_t> write(std::span<const std::byte> data, pl::Deadline, std::stop_token) override {
        if (requests_ < pieces_.size()) to_say_ += pieces_[requests_];
        ++requests_;
        return data.size();
    }
    pl::Result<size_t> read(std::span<std::byte> buf, pl::Deadline deadline, std::stop_token) override {
        if (to_say_.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(deadline.remaining_ms()));
            return std::unexpected(pl::Error::make(pl::ErrorCode::Timeout, "Silent", "test", "read"));
        }
        const size_t n = std::min(buf.size(), to_say_.size());
        std::memcpy(buf.data(), to_say_.data(), n);
        to_say_.erase(0, n);
        return n;
    }
    pl::VoidResult drain(pl::Deadline, std::stop_token) override { return {}; }
    pl::VoidResult flush() override { return {}; }
    pl::Result<size_t> available_bytes() const override { return to_say_.size(); }

private:
    pl::DeviceIdentity identity_;
    std::vector<std::string> pieces_;
    std::string to_say_;
    size_t requests_{0};
};

/* The beginning of a reply that came together with the one before is neither lost nor taken for silence. */
void test_a_reply_that_began_early() {
    PiecesDevice device({"abcdef", "", "gh", ""});
    pl::ProfileSessionConfig config{pl::LineEnding::LF, 20, 200};
    config.reply_framing = *pl::ReplyFraming::parse("reply-length", "4");
    pl::DeviceSession session(device, config);
    const auto ask = [&] { return session.exchange(bytes_of("?"), true, pl::Deadline::from_ms(5000)); };
    auto r = ask();
    check(r && r->reply == "abcd", "the first reply");
    r = ask();
    check(!r && r.error().code == pl::ErrorCode::Timeout && r.error().message.find("2 bytes of it have come: 6566") != std::string::npos,
          "a reply that only began is an error");
    r = ask();
    check(r && r->reply == "efgh" && r->termination == pl::ReplyTermination::Complete, "the reply that began two requests before");
    r = ask();
    check(r && r->reply.empty() && r->termination == pl::ReplyTermination::NoReply, "silence");
}

} // namespace

int main() {
    test_pieces();
    test_wrong();
    test_a_reply_that_began_early();
    if (g_fail > 0) return 1;
    std::cout << "REPLY_FRAMING_OK\n";
    return 0;
}
