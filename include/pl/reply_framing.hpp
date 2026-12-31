#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "pl/error.hpp"

namespace pl {

/*
 * How to tell where a reply ends if the device does not speak in lines. Without it, a reply ends with a pause.
 * The names are those of the options of `pl-cli send` and, with underscores, of a profile's `session`.
 */
struct ReplyFraming {
    enum class Kind : uint8_t {
        None,
        Length,  /* reply-length <n>: it has n bytes */
        Until,   /* reply-until <hex>: it ends with these bytes, which belong to it */
        Slip,    /* reply-frame slip: a frame of RFC 1055 */
        Cobs,    /* reply-frame cobs: consistent overhead byte stuffing, with a zero at the end */
        LengthAt /* reply-length-at <offset>:<bytes>:<be|le>[:<more>]: a field says how many bytes follow it, and <more>
                    is added to that. It is negative if the field also counts itself and what is before it. */
    };
    static constexpr size_t kMaxReply = 1024u * 1024u;

    Kind kind{Kind::None};
    size_t length{0};
    std::string end;
    size_t offset{0};
    size_t field_bytes{0};
    bool big_endian{true};
    int64_t more{0};

    static Result<ReplyFraming> parse(std::string_view name, std::string_view value);
    /* The value that parse() reads, and in `name` the one of the option. */
    [[nodiscard]] std::string format(std::string_view& name) const;
    [[nodiscard]] explicit operator bool() const noexcept { return kind != Kind::None; }
};

/* Cuts what comes into replies, in whatever pieces it comes. */
class ReplyFramer {
public:
    explicit ReplyFramer(ReplyFraming framing) : framing_(std::move(framing)) {}

    void add(std::span<const std::byte> data) { waiting_.append(reinterpret_cast<const char*>(data.data()), data.size()); }
    /*
     * The next complete reply, or nothing as long as it is not. Of a frame, it is what the frame holds. An error if what
     * has come cannot be a reply; it is dropped then, up to the next end if there is one.
     */
    Result<std::optional<std::string>> next();
    /* What has come and is not a complete reply yet. */
    [[nodiscard]] const std::string& waiting() const noexcept { return waiting_; }

private:
    std::optional<std::string> take(size_t size);

    ReplyFraming framing_;
    std::string waiting_;
    size_t looked_at_{0};
};

} // namespace pl
