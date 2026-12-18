#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

#include "pl/extension_abi.h"

namespace pl {

enum class ErrorCode : int32_t {
    Ok               = PL_OK,
    InvalidArg       = PL_ERR_INVALID_ARG,
    NotFound         = PL_ERR_NOT_FOUND,
    AlreadyOpen      = PL_ERR_ALREADY_OPEN,
    NotOpen          = PL_ERR_NOT_OPEN,
    Timeout          = PL_ERR_TIMEOUT,
    Cancelled        = PL_ERR_CANCELLED,
    Busy             = PL_ERR_BUSY,
    PermissionDenied = PL_ERR_PERMISSION_DENIED,
    Io               = PL_ERR_IO,
    Disconnected     = PL_ERR_DISCONNECTED,
    Stalled          = PL_ERR_STALLED,
    Unsupported      = PL_ERR_UNSUPPORTED,
    BufferTooSmall   = PL_ERR_BUFFER_TOO_SMALL,
    SchemaInvalid    = PL_ERR_SCHEMA_INVALID,
    Protocol         = PL_ERR_PROTOCOL,
    Security         = PL_ERR_SECURITY,
    ResourceLimit    = PL_ERR_RESOURCE_LIMIT,
    VersionMismatch  = PL_ERR_VERSION_MISMATCH,
    FlowDeadlock          = PL_ERR_FLOW_DEADLOCK,
    DeviceRemoved         = PL_ERR_DEVICE_REMOVED,
    DeliveryIndeterminate = -22,
    Internal              = PL_ERR_INTERNAL
};

inline std::string_view error_code_name(ErrorCode c) noexcept {
    switch (c) {
        case ErrorCode::Ok:               return "OK";
        case ErrorCode::InvalidArg:       return "INVALID_ARG";
        case ErrorCode::NotFound:         return "NOT_FOUND";
        case ErrorCode::AlreadyOpen:      return "ALREADY_OPEN";
        case ErrorCode::NotOpen:          return "NOT_OPEN";
        case ErrorCode::Timeout:          return "TIMEOUT";
        case ErrorCode::Cancelled:        return "CANCELLED";
        case ErrorCode::Busy:             return "BUSY";
        case ErrorCode::PermissionDenied: return "PERMISSION_DENIED";
        case ErrorCode::Io:               return "IO";
        case ErrorCode::Disconnected:     return "DISCONNECTED";
        case ErrorCode::Stalled:          return "STALLED";
        case ErrorCode::Unsupported:      return "UNSUPPORTED";
        case ErrorCode::BufferTooSmall:   return "BUFFER_TOO_SMALL";
        case ErrorCode::SchemaInvalid:    return "SCHEMA_INVALID";
        case ErrorCode::Protocol:         return "PROTOCOL";
        case ErrorCode::Security:         return "SECURITY";
        case ErrorCode::ResourceLimit:    return "RESOURCE_LIMIT";
        case ErrorCode::VersionMismatch:  return "VERSION_MISMATCH";
        case ErrorCode::FlowDeadlock:          return "FLOW_DEADLOCK";
        case ErrorCode::DeviceRemoved:         return "DEVICE_REMOVED";
        case ErrorCode::DeliveryIndeterminate: return "DELIVERY_INDETERMINATE";
        case ErrorCode::Internal:              return "INTERNAL";
    }
    return "UNKNOWN";
}

struct Error {
    ErrorCode code{ErrorCode::Internal};
    int64_t os_error{0};
    std::string source;
    std::string operation;
    std::string message;
    uint64_t request_id{0};

    static Error make(ErrorCode code, std::string message,
                      std::string source = {}, std::string operation = {},
                      int64_t os_err = 0, uint64_t req_id = 0) {
        return Error{code, os_err, std::move(source), std::move(operation), std::move(message), req_id};
    }

    static Error from_status(int32_t st, std::string message,
                             std::string source = {}, std::string operation = {},
                             int64_t os_err = 0) {
        return make(static_cast<ErrorCode>(st), std::move(message), std::move(source), std::move(operation), os_err);
    }
};

template <typename T>
using Result = std::expected<T, Error>;

using VoidResult = std::expected<void, Error>;

/* Every I/O wait in PeripheralLink is strictly bounded. */
struct Deadline {
    static constexpr uint32_t kDefaultMs = 5000u;
    static constexpr uint32_t kMaxMs     = 300000u;

    std::chrono::steady_clock::time_point expiry;
    uint32_t duration_ms{kDefaultMs};

    static Deadline after(std::chrono::milliseconds ms) noexcept {
        uint32_t clamped = ms.count() <= 0 ? 1u
                         : (ms.count() > static_cast<int64_t>(kMaxMs) ? kMaxMs : static_cast<uint32_t>(ms.count()));
        return Deadline{std::chrono::steady_clock::now() + std::chrono::milliseconds(clamped), clamped};
    }

    static Deadline from_ms(uint32_t ms) noexcept {
        if (ms == 0u) ms = kDefaultMs;
        if (ms > kMaxMs) ms = kMaxMs;
        return Deadline{std::chrono::steady_clock::now() + std::chrono::milliseconds(ms), ms};
    }

    [[nodiscard]] bool expired() const noexcept {
        return std::chrono::steady_clock::now() >= expiry;
    }

    [[nodiscard]] uint32_t remaining_ms() const noexcept {
        auto now = std::chrono::steady_clock::now();
        if (now >= expiry) return 0u;
        auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(expiry - now).count();
        return diff <= 0 ? 0u : static_cast<uint32_t>(diff);
    }
};

enum class FidelityLevel : uint8_t {
    V0 = 0,
    V1 = 1,
    V2 = 2,
    V3 = 3,
    V4 = 4,
    V5 = 5
};

inline std::string_view fidelity_name(FidelityLevel f) noexcept {
    switch (f) {
        case FidelityLevel::V0: return "unverified";
        case FidelityLevel::V1: return "V1";
        case FidelityLevel::V2: return "V2";
        case FidelityLevel::V3: return "V3";
        case FidelityLevel::V4: return "V4";
        case FidelityLevel::V5: return "V5";
    }
    return "unverified";
}

/* Reject C0 control characters and DEL in fields interpolated into commands or headers (Section 9.5) */
inline bool contains_control_chars(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    return false;
}

/*
 * Normative URI envelope validation (docs/specs/spec-grammar.md Sections 1, 3, 4):
 *  - Non-empty and <= 2048 bytes
 *  - Rejects raw C0/space/DEL (<= 0x20 or 0x7F)
 *  - Rejects UTF-8 C1 controls (U+0080..U+009F) and Bidi overrides (U+2028..U+202E, U+2066..U+2069)
 *  - Rejects malformed %XX escapes and percent-decoded NUL/C0/DEL (%00..%1F, %7F)
 *  - Rejects '..' path-traversal segments
 */
inline VoidResult validate_uri_envelope(std::string_view uri) {
    constexpr size_t kUriMaxLen = 2048u;
    if (uri.empty() || uri.size() > kUriMaxLen) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI empty or exceeds 2048-byte limit", "uri", "validate"));
    }
    auto hex_val = [](unsigned char c) noexcept -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < uri.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(uri[i]);
        if (c <= 0x20u || c == 0x7Fu) {
            return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains disallowed whitespace or control character", "uri", "validate"));
        }
        if (c == '%') {
            if (i + 2u >= uri.size()) {
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains truncated percent-escape", "uri", "validate"));
            }
            int hi = hex_val(static_cast<unsigned char>(uri[i + 1u]));
            int lo = hex_val(static_cast<unsigned char>(uri[i + 2u]));
            if (hi < 0 || lo < 0) {
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains invalid hex percent-escape", "uri", "validate"));
            }
            unsigned char dec = static_cast<unsigned char>((hi << 4) | lo);
            if (dec < 0x20u || dec == 0x7Fu) {
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains percent-encoded control character", "uri", "validate"));
            }
            i += 2u;
            continue;
        }
        /* UTF-8 C1 controls U+0080..U+009F => 0xC2 0x80..0x9F */
        if (c == 0xC2u && i + 1u < uri.size()) {
            unsigned char b1 = static_cast<unsigned char>(uri[i + 1u]);
            if (b1 >= 0x80u && b1 <= 0x9Fu) {
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains Unicode C1 control character", "uri", "validate"));
            }
        }
        /* UTF-8 Bidi/line separators U+2028..U+202E (E2 80 A8..AE) and U+2066..U+2069 (E2 81 A6..A9) */
        if (c == 0xE2u && i + 2u < uri.size()) {
            unsigned char b1 = static_cast<unsigned char>(uri[i + 1u]);
            unsigned char b2 = static_cast<unsigned char>(uri[i + 2u]);
            if ((b1 == 0x80u && b2 >= 0xA8u && b2 <= 0xAEu) ||
                (b1 == 0x81u && b2 >= 0xA6u && b2 <= 0xA9u)) {
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains Unicode Bidi override character", "uri", "validate"));
            }
        }
        /* Path traversal segment '..' bounded by start/':'/'/'/'\\' and end/'/'/'\\'/'?'/'#' */
        if (c == '.' && i + 1u < uri.size() && uri[i + 1u] == '.') {
            bool left_sep = (i == 0u || uri[i - 1u] == '/' || uri[i - 1u] == '\\' || uri[i - 1u] == ':');
            bool right_sep = (i + 2u == uri.size() || uri[i + 2u] == '/' || uri[i + 2u] == '\\' ||
                              uri[i + 2u] == '?' || uri[i + 2u] == '#');
            if (left_sep && right_sep) {
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI contains disallowed '..' path traversal segment", "uri", "validate"));
            }
        }
    }
    return {};
}

} // namespace pl
