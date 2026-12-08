#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "pl/extension_abi.h"
#include "pl/json.hpp"

namespace pl {

enum class DiagLevel : int32_t {
    Trace    = PL_DIAG_TRACE,
    Debug    = PL_DIAG_DEBUG,
    Info     = PL_DIAG_INFO,
    Warn     = PL_DIAG_WARN,
    Error    = PL_DIAG_ERROR,
    Critical = PL_DIAG_CRITICAL
};

inline std::string_view diag_level_name(DiagLevel lvl) noexcept {
    switch (lvl) {
        case DiagLevel::Trace:    return "TRACE";
        case DiagLevel::Debug:    return "DEBUG";
        case DiagLevel::Info:     return "INFO";
        case DiagLevel::Warn:     return "WARN";
        case DiagLevel::Error:    return "ERROR";
        case DiagLevel::Critical: return "CRITICAL";
    }
    return "INFO";
}

struct DiagnosticEvent {
    uint64_t seq{0};
    int64_t timestamp_ns{0};
    DiagLevel level{DiagLevel::Info};
    std::string source;
    std::string operation;
    int32_t pl_error{0};
    int64_t os_error{0};
    uint64_t request_id{0};
    std::string device_id;
    std::string correlation_id;
    std::string message;

    [[nodiscard]] JsonValue to_json() const;
};

class DiagnosticsBus {
public:
    using SinkCallback = std::function<void(const DiagnosticEvent&)>;

    explicit DiagnosticsBus(size_t ring_capacity = 4096);

    uint64_t add_sink(SinkCallback cb);
    void remove_sink(uint64_t sink_id);

    void set_min_level(DiagLevel lvl) noexcept { min_level_.store(static_cast<int32_t>(lvl)); }
    [[nodiscard]] DiagLevel min_level() const noexcept { return static_cast<DiagLevel>(min_level_.load()); }

    /* Payload logging is OFF by default for privacy and safety */
    void set_payload_logging(bool enabled) noexcept { payload_logging_.store(enabled); }
    [[nodiscard]] bool payload_logging() const noexcept { return payload_logging_.load(); }

    void emit(DiagLevel level,
              std::string source,
              std::string operation,
              std::string message,
              int32_t pl_error = 0,
              int64_t os_error = 0,
              uint64_t request_id = 0,
              std::string device_id = {},
              std::string correlation_id = {});

    /* Drains up to max_events from the bounded ring buffer (for C ABI / JNI / GUI) */
    std::vector<DiagnosticEvent> poll(size_t max_events = 128);
    std::vector<DiagnosticEvent> snapshot(size_t max_events = 256) const;
    size_t dropped_count() const noexcept { return dropped_.load(); }
    void clear();

    static std::string redact_sensitive(std::string_view input);

private:
    mutable std::mutex mu_;
    size_t capacity_;
    std::deque<DiagnosticEvent> ring_;
    std::vector<std::pair<uint64_t, SinkCallback>> sinks_;
    std::atomic<uint64_t> next_seq_{1};
    std::atomic<uint64_t> next_sink_id_{1};
    std::atomic<size_t> dropped_{0};
    std::atomic<int32_t> min_level_{static_cast<int32_t>(DiagLevel::Info)};
    std::atomic<bool> payload_logging_{false};
};

} // namespace pl
