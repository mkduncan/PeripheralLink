#include "pl/diagnostics.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>

namespace pl {

JsonValue DiagnosticEvent::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["seq"] = static_cast<int64_t>(seq);
    obj["timestamp_ns"] = timestamp_ns;
    obj["level"] = std::string(diag_level_name(level));
    obj["source"] = source;
    obj["operation"] = operation;
    obj["pl_error"] = pl_error;
    obj["os_error"] = os_error;
    obj["request_id"] = static_cast<int64_t>(request_id);
    obj["device_id"] = device_id;
    obj["correlation_id"] = correlation_id;
    obj["message"] = message;
    return obj;
}

DiagnosticsBus::DiagnosticsBus(size_t ring_capacity)
    : capacity_(ring_capacity == 0 ? 256 : ring_capacity) {}

uint64_t DiagnosticsBus::add_sink(SinkCallback cb) {
    std::lock_guard lk(mu_);
    uint64_t id = next_sink_id_.fetch_add(1);
    sinks_.emplace_back(id, std::move(cb));
    return id;
}

void DiagnosticsBus::remove_sink(uint64_t sink_id) {
    std::lock_guard lk(mu_);
    std::erase_if(sinks_, [sink_id](const auto& p) { return p.first == sink_id; });
}

std::string DiagnosticsBus::redact_sensitive(std::string_view input) {
    std::string out(input);
    // Puts what stays together anew. To replace in place would move the whole rest of the text for each credential.
    std::string redacted;
    size_t copied = 0; // so much of `out` is in `redacted`
    const auto redact = [&](size_t from, size_t to) {
        redacted.append(out, copied, from - copied);
        redacted += "[REDACTED]";
        copied = to;
    };
    const auto finish_key = [&]() {
        if (copied == 0) return;
        redacted.append(out, copied);
        out = std::move(redacted);
        redacted.clear();
        copied = 0;
    };
    auto ci_eq = [](char a, char b) {
        return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
    };

    /* 1. Key=value, FTP PASS, and HTTP Authorization headers */
    static const char* kKeys[] = {
        "passphrase=", "password=", "psk=", "PASS ", "secret=", "token=", "community=", "authorization:"
    };
    for (const char* key : kKeys) {
        std::string_view kv(key);
        size_t pos = 0;
        while (pos < out.size()) {
            auto it = std::search(out.begin() + static_cast<std::ptrdiff_t>(pos), out.end(), kv.begin(), kv.end(), ci_eq);
            if (it == out.end()) break;
            size_t val_start = static_cast<size_t>(std::distance(out.begin(), it)) + kv.size();
            while (val_start < out.size() && (out[val_start] == ' ' || out[val_start] == '\t')) ++val_start;
            size_t val_end = val_start;
            bool header_line = (kv == "authorization:");
            while (val_end < out.size() && out[val_end] != '\r' && out[val_end] != '\n' &&
                   (header_line || (out[val_end] != ' ' && out[val_end] != '&' && out[val_end] != '"' && out[val_end] != ',' && out[val_end] != '}'))) {
                ++val_end;
            }
            redact(val_start, val_end);
            pos = val_end;
        }
        finish_key();
    }

    /* 2. JSON string fields: "passphrase": "..." / "password":"..." / "psk": "..." etc. */
    static const char* kJsonKeys[] = {
        "\"passphrase\"", "\"password\"", "\"psk\"", "\"secret\"", "\"token\"", "\"authorization\"", "\"community\""
    };
    for (const char* jkey : kJsonKeys) {
        std::string_view jk(jkey);
        size_t pos = 0;
        while (pos < out.size()) {
            auto it = std::search(out.begin() + static_cast<std::ptrdiff_t>(pos), out.end(), jk.begin(), jk.end(), ci_eq);
            if (it == out.end()) break;
            size_t p = static_cast<size_t>(std::distance(out.begin(), it)) + jk.size();
            while (p < out.size() && (out[p] == ' ' || out[p] == '\t' || out[p] == '\r' || out[p] == '\n')) ++p;
            if (p >= out.size() || out[p] != ':') { pos = p; continue; }
            ++p;
            while (p < out.size() && (out[p] == ' ' || out[p] == '\t' || out[p] == '\r' || out[p] == '\n')) ++p;
            if (p >= out.size() || out[p] != '"') { pos = p; continue; }
            size_t val_start = p + 1;
            size_t val_end = val_start;
            while (val_end < out.size() && out[val_end] != '"') {
                if (out[val_end] == '\\' && val_end + 1 < out.size()) val_end += 2;
                else ++val_end;
            }
            if (val_end <= out.size()) {
                redact(val_start, val_end);
                pos = val_end;
            } else {
                break;
            }
        }
        finish_key();
    }
    return out;
}

void DiagnosticsBus::emit(DiagLevel level,
                          std::string source,
                          std::string operation,
                          std::string message,
                          int32_t pl_error,
                          int64_t os_error,
                          uint64_t request_id,
                          std::string device_id,
                          std::string correlation_id) {
    if (static_cast<int32_t>(level) < min_level_.load()) {
        return;
    }
    DiagnosticEvent ev;
    ev.seq = next_seq_.fetch_add(1);
    ev.timestamp_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    ev.level = level;
    ev.source = std::move(source);
    ev.operation = std::move(operation);
    ev.pl_error = pl_error;
    ev.os_error = os_error;
    ev.request_id = request_id;
    ev.device_id = std::move(device_id);
    ev.correlation_id = std::move(correlation_id);
    ev.message = redact_sensitive(message);

    std::vector<SinkCallback> callbacks;
    {
        std::lock_guard lk(mu_);
        if (ring_.size() >= capacity_) {
            ring_.pop_front();
            dropped_.fetch_add(1);
        }
        ring_.push_back(ev);
        callbacks.reserve(sinks_.size());
        for (const auto& [_, cb] : sinks_) {
            callbacks.push_back(cb);
        }
    }
    /* Invoke sinks outside lock to prevent lock-order inversions */
    for (const auto& cb : callbacks) {
        if (cb) cb(ev);
    }
}

std::vector<DiagnosticEvent> DiagnosticsBus::poll(size_t max_events) {
    std::lock_guard lk(mu_);
    std::vector<DiagnosticEvent> out;
    size_t n = std::min(max_events, ring_.size());
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(std::move(ring_.front()));
        ring_.pop_front();
    }
    return out;
}

std::vector<DiagnosticEvent> DiagnosticsBus::snapshot(size_t max_events) const {
    std::lock_guard lk(mu_);
    std::vector<DiagnosticEvent> out;
    size_t n = std::min(max_events, ring_.size());
    size_t start = ring_.size() - n;
    out.reserve(n);
    for (size_t i = start; i < ring_.size(); ++i) {
        out.push_back(ring_[i]);
    }
    return out;
}

void DiagnosticsBus::clear() {
    std::lock_guard lk(mu_);
    ring_.clear();
}

} // namespace pl
