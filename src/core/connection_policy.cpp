#include "pl/connection_policy.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <string_view>

namespace pl {
namespace {

constexpr size_t kMaxBoundedMatchInput = 65536u;
constexpr size_t kMaxBoundedPattern    = 256u;

/* Linear-time, non-backtracking pattern matcher (zero recursion, bounded input):
 * supports '.+', '.*', optional '^'/'$' anchors, '|' alternation, '.*' wildcards,
 * and backslash-escaped literals. */
bool linear_branch_match(std::string_view branch, std::string_view text) {
    if (branch.empty()) return true;
    bool anchor_start = false;
    bool anchor_end = false;
    if (branch.front() == '^') { anchor_start = true; branch.remove_prefix(1); }
    if (!branch.empty() && branch.back() == '$') { anchor_end = true; branch.remove_suffix(1); }
    if (branch == ".+") return !text.empty();
    if (branch == ".*") return true;

    std::vector<std::string> parts;
    std::string cur;
    for (size_t i = 0; i < branch.size(); ++i) {
        if (branch[i] == '\\' && i + 1 < branch.size()) {
            cur.push_back(branch[++i]);
        } else if (branch[i] == '.' && i + 1 < branch.size() && (branch[i + 1] == '*' || branch[i + 1] == '+')) {
            parts.push_back(std::move(cur));
            cur.clear();
            ++i;
        } else {
            cur.push_back(branch[i]);
        }
    }
    parts.push_back(std::move(cur));

    if (parts.size() == 1) {
        const std::string& lit = parts[0];
        if (anchor_start && anchor_end) return text == lit;
        if (anchor_start) return text.starts_with(lit);
        if (anchor_end) return text.ends_with(lit);
        return text.find(lit) != std::string_view::npos;
    }

    size_t pos = 0;
    for (size_t idx = 0; idx < parts.size(); ++idx) {
        const std::string& seg = parts[idx];
        if (seg.empty()) continue;
        if (idx == 0 && anchor_start) {
            if (!text.substr(pos).starts_with(seg)) return false;
            pos += seg.size();
        } else if (idx + 1 == parts.size() && anchor_end) {
            if (text.size() < pos + seg.size()) return false;
            return text.ends_with(seg);
        } else {
            size_t found = text.find(seg, pos);
            if (found == std::string_view::npos) return false;
            pos = found + seg.size();
        }
    }
    return true;
}

bool reply_matches(const std::string& pattern, const std::string& reply) {
    if (reply.empty()) return false;
    if (pattern.empty() || pattern == ".+") return true;
    if (pattern.size() > kMaxBoundedPattern) return false;
    std::string_view bounded_reply(reply.data(), std::min(reply.size(), kMaxBoundedMatchInput));

    size_t start = 0;
    while (start <= pattern.size()) {
        size_t bar = pattern.find('|', start);
        std::string_view branch = (bar == std::string::npos)
                                ? std::string_view(pattern).substr(start)
                                : std::string_view(pattern).substr(start, bar - start);
        if (linear_branch_match(branch, bounded_reply)) return true;
        if (bar == std::string::npos) break;
        start = bar + 1;
    }
    return false;
}

bool is_transient_open_error(ErrorCode c) noexcept {
    return c == ErrorCode::Busy || c == ErrorCode::Timeout || c == ErrorCode::Io || c == ErrorCode::NotFound;
}

} // namespace

JsonValue ConnectionAttemptRecord::to_json() const {
    JsonValue j = JsonValue::object();
    j["attempt_index"] = static_cast<int64_t>(attempt_index);
    j["stage"] = stage;
    j["settings"] = settings_desc;
    j["open_succeeded"] = open_succeeded;
    j["probe_sent"] = probe_sent;
    j["probe_matched"] = probe_matched;
    j["error"] = std::string(error_code_name(error));
    j["detail"] = detail;
    j["backoff_ms"] = static_cast<int64_t>(backoff_ms);
    return j;
}

JsonValue ConnectionOutcome::to_json() const {
    JsonValue j = JsonValue::object();
    j["connected"] = connected;
    j["verified"] = verified;
    j["write_only"] = write_only;
    j["final_state"] = std::string(connection_state_name(final_state));
    j["active_settings"] = active_settings;
    j["probe_reply"] = probe_reply;
    j["summary"] = summary;
    JsonValue arr = JsonValue::array();
    for (const auto& a : attempts) arr.push_back(a.to_json());
    j["attempts"] = std::move(arr);
    return j;
}

ConnectionOutcome ConnectionPolicy::execute(IConnectionOps& ops,
                                            const DeviceProfile& profile,
                                            const std::optional<SerialSettings>& caller_serial,
                                            const ConnectionPolicyConfig& cfg,
                                            Deadline total_deadline,
                                            std::stop_token stop) const {
    ConnectionOutcome out;
    uint32_t attempt_num = 0;

    auto primary_settings = caller_serial.has_value()
                          ? caller_serial
                          : (ops.is_serial() ? std::optional<SerialSettings>(profile.default_serial) : std::nullopt);
    std::string primary_desc = primary_settings ? primary_settings->format() : "default";

    /* 1. Write-only sink: clean open equals connected; explicitly report unprobeable */
    if (ops.is_write_only_sink()) {
        uint32_t backoff = cfg.initial_backoff_ms;
        for (uint32_t r = 0; r <= cfg.max_open_retries; ++r) {
            if (stop.stop_requested() || total_deadline.expired()) {
                out.summary = "Write-only connection cancelled or expired before open succeeded";
                return out;
            }
            ConnectionAttemptRecord rec;
            rec.attempt_index = ++attempt_num;
            rec.stage = (r == 0) ? "write_only" : "retry";
            rec.settings_desc = "write-only-sink";
            auto res = ops.try_open(std::nullopt, total_deadline);
            if (res) {
                rec.open_succeeded = true;
                rec.detail = "Write-only link opened cleanly; probing is not supported";
                out.attempts.push_back(rec);
                out.connected = true;
                out.verified = false;
                out.write_only = true;
                out.final_state = ConnectionState::Connected;
                out.active_settings = "write-only-sink";
                out.summary = "Connected to write-only sink (cannot be probed)";
                return out;
            }
            rec.error = res.error().code;
            rec.detail = res.error().message;
            if (r < cfg.max_open_retries && is_transient_open_error(rec.error)) {
                rec.backoff_ms = std::min(backoff, cfg.max_backoff_ms);
                out.attempts.push_back(rec);
                ops.sleep_ms(rec.backoff_ms);
                backoff = std::min(backoff * 2u, cfg.max_backoff_ms);
            } else {
                out.attempts.push_back(rec);
                break;
            }
        }
        out.summary = "Failed to open write-only sink after " + std::to_string(out.attempts.size()) + " attempt(s)";
        return out;
    }

    /* 2. Honour caller's requested settings first, with capped backoff on transient open errors */
    bool primary_ever_opened_cleanly = false;
    uint32_t backoff = cfg.initial_backoff_ms;
    for (uint32_t r = 0; r <= cfg.max_open_retries; ++r) {
        if (stop.stop_requested() || total_deadline.expired()) {
            out.summary = "Connection cancelled or deadline expired during primary open";
            return out;
        }
        ConnectionAttemptRecord rec;
        rec.attempt_index = ++attempt_num;
        rec.stage = (r == 0) ? "primary" : "retry";
        rec.settings_desc = primary_desc;

        auto opened = ops.try_open(primary_settings, total_deadline);
        if (!opened) {
            rec.error = opened.error().code;
            rec.detail = opened.error().message;
            if (r < cfg.max_open_retries && is_transient_open_error(rec.error)) {
                rec.backoff_ms = std::min(backoff, cfg.max_backoff_ms);
                out.attempts.push_back(rec);
                ops.sleep_ms(rec.backoff_ms);
                backoff = std::min(backoff * 2u, cfg.max_backoff_ms);
                continue;
            }
            out.attempts.push_back(rec);
            break;
        }

        rec.open_succeeded = true;
        primary_ever_opened_cleanly = true;

        /* Bluetooth serial ports skip settings sweep; if no probe command, connect immediately */
        if (profile.session.probe_command.empty()) {
            rec.detail = "Opened cleanly; profile defines no probe command";
            out.attempts.push_back(rec);
            out.connected = true;
            out.verified = false;
            out.final_state = ConnectionState::ConnectedUnverified;
            out.active_settings = primary_desc;
            out.summary = "Connected (unverified: no profile probe command)";
            return out;
        }

        rec.probe_sent = true;
        auto probe = ops.run_readonly_probe(profile.session.probe_command, cfg.probe_timeout_ms);
        if (probe && reply_matches(profile.session.probe_reply_pattern, *probe)) {
            rec.probe_matched = true;
            rec.detail = "Read-only probe verified device";
            out.attempts.push_back(rec);
            out.connected = true;
            out.verified = true;
            out.final_state = ConnectionState::Connected;
            out.active_settings = primary_desc;
            out.probe_reply = *probe;
            out.summary = "Connected and verified at requested settings (" + primary_desc + ")";
            return out;
        }

        rec.error = probe ? ErrorCode::Protocol : probe.error().code;
        rec.detail = probe ? ("Unexpected probe reply: " + *probe) : probe.error().message;
        out.attempts.push_back(rec);
        ops.close_handle();
        break;
    }

    /* 3. For non-Bluetooth serial links, sweep alternative candidates in defined order */
    if (ops.is_serial() && !ops.is_bluetooth_serial() && cfg.enable_serial_sweep &&
        !profile.session.probe_command.empty() && !profile.serial_sweep_candidates.empty()) {
        for (const auto& cand : profile.serial_sweep_candidates) {
            if (stop.stop_requested() || total_deadline.expired()) break;
            std::string desc = cand.format();
            if (desc == primary_desc) continue;

            ConnectionAttemptRecord rec;
            rec.attempt_index = ++attempt_num;
            rec.stage = "sweep";
            rec.settings_desc = desc;

            auto opened = ops.try_open(cand, total_deadline);
            if (!opened) {
                rec.error = opened.error().code;
                rec.detail = opened.error().message;
                out.attempts.push_back(rec);
                continue;
            }
            rec.open_succeeded = true;
            rec.probe_sent = true;
            auto probe = ops.run_readonly_probe(profile.session.probe_command, cfg.probe_timeout_ms);
            if (probe && reply_matches(profile.session.probe_reply_pattern, *probe)) {
                rec.probe_matched = true;
                rec.detail = "Matched device during serial settings sweep";
                out.attempts.push_back(rec);
                out.connected = true;
                out.verified = true;
                out.final_state = ConnectionState::Connected;
                out.active_settings = desc;
                out.probe_reply = *probe;
                out.summary = "Connected and verified via serial sweep (" + desc + ")";
                return out;
            }
            rec.error = probe ? ErrorCode::Protocol : probe.error().code;
            rec.detail = probe ? ("Sweep reply mismatch: " + *probe) : probe.error().message;
            out.attempts.push_back(rec);
            ops.close_handle();
        }
    }

    /* 4. Send-only fallback: if port opened cleanly at requested settings but never replied */
    if (primary_ever_opened_cleanly && cfg.allow_unverified_send_only_fallback && !stop.stop_requested()) {
        ConnectionAttemptRecord rec;
        rec.attempt_index = ++attempt_num;
        rec.stage = "fallback_send_only";
        rec.settings_desc = primary_desc;
        auto reopened = ops.try_open(primary_settings, total_deadline);
        if (reopened) {
            rec.open_succeeded = true;
            rec.detail = "Port opened cleanly with no probe reply; connected unverified for send-only device";
            out.attempts.push_back(rec);
            out.connected = true;
            out.verified = false;
            out.final_state = ConnectionState::ConnectedUnverified;
            out.active_settings = primary_desc;
            out.summary = "Connected (unverified send-only fallback at " + primary_desc + ")";
            return out;
        }
        rec.error = reopened.error().code;
        rec.detail = reopened.error().message;
        out.attempts.push_back(rec);
    }

    /* 5. Complete failure summary listing every attempt tried */
    std::ostringstream oss;
    oss << "Connection failed after " << out.attempts.size() << " attempt(s): ";
    for (size_t i = 0; i < out.attempts.size(); ++i) {
        if (i > 0) oss << " | ";
        oss << "[" << out.attempts[i].stage << " " << out.attempts[i].settings_desc
            << " -> " << error_code_name(out.attempts[i].error) << ": " << out.attempts[i].detail << "]";
    }
    out.summary = oss.str();
    out.final_state = ConnectionState::Disconnected;
    return out;
}

} // namespace pl
