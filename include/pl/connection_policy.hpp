#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/error.hpp"
#include "pl/json.hpp"
#include "pl/profile.hpp"

namespace pl {

/*
 * Pure, OS-free connection establishment policy.
 * Decoupled from OS calls via abstract IConnectionOps so every edge case
 * (retries, backoff, serial sweep, send-only fallback, BT skip-sweep,
 * write-only immediate connect, failure summary) can be tested deterministically.
 */

struct ConnectionAttemptRecord {
    uint32_t attempt_index{0};
    std::string stage;       /* "primary", "retry", "sweep", "fallback_send_only", "write_only" */
    std::string settings_desc;
    bool open_succeeded{false};
    bool probe_sent{false};
    bool probe_matched{false};
    ErrorCode error{ErrorCode::Ok};
    std::string detail;
    uint32_t backoff_ms{0};

    [[nodiscard]] JsonValue to_json() const;
};

struct ConnectionPolicyConfig {
    uint32_t max_open_retries{2};
    uint32_t initial_backoff_ms{50};
    uint32_t max_backoff_ms{500};
    bool enable_serial_sweep{true};
    bool allow_unverified_send_only_fallback{true};
    uint32_t probe_timeout_ms{300};
};

struct ConnectionOutcome {
    bool connected{false};
    bool verified{false};
    bool write_only{false};
    ConnectionState final_state{ConnectionState::Disconnected};
    std::string active_settings;
    std::string probe_reply;
    std::vector<ConnectionAttemptRecord> attempts;
    std::string summary;

    [[nodiscard]] JsonValue to_json() const;
};

struct IConnectionOps {
    virtual ~IConnectionOps() = default;
    [[nodiscard]] virtual bool is_serial() const noexcept = 0;
    [[nodiscard]] virtual bool is_bluetooth_serial() const noexcept = 0;
    [[nodiscard]] virtual bool is_write_only_sink() const noexcept = 0;

    virtual VoidResult try_open(const std::optional<SerialSettings>& serial_override, Deadline deadline) = 0;
    virtual void close_handle() = 0;
    virtual Result<std::string> run_readonly_probe(std::string_view probe_cmd, uint32_t timeout_ms) = 0;
    virtual void sleep_ms(uint32_t ms) = 0;
};

class ConnectionPolicy {
public:
    ConnectionOutcome execute(IConnectionOps& ops,
                              const DeviceProfile& profile,
                              const std::optional<SerialSettings>& caller_serial,
                              const ConnectionPolicyConfig& cfg,
                              Deadline total_deadline,
                              std::stop_token stop = {}) const;
};

} // namespace pl
