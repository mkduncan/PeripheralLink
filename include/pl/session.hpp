#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/diagnostics.hpp"
#include "pl/error.hpp"
#include "pl/profile.hpp"

namespace pl {

/*
 * Device-Session Layer:
 *  - Line-oriented ASCII commands with configurable CR/LF/CRLF, 8-bit transparent
 *  - Unterminated reply framing via idle-gap + hard cap
 *  - Optional command echo stripping
 *  - Serialized communication lock + unsolicited status monitor routing
 *  - Periodic read-only liveness probe
 *  - Paced chunked bulk binary download (~1 KB chunks, no mid-stream flush/reset)
 *    with post-reboot topology continuity hook
 *  - Strict control-character rejection in interpolated fields
 *  - Non-idempotent resend prohibition
 */

enum class ReplyTermination : uint8_t {
    IdleGap,
    HardCap,
    NoReply
};

struct CommandResult {
    std::string reply;
    std::vector<std::string> unsolicited_captured;
    bool hit_hard_cap{false};
    bool echo_stripped{false};
    uint32_t elapsed_ms{0};
    ReplyTermination termination{ReplyTermination::IdleGap};
};

struct BulkDownloadOptions {
    uint32_t chunk_bytes{1024};
    uint32_t pace_ms{0};
    bool expect_reboot{false};
    uint32_t reboot_wait_ms{500};
    std::function<void(size_t sent, size_t total)> on_progress;
    /* Optional reconnect callback returning a freshly opened device on the same topology */
    std::function<Result<DevicePtr>(std::string_view topology_key, Deadline deadline)> on_reconnect;
};

struct BulkDownloadResult {
    size_t bytes_sent{0};
    size_t chunks_sent{0};
    bool reconnected_after_reboot{false};
    std::string previous_serial;
    std::string current_serial;
};

class DeviceSession {
public:
    DeviceSession(IDevice& device, ProfileSessionConfig config, DiagnosticsBus* diag = nullptr);
    DeviceSession(std::shared_ptr<IDevice> device, ProfileSessionConfig config, DiagnosticsBus* diag = nullptr);

    /* Validate interpolated argument against CR/LF/NUL/control injection (Section 9.5) */
    static VoidResult validate_interpolated_field(std::string_view field);

    /* Send command and collect reply via idle-gap + hard cap.
     * If idempotent==false, the session NEVER auto-resends on ambiguous timeout/disconnect. */
    Result<CommandResult> send_command(std::string_view command,
                                       bool idempotent,
                                       Deadline deadline,
                                       std::stop_token stop = {});

    /* Send raw 8-bit command + binary payload (e.g., PLDL @PUT <name> <len>\r\n<raw bytes>) */
    Result<CommandResult> send_command_with_binary(std::string_view command_header,
                                                   std::span<const std::byte> binary_payload,
                                                   Deadline deadline,
                                                   std::stop_token stop = {});

    /* Paced chunked bulk download with zero mid-stream flush/reset (Section 3.6) */
    Result<BulkDownloadResult> bulk_download(std::string_view begin_command,
                                             std::span<const std::byte> payload,
                                             const BulkDownloadOptions& opts,
                                             Deadline deadline,
                                             std::stop_token stop = {});

    /* Read-only liveness check using profile.liveness_command */
    Result<CommandResult> check_liveness(Deadline deadline, std::stop_token stop = {});

    /* Monitor mode: poll incoming stream for unsolicited lines without racing queries */
    Result<std::vector<std::string>> poll_monitor(uint32_t wait_ms, std::stop_token stop = {});

    /* Drain queued unsolicited lines already separated during command replies */
    std::vector<std::string> take_unsolicited();

    void set_unsolicited_callback(std::function<void(std::string_view)> cb);

    const ProfileSessionConfig& config() const noexcept { return cfg_; }
    void set_config(ProfileSessionConfig cfg) { std::lock_guard lk(comm_mu_); cfg_ = std::move(cfg); }

    /* Attach a reconnected device (e.g. after firmware reboot) preserving logical continuity */
    void rebind_device(IDevice& new_device);

private:
    Result<CommandResult> collect_reply_locked(std::string_view sent_cmd, Deadline deadline, std::stop_token stop,
                                               std::vector<std::string>& out_cb_lines);
    std::string normalize_and_filter_lines(const std::string& raw, std::string_view sent_cmd,
                                           bool& out_echo_stripped, std::vector<std::string>& out_unsol,
                                           bool enqueue_to_monitor = true);
    std::vector<std::string> take_unsolicited_locked();
    void dispatch_unsolicited_unlocked(const std::vector<std::string>& lines);
    bool acquire_comm_lock(Deadline deadline, std::stop_token stop, std::unique_lock<std::timed_mutex>& out_lk);

    IDevice* device_;
    std::shared_ptr<IDevice> shared_device_;
    DevicePtr owned_reconnected_;
    ProfileSessionConfig cfg_;
    DiagnosticsBus* diag_;
    mutable std::timed_mutex comm_mu_;
    std::deque<std::string> unsolicited_queue_;
    std::function<void(std::string_view)> unsolicited_cb_;
    std::atomic<uint64_t> next_req_id_{1};
};

} // namespace pl
