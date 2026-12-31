#include "pl/session.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

namespace pl {
namespace {

std::string trim_crlf(std::string_view s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) s.remove_suffix(1);
    return std::string(s);
}

constexpr size_t kMaxBinaryCommandBytes = 64u * 1024u * 1024u;

} // namespace

DeviceSession::DeviceSession(IDevice& device, ProfileSessionConfig config, DiagnosticsBus* diag)
    : device_(&device), cfg_(std::move(config)), diag_(diag) {}

DeviceSession::DeviceSession(std::shared_ptr<IDevice> device, ProfileSessionConfig config, DiagnosticsBus* diag)
    : device_(device.get()), shared_device_(std::move(device)), cfg_(std::move(config)), diag_(diag) {}

VoidResult DeviceSession::validate_interpolated_field(std::string_view field) {
    if (contains_control_chars(field)) {
        return std::unexpected(Error::make(ErrorCode::Security,
            "Rejected control characters in interpolated command/protocol field", "session", "validate_field"));
    }
    return {};
}

void DeviceSession::set_unsolicited_callback(std::function<void(std::string_view)> cb) {
    std::lock_guard lk(comm_mu_);
    unsolicited_cb_ = std::move(cb);
}

void DeviceSession::rebind_device(IDevice& new_device) {
    std::lock_guard lk(comm_mu_);
    shared_device_.reset();
    owned_reconnected_.reset();
    device_ = &new_device;
    after_reply_.clear();
}

bool DeviceSession::acquire_comm_lock(Deadline deadline, std::stop_token stop,
                                      std::unique_lock<std::timed_mutex>& out_lk) {
    while (true) {
        if (stop.stop_requested()) return false;
        if (comm_mu_.try_lock()) {
            out_lk = std::unique_lock<std::timed_mutex>(comm_mu_, std::adopt_lock);
            return true;
        }
        if (deadline.expired()) return false;
        auto wait_ms = std::min<uint32_t>(10u, std::max<uint32_t>(1u, deadline.remaining_ms()));
        if (comm_mu_.try_lock_for(std::chrono::milliseconds(wait_ms))) {
            out_lk = std::unique_lock<std::timed_mutex>(comm_mu_, std::adopt_lock);
            return true;
        }
    }
}

void DeviceSession::dispatch_unsolicited_unlocked(const std::vector<std::string>& lines) {
    if (lines.empty()) return;
    std::function<void(std::string_view)> cb_copy;
    {
        std::lock_guard lk(comm_mu_);
        cb_copy = unsolicited_cb_;
    }
    if (cb_copy) {
        for (const auto& line : lines) {
            cb_copy(line);
        }
    }
}

std::vector<std::string> DeviceSession::take_unsolicited_locked() {
    std::vector<std::string> out;
    out.reserve(unsolicited_queue_.size());
    while (!unsolicited_queue_.empty()) {
        out.push_back(std::move(unsolicited_queue_.front()));
        unsolicited_queue_.pop_front();
    }
    return out;
}

std::vector<std::string> DeviceSession::take_unsolicited() {
    std::lock_guard lk(comm_mu_);
    return take_unsolicited_locked();
}

std::string DeviceSession::normalize_and_filter_lines(const std::string& raw,
                                                      std::string_view sent_cmd,
                                                      bool& out_echo_stripped,
                                                      std::vector<std::string>& out_unsol,
                                                      bool enqueue_to_monitor) {
    out_echo_stripped = false;
    std::vector<std::string> lines;
    std::string cur;
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '\r') {
            lines.push_back(cur);
            cur.clear();
            if (i + 1 < raw.size() && raw[i + 1] == '\n') ++i;
        } else if (c == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) lines.push_back(cur);

    std::string sent_trimmed = trim_crlf(sent_cmd);
    std::string reply_joined;
    bool checked_echo = false;

    for (const auto& line : lines) {
        if (!cfg_.unsolicited_prefix.empty() && line.starts_with(cfg_.unsolicited_prefix)) {
            out_unsol.push_back(line);
            if (enqueue_to_monitor) {
                unsolicited_queue_.push_back(line);
                if (unsolicited_queue_.size() > 1024) unsolicited_queue_.pop_front();
            }
            continue;
        }
        if (!checked_echo && cfg_.echo_enabled && !sent_trimmed.empty() && line == sent_trimmed) {
            out_echo_stripped = true;
            checked_echo = true;
            continue;
        }
        checked_echo = true;
        if (!reply_joined.empty()) reply_joined.push_back('\n');
        reply_joined += line;
    }
    return reply_joined;
}

Result<CommandResult> DeviceSession::collect_reply_locked(std::string_view sent_cmd,
                                                          Deadline deadline,
                                                          std::stop_token stop,
                                                          std::vector<std::string>& out_cb_lines,
                                                          bool raw_reply) {
    auto* stream = device_->as_stream();
    if (!stream) {
        return std::unexpected(Error::make(ErrorCode::Unsupported, "Device does not expose stream capability", "session", "collect_reply"));
    }
    if (deadline.expired()) {
        return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired before collecting reply", "session", "collect_reply"));
    }

    auto start = std::chrono::steady_clock::now();
    uint32_t cap_ms = std::min(cfg_.reply_hard_cap_ms, std::max<uint32_t>(1u, deadline.remaining_ms()));
    auto hard_end = start + std::chrono::milliseconds(cap_ms);
    uint32_t idle_gap = cfg_.idle_gap_ms == 0 ? 50u : cfg_.idle_gap_ms;
    uint32_t first_byte_ms = cfg_.first_byte_timeout_ms > 0
                           ? std::min(cfg_.first_byte_timeout_ms, cap_ms)
                           : std::min(cap_ms, std::max<uint32_t>(idle_gap * 4u, 200u));
    auto first_byte_end = start + std::chrono::milliseconds(first_byte_ms);

    std::string raw;
    const bool framed = static_cast<bool>(cfg_.reply_framing);
    bool got_any = framed && !after_reply_.empty();
    bool hit_cap = false;
    bool no_reply = false;
    std::array<std::byte, 4096> buf{};
    ReplyFramer framer(cfg_.reply_framing);
    framer.add(std::as_bytes(std::span(after_reply_)));
    const auto elapsed_ms = [&] {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
    };

    while (true) {
        if (framed) {
            auto reply = framer.next();
            after_reply_ = framer.waiting();
            if (!reply) return std::unexpected(reply.error());
            if (*reply) {
                CommandResult res;
                res.reply = std::move(**reply);
                res.termination = ReplyTermination::Complete;
                res.elapsed_ms = elapsed_ms();
                return res;
            }
        }
        if (stop.stop_requested()) {
            return std::unexpected(Error::make(ErrorCode::Cancelled, "Command cancelled while collecting reply", "session", "collect_reply"));
        }
        auto now = std::chrono::steady_clock::now();
        if (now >= hard_end) {
            hit_cap = true;
            if (!got_any) no_reply = true;
            break;
        }
        if (!got_any && now >= first_byte_end) {
            no_reply = true;
            break;
        }
        auto rem_ms = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(hard_end - now).count());
        if (rem_ms == 0) {
            hit_cap = true;
            if (!got_any) no_reply = true;
            break;
        }

        uint32_t slice_ms = idle_gap;
        if (got_any) {
            slice_ms = std::min(idle_gap, rem_ms);
        } else {
            auto rem_fb = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(first_byte_end - now).count());
            if (rem_fb == 0) {
                no_reply = true;
                break;
            }
            slice_ms = std::min(rem_fb, std::max(idle_gap, 50u));
        }
        auto r = stream->read(buf, Deadline::from_ms(slice_ms), stop);
        if (r && *r > 0) {
            got_any = true;
            if (framed) {
                framer.add(std::span(buf).first(*r));
                continue;
            }
            raw.append(reinterpret_cast<const char*>(buf.data()), *r);
            if (raw.size() >= 1024u * 1024u) {
                hit_cap = true;
                break;
            }
            continue;
        }
        if (!r) {
            if (r.error().code == ErrorCode::Timeout) {
                if (framed && got_any) continue;
                if (got_any) {
                    /* Idle gap reached: reply complete, unless the hard cap has cut the pause short. */
                    hit_cap = slice_ms < idle_gap;
                    break;
                }
                if (std::chrono::steady_clock::now() >= first_byte_end) {
                    no_reply = true;
                    break;
                }
                continue;
            }
            if (r.error().code == ErrorCode::Cancelled) {
                return std::unexpected(r.error());
            }
            if (got_any && !framed) break;
            return std::unexpected(r.error());
        } else {
            /* 0 bytes read */
            if (framed && got_any) continue;
            if (got_any) break;
            if (std::chrono::steady_clock::now() >= first_byte_end) {
                no_reply = true;
                break;
            }
        }
    }

    if (framed && got_any) {
        const std::string& waiting = framer.waiting();
        std::string shown;
        char hex[3];
        for (const char c : waiting.substr(0, 64)) {
            std::snprintf(hex, sizeof(hex), "%02X", static_cast<unsigned>(static_cast<unsigned char>(c)));
            shown += hex;
        }
        return std::unexpected(Error::make(ErrorCode::Timeout,
            "The reply is not complete after " + std::to_string(elapsed_ms()) + " ms. " + std::to_string(waiting.size()) + " bytes of it have come: " + shown +
                (waiting.size() > 64 ? "..." : ""), "session", "collect_reply"));
    }

    CommandResult res;
    res.hit_hard_cap = hit_cap;
    res.termination = !got_any ? ReplyTermination::NoReply
                    : (hit_cap ? ReplyTermination::HardCap : ReplyTermination::IdleGap);
    (void)no_reply;
    res.elapsed_ms = elapsed_ms();
    if (raw_reply) {
        res.reply = std::move(raw);
        return res;
    }
    res.reply = normalize_and_filter_lines(raw, sent_cmd, res.echo_stripped, res.unsolicited_captured, true);
    out_cb_lines = res.unsolicited_captured;
    return res;
}

Result<CommandResult> DeviceSession::send_command(std::string_view command,
                                                  bool idempotent,
                                                  Deadline deadline,
                                                  std::stop_token stop) {
    if (auto v = validate_interpolated_field(command); !v) {
        return std::unexpected(v.error());
    }
    std::string framed(command);
    framed += line_ending_bytes(cfg_.line_ending);
    return transact(framed, command, false, idempotent, deadline, stop);
}

Result<CommandResult> DeviceSession::exchange(std::span<const std::byte> request, bool idempotent, Deadline deadline, std::stop_token stop) {
    if (request.size() > kMaxBinaryCommandBytes) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "The request exceeds the 64 MiB safety limit", "session", "exchange"));
    }
    return transact({reinterpret_cast<const char*>(request.data()), request.size()}, {}, true, idempotent, deadline, stop);
}

Result<CommandResult> DeviceSession::transact(std::string_view framed, std::string_view command, bool raw, bool idempotent,
                                              Deadline deadline, std::stop_token stop) {
    std::vector<std::string> cb_lines;
    Result<CommandResult> final_res = std::unexpected(Error::make(ErrorCode::Internal, "Unset", "session", "send_command"));
    {
        std::unique_lock<std::timed_mutex> lk;
        if (!acquire_comm_lock(deadline, stop, lk)) {
            return std::unexpected(Error::make(
                stop.stop_requested() ? ErrorCode::Cancelled : ErrorCode::Timeout,
                "Failed to acquire session lock before deadline/cancellation", "session", "send_command"));
        }
        uint64_t req_id = next_req_id_.fetch_add(1);

        if (auto* sink = device_->as_sink(); sink && !device_->as_stream()) {
            /* Write-only sink: loop on partial writes cleanly */
            size_t offset = 0;
            while (offset < framed.size()) {
                if (stop.stop_requested()) return std::unexpected(Error::make(ErrorCode::Cancelled, "Cancelled", "session", "send_command"));
                if (deadline.expired()) {
                    return std::unexpected(Error::make(
                        (!idempotent && offset > 0) ? ErrorCode::DeliveryIndeterminate : ErrorCode::Timeout,
                        "Write-only sink deadline exceeded", "session", "send_command"));
                }
                auto w = sink->write_sink(
                    std::span<const std::byte>(reinterpret_cast<const std::byte*>(framed.data() + offset), framed.size() - offset),
                    deadline, stop);
                if (!w) {
                    if (!idempotent && offset > 0) {
                        return std::unexpected(Error::make(ErrorCode::DeliveryIndeterminate,
                            "Non-idempotent sink write failed mid-transmission: " + w.error().message,
                            "session", "send_command", w.error().os_error, req_id));
                    }
                    return std::unexpected(w.error());
                }
                if (*w == 0) {
                    return std::unexpected(Error::make(
                        (!idempotent && offset > 0) ? ErrorCode::DeliveryIndeterminate : ErrorCode::Timeout,
                        "Zero bytes written to sink", "session", "send_command"));
                }
                offset += *w;
            }
            return CommandResult{};
        }

        auto* stream = device_->as_stream();
        if (!stream) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "Device supports neither stream nor write_only_sink", "session", "send_command"));
        }

        size_t offset = 0;
        while (offset < framed.size()) {
            if (stop.stop_requested()) return std::unexpected(Error::make(ErrorCode::Cancelled, "Cancelled", "session", "send_command"));
            auto w = stream->write(std::span<const std::byte>(reinterpret_cast<const std::byte*>(framed.data() + offset), framed.size() - offset),
                                   deadline, stop);
            if (!w) {
                if (diag_) {
                    diag_->emit(DiagLevel::Error, "session", "send_command",
                                "Write failed (idempotent=" + std::string(idempotent ? "true" : "false") + "): " + w.error().message,
                                static_cast<int32_t>(w.error().code), w.error().os_error, req_id, device_->identity().logical_device_id);
                }
                /* NEVER auto-resend non-idempotent commands; signal indeterminate delivery when bytes were already sent */
                if (!idempotent && offset > 0) {
                    return std::unexpected(Error::make(ErrorCode::DeliveryIndeterminate,
                        "Non-idempotent write failed after partial transmission: " + w.error().message,
                        "session", "send_command", w.error().os_error, req_id));
                }
                return std::unexpected(w.error());
            }
            if (*w == 0) {
                return std::unexpected(Error::make(
                    (!idempotent && offset > 0) ? ErrorCode::DeliveryIndeterminate : ErrorCode::Timeout,
                    "Zero bytes written before deadline", "session", "send_command"));
            }
            offset += *w;
        }

        final_res = collect_reply_locked(command, deadline, stop, cb_lines, raw);
        if (!final_res && !idempotent &&
            (final_res.error().code == ErrorCode::Timeout ||
             final_res.error().code == ErrorCode::Disconnected ||
             final_res.error().code == ErrorCode::Io)) {
            final_res = std::unexpected(Error::make(ErrorCode::DeliveryIndeterminate,
                "Non-idempotent command transmitted but reply outcome indeterminate: " + final_res.error().message,
                "session", "send_command", final_res.error().os_error, req_id));
        }
    }
    /* Dispatch user callbacks strictly AFTER releasing comm_mu_ */
    dispatch_unsolicited_unlocked(cb_lines);
    return final_res;
}

Result<CommandResult> DeviceSession::send_command_with_binary(std::string_view command_header,
                                                              std::span<const std::byte> binary_payload,
                                                              Deadline deadline,
                                                              std::stop_token stop) {
    if (auto v = validate_interpolated_field(command_header); !v) {
        return std::unexpected(v.error());
    }
    if (binary_payload.size() > kMaxBinaryCommandBytes) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Binary command payload exceeds 64 MiB safety limit", "session", "send_binary"));
    }
    std::vector<std::string> cb_lines;
    Result<CommandResult> final_res = std::unexpected(Error::make(ErrorCode::Internal, "Unset", "session", "send_binary"));
    {
        std::unique_lock<std::timed_mutex> lk;
        if (!acquire_comm_lock(deadline, stop, lk)) {
            return std::unexpected(Error::make(
                stop.stop_requested() ? ErrorCode::Cancelled : ErrorCode::Timeout,
                "Failed to acquire session lock", "session", "send_binary"));
        }
        auto* stream = device_->as_stream();
        if (!stream) return std::unexpected(Error::make(ErrorCode::Unsupported, "Binary command requires stream capability", "session", "send_binary"));

        std::string hdr(command_header);
        hdr += line_ending_bytes(cfg_.line_ending);

        std::vector<std::byte> wire(hdr.size() + binary_payload.size());
        std::memcpy(wire.data(), hdr.data(), hdr.size());
        if (!binary_payload.empty()) {
            std::memcpy(wire.data() + hdr.size(), binary_payload.data(), binary_payload.size());
        }

        size_t offset = 0;
        while (offset < wire.size()) {
            auto w = stream->write(std::span<const std::byte>(wire.data() + offset, wire.size() - offset), deadline, stop);
            if (!w) return std::unexpected(w.error());
            if (*w == 0) return std::unexpected(Error::make(ErrorCode::Timeout, "Stalled writing binary payload", "session", "send_binary"));
            offset += *w;
        }
        final_res = collect_reply_locked(command_header, deadline, stop, cb_lines);
    }
    dispatch_unsolicited_unlocked(cb_lines);
    return final_res;
}

Result<BulkDownloadResult> DeviceSession::bulk_download(std::string_view begin_command,
                                                        std::span<const std::byte> payload,
                                                        const BulkDownloadOptions& opts,
                                                        Deadline deadline,
                                                        std::stop_token stop) {
    if (!begin_command.empty()) {
        if (auto v = validate_interpolated_field(begin_command); !v) return std::unexpected(v.error());
    }
    std::vector<std::string> cb_lines;
    BulkDownloadResult res;
    {
        std::unique_lock<std::timed_mutex> lk;
        if (!acquire_comm_lock(deadline, stop, lk)) {
            return std::unexpected(Error::make(
                stop.stop_requested() ? ErrorCode::Cancelled : ErrorCode::Timeout,
                "Failed to acquire session lock for bulk download", "session", "bulk_download"));
        }

        auto* stream = device_->as_stream();
        auto* sink = device_->as_sink();
        if (!stream && !sink) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No stream or sink capability for bulk download", "session", "bulk_download"));
        }

        res.previous_serial = device_->identity().serial_number;
        std::string topo = device_->identity().topology_key;

        auto write_all = [&](std::span<const std::byte> chunk) -> VoidResult {
            size_t off = 0;
            while (off < chunk.size()) {
                if (stop.stop_requested()) return std::unexpected(Error::make(ErrorCode::Cancelled, "Bulk download cancelled", "session", "bulk_download"));
                if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Bulk download deadline exceeded", "session", "bulk_download"));
                Result<size_t> w = stream ? stream->write(chunk.subspan(off), deadline, stop)
                                          : sink->write_sink(chunk.subspan(off), deadline, stop);
                if (!w) return std::unexpected(w.error());
                if (*w == 0) return std::unexpected(Error::make(ErrorCode::Timeout, "Bulk download write stalled", "session", "bulk_download"));
                off += *w;
            }
            return {};
        };

        if (!begin_command.empty()) {
            std::string hdr(begin_command);
            hdr += line_ending_bytes(cfg_.line_ending);
            auto w = write_all(std::span<const std::byte>(reinterpret_cast<const std::byte*>(hdr.data()), hdr.size()));
            if (!w) return std::unexpected(w.error());
        }

        uint32_t chunk_sz = opts.chunk_bytes == 0 ? 1024u : std::clamp(opts.chunk_bytes, 64u, 65536u);
        size_t sent = 0;
        while (sent < payload.size()) {
            size_t n = std::min(static_cast<size_t>(chunk_sz), payload.size() - sent);
            auto w = write_all(payload.subspan(sent, n));
            if (!w) return std::unexpected(w.error());
            sent += n;
            res.bytes_sent = sent;
            res.chunks_sent++;
            if (opts.on_progress) opts.on_progress(sent, payload.size());
            if (opts.pace_ms > 0 && sent < payload.size()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(opts.pace_ms));
            }
        }

        if (stream && !deadline.expired()) {
            (void)collect_reply_locked(begin_command, deadline, stop, cb_lines);
        }

        res.current_serial = device_->identity().serial_number;
        if (opts.expect_reboot && opts.on_reconnect) {
            if (opts.reboot_wait_ms > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(std::min(opts.reboot_wait_ms, deadline.remaining_ms())));
            }
            auto reconnected = opts.on_reconnect(topo, deadline);
            if (reconnected && *reconnected) {
                res.reconnected_after_reboot = true;
                res.current_serial = (*reconnected)->identity().serial_number;
                shared_device_.reset();
                owned_reconnected_ = std::move(*reconnected);
                device_ = owned_reconnected_.get();
                after_reply_.clear();
                if (diag_ && res.current_serial != res.previous_serial) {
                    diag_->emit(DiagLevel::Info, "session", "bulk_download",
                                "Device re-enumerated on topology " + topo + " with new serial " + res.current_serial +
                                " (was " + res.previous_serial + ")");
                }
            }
        }
    }
    dispatch_unsolicited_unlocked(cb_lines);
    return res;
}

Result<CommandResult> DeviceSession::check_liveness(Deadline deadline, std::stop_token stop) {
    std::string cmd = cfg_.liveness_command.empty() ? "@STAT?" : cfg_.liveness_command;
    auto r = send_command(cmd, true, deadline, stop);
    if (!r) return r;
    if (r->termination == ReplyTermination::NoReply || r->reply.empty()) {
        return std::unexpected(Error::make(
            ErrorCode::Timeout,
            "Liveness probe received no reply from device",
            "session", "check_liveness"));
    }
    return r;
}

Result<std::vector<std::string>> DeviceSession::poll_monitor(uint32_t wait_ms, std::stop_token stop) {
    std::vector<std::string> found;
    std::vector<std::string> newly_read;
    {
        std::unique_lock<std::timed_mutex> lk;
        auto dl = Deadline::from_ms(wait_ms == 0 ? 20u : wait_ms);
        if (!acquire_comm_lock(dl, stop, lk)) {
            return std::unexpected(Error::make(
                stop.stop_requested() ? ErrorCode::Cancelled : ErrorCode::Timeout,
                "Failed to acquire session lock for monitor poll", "session", "poll_monitor"));
        }
        /* Drain previously buffered unsolicited lines (no re-lock deadlock) */
        found = take_unsolicited_locked();

        auto* stream = device_->as_stream();
        if (!stream) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "Device does not expose IStream for monitor polling", "session", "poll_monitor"));
        }
        {
            std::array<std::byte, 4096> buf{};
            auto r = stream->read(buf, dl, stop);
            if (r && *r > 0) {
                std::string raw(reinterpret_cast<const char*>(buf.data()), *r);
                bool echo = false;
                /* enqueue_to_monitor=false prevents duplicate delivery */
                (void)normalize_and_filter_lines(raw, "", echo, newly_read, false);
                for (const auto& l : newly_read) found.push_back(l);
            }
        }
    }
    dispatch_unsolicited_unlocked(newly_read);
    return found;
}

} // namespace pl
