#pragma once

/*
 * `pl-cli record --proxy`: stands between a program and its device, passes every
 * byte on unchanged in both directions, and records it.
 */

#include <cstdint>
#include <deque>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "net.hpp"
#include "pl/capabilities.hpp"
#include "pl/recorder.hpp"

namespace pl::cli {

/* What one attempt to read brought. A datagram can be Data and empty. */
struct ReadResult {
    enum State { Data, Nothing, Closed, Failed } state;
    size_t size{0};
};

/* The port that the program opens in place of the device's own. */
class ProgramPort {
public:
    virtual ~ProgramPort() = default;
    virtual ReadResult read(std::span<uint8_t> buf, int wait_ms) = 0;
    /* Returns how much could be written at once, or -1 if the program is gone. */
    virtual int write(std::span<const uint8_t> data) = 0;
    /* False as long as nothing tells where to send the device's data. */
    [[nodiscard]] virtual bool reachable() const { return true; }
    /* Nothing more will come. Gives the program a moment to read what it has been sent. */
    virtual void finish() {}
};

class TcpProgramPort final : public ProgramPort {
public:
    explicit TcpProgramPort(Socket s) : s_(std::move(s)) { set_option(s_, IPPROTO_TCP, TCP_NODELAY, int{1}); }

    ReadResult read(std::span<uint8_t> buf, int wait_ms) override {
        if (poll_socket(s_, false, wait_ms) != Ready::Yes) return {ReadResult::Nothing};
        const auto n = ::recv(s_, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
        if (n > 0) return {ReadResult::Data, static_cast<size_t>(n)};
        return {n < 0 && try_again(socket_error()) ? ReadResult::Nothing : ReadResult::Closed};
    }

    int write(std::span<const uint8_t> data) override {
#ifdef MSG_NOSIGNAL
        const auto n = ::send(s_, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), MSG_NOSIGNAL);
#else
        const auto n = ::send(s_, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), 0);
#endif
        if (n >= 0) return static_cast<int>(n);
        return try_again(socket_error()) ? 0 : -1;
    }

    void finish() override {
        finish_sending(s_);
        uint8_t ignored[256];
        const auto until = Clock::now() + std::chrono::seconds(1);
        while (receive_some(s_, ignored, sizeof(ignored), until) > 0) {}
    }

private:
    Socket s_;
};

/* The program is the first sender. Datagrams from others are counted, not passed on. */
class UdpProgramPort final : public ProgramPort {
public:
    explicit UdpProgramPort(Socket s) : s_(std::move(s)) {}

    ReadResult read(std::span<uint8_t> buf, int wait_ms) override {
        if (poll_socket(s_, false, wait_ms) != Ready::Yes) return {ReadResult::Nothing};
        sockaddr_in src{};
        socklen_t src_len = sizeof(src);
        const auto n = ::recvfrom(s_, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                                  reinterpret_cast<sockaddr*>(&src), &src_len);
        if (n < 0) {
            const int error = socket_error();
            return {try_again(error) || other_side_gone(error) ? ReadResult::Nothing : ReadResult::Failed};
        }
        if (!has_peer_) {
            peer_ = src;
            has_peer_ = true;
        } else if (src.sin_addr.s_addr != peer_.sin_addr.s_addr || src.sin_port != peer_.sin_port) {
            ++ignored_other_sender_;
            return {ReadResult::Nothing};
        }
        return {ReadResult::Data, static_cast<size_t>(n)};
    }

    int write(std::span<const uint8_t> data) override {
        const auto n = ::sendto(s_, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), 0,
                                reinterpret_cast<const sockaddr*>(&peer_), sizeof(peer_));
        // A datagram that cannot be sent is lost, as on any network.
        return n < 0 && !try_again(socket_error()) && !other_side_gone(socket_error()) ? -1 : static_cast<int>(data.size());
    }

    [[nodiscard]] bool reachable() const override { return has_peer_; }
    [[nodiscard]] uint64_t ignored_other_sender() const noexcept { return ignored_other_sender_; }

private:
    Socket s_;
    sockaddr_in peer_{};
    bool has_peer_{false};
    uint64_t ignored_other_sender_{0};
};

#ifndef _WIN32
class PtyProgramPort final : public ProgramPort {
public:
    explicit PtyProgramPort(Socket master) : master_(std::move(master)) {}

    ReadResult read(std::span<uint8_t> buf, int wait_ms) override {
        struct pollfd pfd{master_, POLLIN, 0};
        if (::poll(&pfd, 1, wait_ms) <= 0) return {ReadResult::Nothing};
        if (pfd.revents & POLLIN) {
            const ssize_t n = ::read(master_, buf.data(), buf.size());
            if (n > 0) {
                program_here_ = true;
                return {ReadResult::Data, static_cast<size_t>(n)};
            }
            if (n < 0 && try_again(errno)) return {ReadResult::Nothing};
        }
        if (program_here_) return {ReadResult::Closed};
        // On Linux the port looks closed until the program opens it.
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        return {ReadResult::Nothing};
    }

    int write(std::span<const uint8_t> data) override {
        const ssize_t n = ::write(master_, data.data(), data.size());
        if (n >= 0) return static_cast<int>(n);
        return try_again(errno) ? 0 : -1;
    }

    void finish() override {
        std::vector<uint8_t> ignored(256);
        const auto until = Clock::now() + std::chrono::seconds(1);
        while (Clock::now() < until && read(ignored, 100).state != ReadResult::Closed) {}
    }

private:
    Socket master_;
    bool program_here_{false};
};
#endif

/* The device, opened through its provider. */
class DevicePort {
public:
    DevicePort(IDevice& device, uint32_t timeout_ms)
        : stream_(device.as_stream()), datagram_(stream_ ? nullptr : device.as_datagram()), timeout_ms_(timeout_ms) {
        const std::string& kind = device.identity().transport_kind;
        // Only the TCP provider promises that a write that timed out has written nothing, so that it can be repeated.
        // Other writes get the whole time, and on a slow line that is not much data.
        can_repeat_write_ = kind == "ethernet";
        largest_write_ = kind == "serial" ? 256u : 4096u;
    }

    [[nodiscard]] bool usable() const noexcept { return stream_ || datagram_; }
    [[nodiscard]] bool keeps_datagrams() const noexcept { return datagram_ != nullptr; }
    /* Why the last call failed. hung_up() means that the device closed the connection. */
    [[nodiscard]] const std::string& error() const noexcept { return error_; }
    [[nodiscard]] bool hung_up() const noexcept { return hung_up_; }

    ReadResult read(std::span<uint8_t> buf, uint32_t wait_ms) {
        const auto bytes = std::as_writable_bytes(buf);
        Error error;
        if (stream_) {
            const auto r = stream_->read(bytes, Deadline::from_ms(wait_ms));
            if (r) return {*r > 0 ? ReadResult::Data : ReadResult::Nothing, *r};
            error = r.error();
        } else {
            const auto r = datagram_->recv_from(bytes, Deadline::from_ms(wait_ms));
            if (r) return {ReadResult::Data, r->first};
            error = r.error();
        }
        if (error.code == ErrorCode::Timeout) return {ReadResult::Nothing};
        if (error.code == ErrorCode::Disconnected) return {ReadResult::Closed};
        error_ = error.message;
        return {ReadResult::Failed};
    }

    /* Returns how much was written, 0 if the device takes nothing now, or -1 after an error. */
    int write(std::span<const uint8_t> data) {
        const auto bytes = std::as_bytes(data);
        const auto r = stream_ ? stream_->write(bytes.first(std::min(bytes.size(), largest_write_)),
                                                Deadline::from_ms(can_repeat_write_ ? 20u : timeout_ms_))
                               : datagram_->send_to(bytes, "", Deadline::from_ms(timeout_ms_));
        if (r) return static_cast<int>(*r);
        if (stream_ && can_repeat_write_ && r.error().code == ErrorCode::Timeout) return 0;
        hung_up_ = r.error().code == ErrorCode::Disconnected;
        error_ = r.error().message;
        return -1;
    }

private:
    IStream* stream_;
    IDatagram* datagram_;
    uint32_t timeout_ms_;
    bool can_repeat_write_{false};
    size_t largest_write_{0};
    std::string error_;
    bool hung_up_{false};
};

/* Writes the traffic down in the order in which it came. A recording of a stream has one entry for each turn. */
class ProxyLog {
public:
    // The recording is kept in memory until the end. This also bounds its many small entries.
    static constexpr size_t kMaxBytes = 64u * 1024u * 1024u;
    static constexpr size_t kEntryCost = 256u;

    ProxyLog(TrafficRecorder& recorder, std::string device_id, std::string uri, bool keep_datagrams)
        : recorder_(recorder), device_id_(std::move(device_id)), uri_(std::move(uri)), keep_datagrams_(keep_datagrams) {}

    void add(RecordDirection dir, std::span<const uint8_t> data) {
        if (!open_ || keep_datagrams_ || dir != dir_) {
            finish_turn();
            open_ = true;
            dir_ = dir;
            began_ns_ = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            if (dir == RecordDirection::Tx) ++requests_;
            cost_ += kEntryCost;
        }
        turn_.insert(turn_.end(), data.begin(), data.end());
        cost_ += data.size();
        (dir == RecordDirection::Tx ? tx_bytes_ : rx_bytes_) += data.size();
    }

    void finish_turn() {
        if (!std::exchange(open_, false)) return;
        recorder_.record("cli-rec-" + std::to_string(requests_), device_id_, uri_, dir_,
                         dir_ == RecordDirection::Tx ? "tx" : "rx", turn_, began_ns_);
        turn_.clear();
    }

    [[nodiscard]] bool full() const noexcept { return cost_ >= kMaxBytes; }
    [[nodiscard]] size_t requests() const noexcept { return requests_; }
    [[nodiscard]] size_t tx_bytes() const noexcept { return tx_bytes_; }
    [[nodiscard]] size_t rx_bytes() const noexcept { return rx_bytes_; }

private:
    TrafficRecorder& recorder_;
    std::string device_id_;
    std::string uri_;
    bool keep_datagrams_;
    bool open_{false};
    RecordDirection dir_{RecordDirection::Tx};
    int64_t began_ns_{0};
    std::vector<uint8_t> turn_;
    size_t cost_{0};
    size_t requests_{0};
    size_t tx_bytes_{0};
    size_t rx_bytes_{0};
};

/* Why a session ended. An error message means that the recording holds less than the program and the device had to say. */
struct ProxyEnd {
    std::string_view by;
    std::string error;
};

/*
 * Passes traffic between the program and the device until one of them closes.
 *
 * One thread serves both sides, because a provider lets no write in while a read waits. It waits at the side that is
 * expected to speak next: at the device after a request, otherwise at the program. So a question and its answer pass
 * without delay, and neither side can block the other for more than a few milliseconds.
 */
inline ProxyEnd run_proxy(ProgramPort& program, DevicePort& device, ProxyLog& log, uint32_t timeout_ms, uint32_t idle_timeout_ms) {
    constexpr uint32_t kWaitMs = 5;
    constexpr size_t kMaxQueued = 256u * 1024u;
    constexpr std::chrono::seconds kLastWords{1};
    constexpr std::chrono::milliseconds kLookAtDevice{50};

    struct Queue {
        std::deque<std::vector<uint8_t>> parts; // a part is a datagram, or a piece of a stream
        size_t bytes{0};

        void push(std::span<const uint8_t> data) {
            parts.emplace_back(data.begin(), data.end());
            bytes += data.size();
        }
        void sent(size_t n) {
            bytes -= n;
            if (auto& front = parts.front(); n == front.size()) parts.pop_front();
            else front.erase(front.begin(), front.begin() + static_cast<ptrdiff_t>(n));
        }
    };
    Queue to_device;
    Queue to_program;
    std::vector<uint8_t> buf(65536u);
    enum class Next { Program, DeviceReply, DeviceMore } next = Next::Program;
    bool program_open = true;
    bool device_open = true;
    bool last_was_device = false;
    auto last_traffic = Clock::now();
    auto last_moved = last_traffic;
    auto looked_at_device = last_traffic;

    while (!stop_requested()) {
        const auto pass_began = Clock::now();
        bool moved = false;
        bool device_busy = false;

        if (!to_device.parts.empty()) {
            const int n = device.write(to_device.parts.front());
            if (n < 0 && !device.hung_up()) return {"device", "The device did not take the program's data: " + device.error()};
            device_busy = n == 0 && !to_device.parts.front().empty();
            if (n < 0) {
                device_open = false;
                to_device = {};
            } else if (!device_busy) {
                to_device.sent(static_cast<size_t>(n));
                moved = true;
            }
        }
        if (!to_program.parts.empty()) {
            const int n = program.write(to_program.parts.front());
            if (n < 0) return {"program", ""};
            if (n > 0 || to_program.parts.front().empty()) {
                to_program.sent(static_cast<size_t>(n));
                moved = true;
            }
        }

        const bool all_sent = to_device.parts.empty() && to_program.parts.empty();
        if (all_sent) {
            const auto quiet = Clock::now() - last_traffic;
            if (!device_open) return {"device", ""};
            if (!program_open && quiet >= kLastWords) return {"program", ""};
            if (idle_timeout_ms > 0 && quiet >= std::chrono::milliseconds(idle_timeout_ms)) return {"idle", ""};
        } else if (const uint32_t limit = program_open && device_open ? idle_timeout_ms : timeout_ms;
                   limit > 0 && Clock::now() - last_moved >= std::chrono::milliseconds(limit)) {
            // Data is left over for a side that has stopped reading. It may never read again.
            return {!program_open ? "program" : !device_open ? "device" : "idle",
                    to_device.parts.empty() ? "The program stopped reading the device's data" : "The device stopped reading the program's data"};
        }
        if (log.full()) return {"full", "The recording is full (" + std::to_string(ProxyLog::kMaxBytes / (1024u * 1024u)) + " MiB)"};

        if (program_open && device_open && to_device.bytes < kMaxQueued) {
            const bool wait = all_sent && next == Next::Program;
            const ReadResult r = program.read(buf, wait ? static_cast<int>(kWaitMs) : 0);
            if (r.state == ReadResult::Data) {
                log.add(RecordDirection::Tx, std::span(buf).first(r.size));
                to_device.push(std::span(buf).first(r.size));
                next = Next::DeviceReply;
                last_was_device = false;
                last_traffic = Clock::now();
                moved = true;
            } else if (r.state == ReadResult::Closed) {
                program_open = false;
                last_traffic = Clock::now();
            } else if (r.state == ReadResult::Failed) {
                return {"program", "Reading from the program failed (" + socket_error_text() + ")"};
            }
        }

        // An empty look at the device costs up to 16 ms on Windows, so a program that sends much is not held up by one.
        const bool look = to_device.parts.empty() ? next != Next::Program || !moved
                                                  : device_busy || Clock::now() - looked_at_device >= kLookAtDevice;
        if (device_open && look && program.reachable() && to_program.bytes < kMaxQueued) {
            const ReadResult r = device.read(buf, next != Next::Program && all_sent ? kWaitMs : 1u);
            looked_at_device = Clock::now();
            if (r.state == ReadResult::Data) {
                log.add(RecordDirection::Rx, std::span(buf).first(r.size));
                to_program.push(std::span(buf).first(r.size));
                // Two in a row, or a full buffer: more is on its way.
                next = last_was_device || r.size == buf.size() ? Next::DeviceMore : Next::Program;
                last_was_device = true;
                last_traffic = Clock::now();
                moved = true;
            } else if (r.state == ReadResult::Closed) {
                device_open = false;
                to_device = {};
            } else if (r.state == ReadResult::Failed) {
                return {"device", "Reading from the device failed: " + device.error()};
            } else if (next == Next::DeviceMore) {
                next = Next::Program;
            }
        }
        if (moved) last_moved = Clock::now();
        // Simulated devices answer at once that they have nothing.
        if (!moved && Clock::now() - pass_began < std::chrono::milliseconds(1)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    return {"ctrl_c", ""};
}

} // namespace pl::cli
