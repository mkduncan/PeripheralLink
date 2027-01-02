#pragma once

/*
 * `pl-cli record --proxy`: stands between a program and its device, passes every
 * byte on unchanged in both directions, and records it.
 */

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "net.hpp"
#include "pl/capabilities.hpp"
#include "pl/recorder.hpp"
#include "pl/recording_limits.hpp"
#include "piece_times.hpp"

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
    /* Returns how much could be written at once, or -1 if the program takes nothing more. */
    virtual int write(std::span<const uint8_t> data) = 0;
    /* Why it takes nothing more, if it has not simply left. */
    [[nodiscard]] virtual std::string write_error() const { return {}; }
    /* False as long as the program is not there. What the device says meanwhile waits in the system's buffers. */
    [[nodiscard]] virtual bool reachable() const { return true; }
    /* After Closed: what has come is all that the program has sent, so the device has to be told that nothing more comes. */
    [[nodiscard]] virtual bool has_sent_all() const { return true; }
    /* Nothing more will come. Gives the program time to read what it has been sent. Returns how much it still sent meanwhile. */
    virtual size_t finish(std::chrono::milliseconds /*limit*/) { return 0; }
};

class TcpProgramPort final : public ProgramPort {
public:
    explicit TcpProgramPort(Socket s) : s_(std::move(s)) { set_option(s_, IPPROTO_TCP, TCP_NODELAY, int{1}); }

    ReadResult read(std::span<uint8_t> buf, int wait_ms) override {
        if (poll_socket(s_, false, wait_ms) != Ready::Yes) return {ReadResult::Nothing};
        const auto n = ::recv(s_, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
        if (n > 0) return {ReadResult::Data, static_cast<size_t>(n)};
        if (n < 0 && try_again(socket_error())) return {ReadResult::Nothing};
        reset_ = reset_ || n < 0;
        return {ReadResult::Closed};
    }

    int write(std::span<const uint8_t> data) override {
#ifdef MSG_NOSIGNAL
        const auto n = ::send(s_, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), MSG_NOSIGNAL);
#else
        const auto n = ::send(s_, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), 0);
#endif
        if (n >= 0) return static_cast<int>(n);
        if (try_again(socket_error())) return 0;
        reset_ = true;
        return -1;
    }

    /* The program closed its port without reading all. The system may then drop what the program sent last. */
    [[nodiscard]] bool was_reset() const noexcept { return reset_; }

    [[nodiscard]] bool has_sent_all() const override { return !reset_; }

    size_t finish(std::chrono::milliseconds limit) override {
        finish_sending(s_);
        std::vector<uint8_t> ignored(65536u);
        size_t still_sent = 0;
        const auto until = Clock::now() + limit;
        for (int n; (n = receive_some(s_, ignored.data(), ignored.size(), until)) > 0;) still_sent += static_cast<size_t>(n);
        return still_sent;
    }

private:
    Socket s_;
    bool reset_{false};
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
        // A datagram that finds no room or no program is lost, as on any network.
        if (n >= 0 || try_again(socket_error()) || other_side_gone(socket_error())) return static_cast<int>(data.size());
        write_error_ = "A datagram of " + std::to_string(data.size()) + " bytes could not be sent to the program (" + socket_error_text() + ")";
        return -1;
    }

    [[nodiscard]] std::string write_error() const override { return write_error_; }

    [[nodiscard]] bool reachable() const override { return has_peer_; }
    [[nodiscard]] uint64_t ignored_other_sender() const noexcept { return ignored_other_sender_; }

private:
    Socket s_;
    sockaddr_in peer_{};
    bool has_peer_{false};
    uint64_t ignored_other_sender_{0};
    std::string write_error_;
};

#ifndef _WIN32
class PtyProgramPort final : public ProgramPort {
public:
    PtyProgramPort(Socket master, std::string port_path) : master_(std::move(master)), raw_port_(std::move(port_path)) {}

    ReadResult read(std::span<uint8_t> buf, int wait_ms) override {
        struct pollfd pfd{master_, POLLIN, 0};
        const int r = ::poll(&pfd, 1, wait_ms);
        const RawPort::State port = raw_port_.look(master_);
        // Without a program the port looks closed. Once it does not, the program is there, even if it only listens.
        if (r == 0) program_here_ = port != RawPort::State::NeverOpened;
        if (r <= 0) return {ReadResult::Nothing};
        if (pfd.revents & POLLIN) {
            const ssize_t n = ::read(master_, buf.data(), buf.size());
            if (n > 0) {
                program_here_ = had_traffic_ = true;
                return {ReadResult::Data, static_cast<size_t>(n)};
            }
            if (n < 0 && try_again(errno)) return {ReadResult::Nothing};
        }
        program_here_ = false;
        if (had_traffic_) return {ReadResult::Closed};
        // Nobody yet, or a tool that opened the port only to set it up.
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        return {ReadResult::Nothing};
    }

    int write(std::span<const uint8_t> data) override {
        if (had_traffic_ && !program_here_) return -1; // the system would keep it for whoever opens the port next
        if (raw_port_.look(master_) != RawPort::State::Raw) return 0;
        const ssize_t n = ::write(master_, data.data(), data.size());
        if (n > 0) had_traffic_ = true;
        if (n >= 0) return static_cast<int>(n);
        return try_again(errno) ? 0 : -1;
    }

    [[nodiscard]] bool reachable() const override { return program_here_ || had_traffic_; }

    size_t finish(std::chrono::milliseconds limit) override {
        std::vector<uint8_t> ignored(256);
        size_t still_sent = 0;
        const bool stopped = stop_requested(); // only a Ctrl+C from here on cuts this short
        const auto until = Clock::now() + limit;
        while (Clock::now() < until && (stopped || !stop_requested())) {
            const ReadResult r = read(ignored, 100);
            if (r.state == ReadResult::Closed) break;
            still_sent += r.size;
        }
        return still_sent;
    }

private:
    Socket master_;
    RawPort raw_port_;
    bool program_here_{false};
    bool had_traffic_{false};
};
#endif

/* Writes to a stream in a thread of its own, so that the caller can read while a write waits. */
class WriterBesideReads {
public:
    explicit WriterBesideReads(IStream& stream) : stream_(stream), thread_([this] { run(); }) {}
    WriterBesideReads(const WriterBesideReads&) = delete;
    WriterBesideReads& operator=(const WriterBesideReads&) = delete;
    /* Gives up what it is writing. */
    ~WriterBesideReads() {
        stop_.request_stop();
        {
            std::lock_guard lk(mu_);
            over_ = true;
        }
        changed_.notify_all();
        thread_.join();
    }

    /* Returns nothing if the write is not done after `wait`. It goes on, and the next call, with the same data, asks for it again. */
    std::optional<Result<size_t>> write(std::span<const std::byte> data, uint32_t timeout_ms, std::chrono::milliseconds wait) {
        std::unique_lock lk(mu_);
        if (!busy_) {
            data_.assign(data.begin(), data.end());
            timeout_ms_ = timeout_ms;
            busy_ = true;
            changed_.notify_all();
        }
        if (!changed_.wait_for(lk, wait, [&] { return result_.has_value(); })) return std::nullopt;
        busy_ = false;
        return std::exchange(result_, std::nullopt);
    }

private:
    void run() {
        std::unique_lock lk(mu_);
        while (true) {
            changed_.wait(lk, [&] { return over_ || (busy_ && !result_); });
            if (over_) return;
            lk.unlock();
            auto result = stream_.write(data_, Deadline::from_ms(timeout_ms_), stop_.get_token());
            lk.lock();
            result_ = std::move(result);
            changed_.notify_all();
        }
    }

    IStream& stream_;
    std::stop_source stop_;
    std::mutex mu_;
    std::condition_variable changed_;
    std::vector<std::byte> data_;
    uint32_t timeout_ms_{0};
    bool busy_{false}; // the caller has not got the result yet
    std::optional<Result<size_t>> result_;
    bool over_{false};
    std::thread thread_; // the last one: it uses all the others
};

/* The device, opened through its provider. */
class DevicePort {
public:
    /* patient: a write to a serial port returns after a moment too, for a caller that goes on trying as long as the user likes. */
    DevicePort(IDevice& device, uint32_t timeout_ms, bool patient = false)
        : stream_(device.as_stream()), datagram_(stream_ ? nullptr : device.as_datagram()), management_(device.as_management()),
          timeout_ms_(timeout_ms) {
        const std::string& kind = device.identity().transport_kind;
        // Only the TCP provider promises that a write that timed out has written nothing, so that it can be repeated.
        // Other writes get the whole time, and on a slow line that is not much data.
        can_repeat_write_ = kind == "ethernet";
#ifndef _WIN32
        if (patient && kind == "serial") can_repeat_write_ = true; // on Windows it depends on the driver of the port
#else
        (void)patient;
#endif
        largest_write_ = kind == "serial" ? 256u : 4096u;
    }

    [[nodiscard]] bool usable() const noexcept { return stream_ || datagram_; }
    [[nodiscard]] bool keeps_datagrams() const noexcept { return datagram_ != nullptr; }
    /* Why the last call failed. hung_up() means that the device closed the connection. */
    [[nodiscard]] const std::string& error() const noexcept { return error_; }
    [[nodiscard]] bool hung_up() const noexcept { return hung_up_; }
    /* A stream takes no more than this from one call of write(). */
    [[nodiscard]] size_t largest_write() const noexcept { return largest_write_; }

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

    /*
     * From now on write() returns 0 after a few milliseconds, whatever the provider does: a device that answers may take
     * nothing more until its answers are read. Until the write is done, the caller has to repeat it with the same data.
     */
    void write_beside_reads() {
        if (stream_ && !can_repeat_write_) writer_.emplace(*stream_);
    }
    /* Gives up a write that is not done. */
    void stop_writing() { writer_.reset(); }

    /* Returns how much was written, 0 if the device takes nothing now, or -1 after an error. */
    int write(std::span<const uint8_t> data) {
        constexpr std::chrono::milliseconds kMoment{5};
        const auto bytes = std::as_bytes(data);
        Result<size_t> r = size_t{0};
        if (writer_) {
            auto done = writer_->write(bytes.first(std::min(bytes.size(), largest_write_)), timeout_ms_, kMoment);
            if (!done) return 0;
            r = std::move(*done);
        } else if (stream_) {
            r = stream_->write(bytes.first(std::min(bytes.size(), largest_write_)), Deadline::from_ms(can_repeat_write_ ? 20u : timeout_ms_));
        } else {
            r = datagram_->send_to(bytes, "", Deadline::from_ms(timeout_ms_));
        }
        if (r) return static_cast<int>(*r);
        if (stream_ && can_repeat_write_ && r.error().code == ErrorCode::Timeout) return 0;
        hung_up_ = r.error().code == ErrorCode::Disconnected;
        error_ = r.error().message;
        // On a very slow line, 256 bytes can take longer than that.
        if (r.error().code == ErrorCode::Timeout) error_ += " (--timeout " + std::to_string(timeout_ms_) + ")";
        return -1;
    }

    /* Tells the device that nothing more comes, as a program does that finishes sending. Not every provider can. */
    void finish_sending() {
        if (management_) (void)management_->query("finish_sending", JsonValue::object(), Deadline::from_ms(timeout_ms_));
    }

private:
    IStream* stream_;
    IDatagram* datagram_;
    IManagement* management_;
    uint32_t timeout_ms_;
    bool can_repeat_write_{false};
    size_t largest_write_{0};
    std::string error_;
    bool hung_up_{false};
    std::optional<WriterBesideReads> writer_;
};

/* Writes the traffic down in the order in which it came. A recording of a stream has one entry for each turn. */
class ProxyLog {
public:
    ProxyLog(TrafficRecorder& recorder, std::string device_id, std::string uri, bool keep_datagrams)
        : recorder_(recorder), device_id_(std::move(device_id)), uri_(std::move(uri)), keep_datagrams_(keep_datagrams) {}

    /*
     * A reply has the time of its first byte, and a request that of its last one: between them is what the device took. Where
     * the device pauses within a reply is in its pieces.
     */
    void add(RecordDirection dir, std::span<const uint8_t> data) {
        const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        if (!open_ || keep_datagrams_ || dir != dir_) {
            finish_turn();
            open_ = true;
            dir_ = dir;
            at_ns_ = now_ns;
            if (dir == RecordDirection::Tx) ++requests_;
            cost_ += kRecordingMessageCost;
        }
        if (dir == RecordDirection::Tx) at_ns_ = now_ns;
        else pieces_.add(data.size(), PieceTimes::now_us());
        turn_.insert(turn_.end(), data.begin(), data.end());
        cost_ += data.size();
        (dir == RecordDirection::Tx ? tx_bytes_ : rx_bytes_) += data.size();
    }

    void finish_turn() {
        if (!std::exchange(open_, false)) return;
        recorder_.record("cli-rec-" + std::to_string(requests_), device_id_, uri_, dir_,
                         dir_ == RecordDirection::Tx ? "tx" : "rx", turn_, at_ns_, pieces_.pieces());
        turn_ = {}; // a long one must not stay in memory beside its copy
        pieces_ = {};
    }

    [[nodiscard]] bool full() const noexcept { return cost_ >= kMaxRecordingBytes; }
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
    int64_t at_ns_{0};
    std::vector<uint8_t> turn_;
    PieceTimes pieces_; // of a reply
    size_t cost_{0};
    size_t requests_{0};
    size_t tx_bytes_{0};
    size_t rx_bytes_{0};
};

/* Why a session ended. With an error message, not all that the recording holds has reached the other side. */
struct ProxyEnd {
    std::string_view by;
    std::string error;
    bool device_still_sends{false}; // it did not fall silent after one side had left
    bool program_has_all{true};     // what the device said has been passed on to the program
    bool device_open{true};
};

/*
 * Passes traffic between the program and the device until one of them closes.
 *
 * One thread serves both sides. It waits at the side that is expected to speak next: at the device after a request,
 * otherwise at the program. So a question and its answer pass without delay, and neither side can block the other for more
 * than a few milliseconds. Only a write that cannot be given up and repeated has a thread of its own.
 *
 * A side that takes nothing more may still have sent something before it left. That is read to its end and passed on.
 * A program that has only finished sending still listens. The device is told so when it has all that was sent before.
 *
 * As long as a side takes data, a full queue holds the other one back: it must not believe that a slow side has it all. A
 * side that has taken nothing for --timeout may never do so again, and only reading on tells that the other one has left.
 */
inline ProxyEnd run_proxy(ProgramPort& program, DevicePort& device, ProxyLog& log, uint32_t timeout_ms, uint32_t idle_timeout_ms) {
    constexpr uint32_t kWaitMs = 5;
    constexpr size_t kMaxQueued = 256u * 1024u;
    constexpr size_t kMostThatWaits = 16u * 1024u * 1024u; // more than the system's buffers hold by default
    constexpr std::chrono::milliseconds kLastWords{1000};
    constexpr std::chrono::milliseconds kLookAtDevice{50};
    const std::chrono::milliseconds timeout{timeout_ms};
    const std::chrono::milliseconds idle_timeout{idle_timeout_ms};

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
    std::vector<uint8_t> buf(kMaxRecordingPiece);
    enum class Next { Program, DeviceReply, DeviceMore } next = Next::Program;
    bool program_open = true; // more may come from it
    bool program_listens = true;
    bool device_open = true;
    bool device_listens = true;
    bool device_must_be_told = false; // that the program has finished sending
    std::string_view left_first;
    bool last_was_device = false;
    bool moved = false;
    bool enough = false; // one side has left, and what the device says is no longer waited for
    bool device_still_sends = false;
    auto last_moved = Clock::now();
    auto rest_since = last_moved; // when a side left, or when the device last took data or had none to take
    auto device_spoke = last_moved;
    auto program_took = last_moved; // when the program last took data or had none to take
    auto looked_at_device = last_moved;
    const auto something_moved = [&]() {
        moved = true;
        last_moved = Clock::now();
    };
    const auto left = [&](std::string_view side) {
        if (left_first.empty()) left_first = side;
    };
    /* What the program has sent is in the recording. If the device did not get all of it, the session was no success. */
    const auto end = [&](std::string_view by, std::string error = {}) -> ProxyEnd {
        if (error.empty() && !to_device.parts.empty()) {
            error = "The last " + std::to_string(to_device.bytes) + " bytes or more that the program sent did not reach the device";
        }
        device.stop_writing();
        return {by, std::move(error), device_still_sends, to_program.parts.empty(), device_open};
    };
    const auto not_read = [&](std::chrono::milliseconds limit, const char* option) {
        return (to_program.parts.empty() ? "The device did not read the program's data for " : "The program did not read the device's data for ") +
               std::to_string(limit.count()) + " ms (" + option + ")";
    };
    /*
     * While the program holds the device back, what the device says waits in the system's buffers. It has come all the same.
     * Reading makes room for more, so a device that goes on talking is not listened to for longer than that.
     */
    const auto record_what_waits = [&]() {
        const auto until = Clock::now() + kLastWords;
        for (size_t left = kMostThatWaits; to_program.bytes >= kMaxQueued && device_open && left > 0 && !log.full() && Clock::now() < until;) {
            const ReadResult r = device.read(std::span(buf).first(std::min(left, buf.size())), static_cast<uint32_t>(kLookAtDevice.count()));
            if (r.state != ReadResult::Data) break;
            log.add(RecordDirection::Rx, std::span(buf).first(r.size));
            left -= r.size;
        }
    };

    device.write_beside_reads();
    while (!stop_requested()) {
        const auto pass_began = Clock::now();
        moved = false;
        bool device_busy = false;

        if (device_listens && !to_device.parts.empty()) {
            const int n = device.write(to_device.parts.front());
            if (n < 0 && stop_requested()) break; // Ctrl+C interrupts a provider's wait, which it reports as a failure
            if (n < 0 && !device.hung_up()) return end("device", "The device did not take the program's data: " + device.error());
            device_busy = n == 0 && !to_device.parts.front().empty();
            if (n < 0) {
                left("device");
                device_listens = false;
                something_moved();
                rest_since = last_moved;
            } else if (!device_busy) {
                to_device.sent(static_cast<size_t>(n));
                something_moved();
                rest_since = last_moved;
            }
        }
        if (device_must_be_told && device_listens && to_device.parts.empty()) {
            device_must_be_told = false;
            device.finish_sending();
        }
        if (!to_program.parts.empty()) {
            const int n = program.write(to_program.parts.front());
            if (n < 0) {
                if (std::string error = program.write_error(); !error.empty()) return end("program", std::move(error));
                left("program");
                program_listens = false;
                to_program = {};
                something_moved();
                rest_since = last_moved;
            } else if (n > 0 || to_program.parts.front().empty()) {
                to_program.sent(static_cast<size_t>(n));
                something_moved();
                program_took = last_moved;
            }
        }

        const auto now = Clock::now();
        const bool both_here = program_open && program_listens && device_open && device_listens;
        const bool device_has_all = !device_listens || to_device.parts.empty();
        const auto quiet = now - last_moved;
        const auto waited = now - rest_since;
        if (!enough && device_has_all && (!program_open || !device_listens)) {
            // The answer to the last request can come late, and pause: it is over when the device has been silent for the
            // whole time. A device that talks by itself never is, so once that time has passed its next word is the last.
            const auto limit = std::max(timeout, kLastWords);
            device_still_sends = device_spoke - rest_since >= limit;
            enough = device_still_sends || quiet >= (log.requests() == 0 ? kLastWords : limit);
        }
        const bool all_sent = device_has_all && to_program.parts.empty();
        if (all_sent) {
            if (!device_open || enough) return end(left_first);
            if (idle_timeout_ms > 0 && quiet >= idle_timeout) return end("idle");
        } else if (both_here) {
            // Something is left over for a side that is there and does not read. It may never read again.
            if (idle_timeout_ms > 0 && quiet >= idle_timeout) {
                record_what_waits();
                return end("idle", not_read(idle_timeout, "--idle-timeout-ms"));
            }
        } else if ((device_has_all ? quiet : waited) >= timeout) {
            return end(left_first, not_read(timeout, "--timeout"));
        }
        if (log.full()) return end("full", "The recording is full (" + std::to_string(kMaxRecordingBytes / (1024u * 1024u)) + " MiB)");

        const bool has_room = to_device.bytes < kMaxQueued;
        if (program_open && device_listens && (has_room || waited >= timeout)) {
            const bool wait = all_sent && next == Next::Program;
            const ReadResult r = program.read(buf, wait ? static_cast<int>(kWaitMs) : 0);
            if (r.state == ReadResult::Data) {
                if (to_device.parts.empty()) rest_since = Clock::now();
                log.add(RecordDirection::Tx, std::span(buf).first(r.size));
                to_device.push(std::span(buf).first(r.size));
                next = Next::DeviceReply;
                last_was_device = false;
                if (has_room) something_moved();
                else moved = true; // for --idle-timeout-ms the session stands still
            } else if (r.state == ReadResult::Closed) {
                left("program");
                program_open = false;
                device_must_be_told = program.has_sent_all();
                something_moved();
                rest_since = last_moved;
            } else if (r.state == ReadResult::Failed) {
                return end("program", "Reading from the program failed (" + socket_error_text() + ")");
            }
        }

        // An empty look at the device costs up to 16 ms on Windows, so a program that sends much is not held up by one.
        const bool look = !device_listens || (to_device.parts.empty() ? next != Next::Program || !moved
                                                                      : device_busy || Clock::now() - looked_at_device >= kLookAtDevice);
        const bool program_has_room = to_program.bytes < kMaxQueued;
        if (device_open && !enough && look && program.reachable() && (program_has_room || Clock::now() - program_took >= timeout)) {
            const ReadResult r = device.read(buf, next != Next::Program && all_sent ? kWaitMs : 1u);
            looked_at_device = Clock::now();
            if (r.state == ReadResult::Data) {
                device_spoke = Clock::now();
                if (to_program.parts.empty()) program_took = device_spoke;
                log.add(RecordDirection::Rx, std::span(buf).first(r.size));
                if (program_listens) to_program.push(std::span(buf).first(r.size));
                // Two in a row, or a full buffer: more is on its way.
                next = last_was_device || r.size == buf.size() ? Next::DeviceMore : Next::Program;
                last_was_device = true;
                if (program_has_room) something_moved();
                else moved = true;
            } else if (r.state == ReadResult::Closed) {
                left("device");
                device_open = device_listens = false;
                something_moved();
            } else if (r.state == ReadResult::Failed) {
                if (stop_requested()) break;
                return end("device", "Reading from the device failed: " + device.error());
            } else if (next == Next::DeviceMore) {
                next = Next::Program;
            }
        }
        // Simulated devices answer at once that they have nothing.
        if (!moved && Clock::now() - pass_began < std::chrono::milliseconds(1)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    record_what_waits();
    return end("ctrl_c");
}

} // namespace pl::cli
