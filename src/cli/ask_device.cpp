#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ask_device.hpp"

#include "pl/diagnostics.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iterator>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <cerrno>
  #include <fcntl.h>
  #include <sys/file.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace pl::cli {

namespace {

constexpr uint32_t kLookMs = 5;
constexpr std::chrono::milliseconds kPause{300};
constexpr std::chrono::milliseconds kQuiet{1000};
constexpr size_t kLongestReply = 16u * 1024u * 1024u;
constexpr size_t kMostUnanswered = 64;

int64_t system_now_ns() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/*
 * Held while the recording is read, compared, and replaced, so that programs that add to it take turns. Where the file
 * system has no locks, they do not.
 */
class RecordingLock {
public:
    explicit RecordingLock(const std::string& path) {
#ifdef _WIN32
        // The recording itself could not be replaced while it is open. The system deletes this file when it is closed, also
        // when the program is killed.
        std::error_code ec;
        std::filesystem::path name = std::filesystem::weakly_canonical(path, ec);
        name += L".lock";
        int denied = 0;
        while (!ec && denied < 200) {
            file_ = CreateFileW(name.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            const DWORD why = file_ == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            if (why != ERROR_SHARING_VIOLATION && why != ERROR_ACCESS_DENIED) return;
            // Access is denied for a moment, too, while the system deletes the file.
            if (why == ERROR_ACCESS_DENIED) ++denied;
            Sleep(10);
        }
#else
        while (true) {
            file_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (file_ < 0) return;
            int locked = 0;
            do {
                locked = ::flock(file_, LOCK_EX);
            } while (locked != 0 && errno == EINTR);
            struct stat mine {};
            struct stat now {};
            if (locked != 0 || ::fstat(file_, &mine) != 0) return;
            if (::stat(path.c_str(), &now) == 0 && mine.st_dev == now.st_dev && mine.st_ino == now.st_ino) return;
            ::close(file_); // it was replaced meanwhile
        }
#endif
    }
    ~RecordingLock() {
#ifdef _WIN32
        if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
#else
        if (file_ >= 0) ::close(file_);
#endif
    }
    RecordingLock(const RecordingLock&) = delete;
    RecordingLock& operator=(const RecordingLock&) = delete;

private:
#ifdef _WIN32
    HANDLE file_{INVALID_HANDLE_VALUE};
#else
    int file_{-1};
#endif
};

} // namespace

void AskedDevice::close() {
    port_.reset();
    if (device_) (void)device_->close();
    device_.reset();
}

void AskedDevice::drop_unasked(uint32_t first_ms, uint32_t quiet_ms) {
    // A device that never stops talking is asked all the same.
    auto until = Clock::now() + std::chrono::milliseconds(first_ms);
    const auto last = until + kQuiet;
    while (port_ && !stop_requested()) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(std::min(until, last) - Clock::now()).count();
        const ReadResult r = port_->read(buf_, static_cast<uint32_t>(std::clamp<int64_t>(left, 1, kLookMs)));
        if (r.state == ReadResult::Closed || r.state == ReadResult::Failed) {
            why_ = r.state == ReadResult::Closed ? "the device closed the connection" : port_->error();
            close();
        } else if (r.state == ReadResult::Data && r.size > 0) {
            until = Clock::now() + std::chrono::milliseconds(quiet_ms);
        }
        if (Clock::now() >= std::min(until, last)) return;
    }
}

bool AskedDevice::reach() {
    if (port_) drop_unasked(0, 1); // the device may have closed the connection meanwhile
    if (port_) return true;
    why_.clear();
    auto device = registry_.create_from_uri(target_.uri);
    if (!device) {
        why_ = device.error().message;
        return false;
    }
    device_ = std::move(*device);
    if (auto opened = device_->open(Deadline::from_ms(target_.timeout_ms)); !opened) {
        why_ = opened.error().message;
        device_.reset();
        return false;
    }
    port_.emplace(*device_, target_.timeout_ms);
    if (!port_->usable() || port_->keeps_datagrams() != target_.datagrams) {
        why_ = target_.datagrams ? "the device does not take datagrams" : "the device does not take a stream of bytes";
        close();
        return false;
    }
    drop_unasked(target_.greets ? target_.timeout_ms : 0u, static_cast<uint32_t>(kPause.count()));
    return port_.has_value();
}

bool AskedDevice::write(std::span<const uint8_t> request) {
    const auto timeout = std::chrono::milliseconds(target_.timeout_ms);
    auto until = Clock::now() + timeout;
    while (true) {
        const int n = port_->write(request);
        if (n < 0) {
            why_ = "the device did not take the request: " + port_->error();
            return false;
        }
        request = request.subspan(static_cast<size_t>(n));
        if (request.empty()) return true;
        if (n > 0) until = Clock::now() + timeout;
        if (stop_requested() || Clock::now() >= until) {
            why_ = "the device did not take the request for " + std::to_string(target_.timeout_ms) + " ms";
            return false;
        }
        if (n == 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

AskedDevice::Outcome AskedDevice::ask(std::span<const uint8_t> request, const Asker& asker) {
    why_.clear();
    if (!std::exchange(question_open_, false)) {
        parts_.clear();
        forgot_requests_ = false;
        if (!reach()) return Outcome::NotReached;
    }
    parts_.push_back({RecordDirection::Tx, {request.begin(), request.end()}, system_now_ns()});
    if (!write(request)) {
        close();
        return Outcome::NotReached;
    }

    const std::chrono::milliseconds timeout{target_.timeout_ms};
    const auto silent = [&](std::string why) {
        why_ = std::move(why);
        return Outcome::Silent;
    };
    const auto unfinished = [&](std::string why) {
        why_ = std::move(why);
        close(); // the rest of the reply must not become the next one
        return Outcome::Unfinished;
    };
    bool answered = false;
    bool listens = true;
    bool interrupted = false;
    size_t size = 0;
    auto quiet_since = Clock::now();
    std::optional<Clock::time_point> waits_since;
    std::optional<Clock::time_point> stopped_since;
    while (true) {
        const auto began = Clock::now();
        const ReadResult r = port_->read(buf_, kLookMs);
        if (r.state == ReadResult::Data && (r.size > 0 || target_.datagrams)) {
            size += r.size;
            if (size > kLongestReply) return unfinished("the reply is longer than " + std::to_string(kLongestReply / (1024u * 1024u)) + " MiB");
            const std::span<const uint8_t> piece = std::span(buf_).first(r.size);
            if (target_.datagrams || !answered) parts_.push_back({RecordDirection::Rx, {}, system_now_ns()});
            parts_.back().bytes.insert(parts_.back().bytes.end(), piece.begin(), piece.end());
            parts_.back().pieces.add(piece.size(), PieceTimes::now_us());
            answered = true;
            listens = listens && asker.give(piece);
            quiet_since = Clock::now();
        } else if (r.state == ReadResult::Closed) {
            close();
            return answered ? Outcome::Answered : silent("the device closed the connection");
        } else if (r.state == ReadResult::Failed && !(stop_requested() && !std::exchange(interrupted, true))) {
            // Ctrl+C interrupts a provider's wait once, which it reports as a failure.
            const std::string error = "reading from the device failed: " + port_->error();
            if (answered) return unfinished(error);
            close();
            return silent(error);
        }

        const Waits waits = listens ? asker.waits() : Waits::ForServer;
        const auto now = Clock::now();
        const auto quiet = now - quiet_since;
        if (waits != Waits::Nobody && !waits_since) waits_since = now;
        if (stop_requested() && !stopped_since) stopped_since = now;
        if (!answered) {
            if (stopped_since) return silent("stopped before the device had answered");
            if (quiet >= timeout) return silent("the device gave no answer within " + std::to_string(target_.timeout_ms) + " ms");
            if (waits == Waits::ForDevice && quiet >= kPause) {
                question_open_ = true;
                size_t asked = 0;
                for (const Part& part : parts_) asked += part.bytes.size();
                if (parts_.size() > kMostUnanswered || asked > kLongestReply) forgot_requests_ = true;
                if (forgot_requests_) parts_.clear();
                return silent("the device had not answered yet when the next request for it came");
            }
            if (waits == Waits::ForServer && quiet >= kQuiet) {
                return silent("the device gave no answer within " + std::to_string(kQuiet.count()) + " ms, and something else waited");
            }
        } else {
            if (quiet >= (waits_since || stopped_since ? kPause : kQuiet)) return Outcome::Answered;
            if ((waits_since && now - *waits_since >= std::max(timeout, kQuiet)) || (stopped_since && now - *stopped_since >= kQuiet)) {
                return unfinished("the device was still sending");
            }
        }
        // Simulated devices answer at once that they have nothing.
        if (r.state != ReadResult::Data && now - began < std::chrono::milliseconds(1)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

std::vector<RecordedEntry> AskedDevice::entries(size_t requests_before, bool keep_credentials) const {
    TrafficRecorder recorder(parts_.size() + 1u);
    recorder.set_redact_credentials(!keep_credentials);
    size_t request = requests_before;
    for (const Part& part : parts_) {
        const bool asks = part.direction == RecordDirection::Tx;
        if (asks) ++request;
        recorder.record("cli-rec-" + std::to_string(request), target_.id, target_.uri, part.direction, asks ? "tx" : "rx", part.bytes, part.at_ns, part.pieces.pieces());
    }
    auto entries = recorder.filter();
    if (!keep_credentials && !entries.empty() && asked_with_credentials()) entries.front().redacted = true;
    return entries;
}

bool AskedDevice::asked_with_credentials() const {
    // A program that pauses within a credential sends it in two requests, and neither of them looks like one.
    std::string asked;
    for (const Part& part : parts_) {
        if (part.direction != RecordDirection::Tx) continue;
        if (target_.datagrams) asked.clear();
        asked.append(part.bytes.begin(), part.bytes.end());
        if (target_.datagrams && DiagnosticsBus::redact_sensitive(asked) != asked) return true;
    }
    return DiagnosticsBus::redact_sensitive(asked) != asked;
}

std::optional<size_t> end_of_line(std::span<const uint8_t> data) {
    const auto ends_line = [](uint8_t b) { return b == '\r' || b == '\n'; };
    const auto is_text = [&](uint8_t b) { return (b >= 0x20 && b != 0x7F) || b == '\t' || ends_line(b); };
    const auto end = std::ranges::find_if(data, ends_line);
    const auto next = std::find_if_not(end, data.end(), ends_line);
    if (end == data.end() || !std::all_of(data.begin(), next, is_text)) return std::nullopt;
    // After a CR at the very end an LF can follow.
    if (next == data.end() && data.back() == '\r') return std::nullopt;
    return static_cast<size_t>(next - data.begin());
}

std::optional<size_t> add_to_recording(const std::string& path, VerifiedSession& session, std::vector<RecordedEntry> added, bool datagrams,
                                       std::string& error) {
    const RecordingLock lock(path);
    const auto on_disk = TrafficRecorder::import_verified_jsonl(path);
    if (!on_disk || on_disk->entries_sha256 != session.entries_sha256) {
        error = on_disk ? "another program has changed it meanwhile" : on_disk.error().message;
        return std::nullopt;
    }
    VerifiedSession longer = session;
    auto at = longer.entries.end();
    while (!datagrams && at != longer.entries.begin() && std::prev(at)->direction == RecordDirection::Tx) --at;
    const auto after = static_cast<size_t>(longer.entries.end() - at);
    uint64_t seq = after > 0 ? at->seq : longer.entries.empty() ? 1u : longer.entries.back().seq + 1u;
    for (auto entry = longer.entries.insert(at, std::make_move_iterator(added.begin()), std::make_move_iterator(added.end()));
         entry != longer.entries.end(); ++entry) {
        entry->seq = seq++;
    }
    std::string entries_sha256;
    std::string payload_sha256;
    if (auto written = TrafficRecorder::write_verified_jsonl(path, longer, &entries_sha256, &payload_sha256); !written) {
        error = written.error().message;
        return std::nullopt;
    }
    longer.entries_sha256 = std::move(entries_sha256);
    longer.payload_sha256 = std::move(payload_sha256);
    session = std::move(longer);
    return after;
}

} // namespace pl::cli
