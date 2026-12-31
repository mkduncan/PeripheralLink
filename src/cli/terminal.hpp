#pragma once

/*
 * `pl-cli terminal`: what the user types goes to the device, and what the device says is shown at once.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/recorder.hpp"

namespace pl::cli {

struct TerminalOptions {
    bool hex{false};
    bool time{false};
    bool echo{false};
    std::string enter{"\r\n"}; // what the Enter key sends
    uint32_t timeout_ms{2000};
};

/*
 * What went to the device and what came back, in the order in which it happened. The recording is made of it when the
 * session is over, because looking for credentials in a long reply would hold up the next key.
 */
class SessionLog {
public:
    static constexpr size_t kMaxBytes = 64u * 1024u * 1024u;

    void add(RecordDirection dir, std::span<const uint8_t> data);
    /*
     * The device has not taken the last `size` bytes that were added for it. They are added before they are written,
     * because its reply can come before the write returns.
     */
    void take_back(size_t size);
    /* Hands over one entry for each turn. That of a request has the time at which its last key was typed. */
    void write_to(TrafficRecorder& recorder, const std::string& device_id, const std::string& uri);
    /* The bytes that came or went after the log was full. */
    [[nodiscard]] size_t left_out() const {
        std::lock_guard lk(mu_);
        return left_out_;
    }

private:
    static constexpr size_t kTurnCost = 256u;
    struct Turn {
        RecordDirection dir;
        int64_t at_ns;
        std::vector<uint8_t> bytes;
    };
    mutable std::mutex mu_;
    std::vector<Turn> turns_;
    size_t cost_{0};
    size_t left_out_{0};
    bool tx_left_out_{false};  // whether the last bytes for the device were
    size_t tx_size_{0};        // how many they were
    int64_t tx_at_before_{0};  // the time of their turn before they were added
};

struct TerminalEnd {
    std::string_view by; // "user", "input", "output", "device" or "ctrl_c"
    std::string error;   // not empty if the session broke off, or if not all that was typed has reached the device
    size_t sent{0};
    size_t received{0};
    bool hangs{false}; // a thread waits for something that may never come: the process has to be ended with _Exit
};

/* The device has to be open and to take a stream. `ready` is called when the console has its new settings. */
[[nodiscard]] TerminalEnd run_terminal(IDevice& device, const TerminalOptions& options, SessionLog* log, const std::function<void()>& ready);

#ifdef _WIN32
/*
 * A console keeps its settings when the program that changed them is killed. So `terminal` starts itself a second time
 * with these arguments, to wait for its own end and put them back. Returns -1 if the arguments are not for that.
 */
[[nodiscard]] int run_console_keeper(int argc, char** argv);
#endif

} // namespace pl::cli
