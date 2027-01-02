#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/recorder.hpp"
#include "pl/registry.hpp"
#include "proxy.hpp"

/*
 * `pl-cli serve --any-order --ask <device>`: what the recording does not know is asked of the device, and added to the
 * recording. When a request and a reply have ended is in docs/specs/simulation-and-faults.md.
 */

namespace pl::cli {

/* Who needs the device or the server while a reply is waited for. */
enum class Waits {
    Nobody,
    ForDevice, // the same program has sent another request that goes to the device
    ForServer  // something else has come, or the program has left
};

/* The program that asks. */
struct Asker {
    std::function<bool(std::span<const uint8_t>)> give; // a piece of the reply, or a datagram. False if it takes no more
    std::function<Waits()> waits;
};

class AskedDevice {
public:
    struct Target {
        std::string id; // as the recording names it
        std::string uri;
        bool datagrams{false};
        bool greets{false}; // it says something as soon as it is connected, and the recording has that
        uint32_t timeout_ms{0};
    };

    AskedDevice(ProviderRegistry& registry, Target target) : registry_(registry), target_(std::move(target)) {}
    ~AskedDevice() { close(); }
    AskedDevice(const AskedDevice&) = delete;
    AskedDevice& operator=(const AskedDevice&) = delete;

    enum class Outcome {
        Answered,
        Silent,     // no reply. The next request may still get one for both
        Unfinished, // the reply did not end
        NotReached
    };
    /* Opens the device if it is not open. The program has the reply when this returns. */
    [[nodiscard]] Outcome ask(std::span<const uint8_t> request, const Asker& asker);
    /* Why the last request was not answered. */
    [[nodiscard]] const std::string& why() const noexcept { return why_; }
    /* The last reply and what was asked for it. `requests_before` counts those of the recording. */
    [[nodiscard]] std::vector<RecordedEntry> entries(size_t requests_before, bool keep_credentials) const;
    /* Whether what was asked since the reply before, one request after another, holds credentials. */
    [[nodiscard]] bool asked_with_credentials() const;
    /* Whether so many requests before the last reply had none that they are not all in entries(). */
    [[nodiscard]] bool forgot_requests() const noexcept { return forgot_requests_; }

private:
    struct Part {
        RecordDirection direction;
        std::vector<uint8_t> bytes;
        int64_t at_ns;
        PieceTimes pieces{}; // of a reply
    };

    [[nodiscard]] bool reach();
    [[nodiscard]] bool write(std::span<const uint8_t> request);
    /* Reads what it says without being asked: once something has come, until it is quiet for `quiet_ms`. */
    void drop_unasked(uint32_t first_ms, uint32_t quiet_ms);
    void close();

    ProviderRegistry& registry_;
    Target target_;
    DevicePtr device_;
    std::optional<DevicePort> port_;
    std::vector<uint8_t> buf_ = std::vector<uint8_t>(65536u);
    std::vector<Part> parts_;
    bool question_open_{false};
    bool forgot_requests_{false};
    std::string why_;
};

/*
 * Where the first request ends in what has come over a stream: behind its line, if it is text. Nothing if only a pause of
 * the program can tell.
 */
[[nodiscard]] std::optional<size_t> end_of_line(std::span<const uint8_t> data);

/*
 * Adds the entries of an exchange to the recording, in `session` and in the file. Over a stream they go before requests at
 * the end that had no reply, because what follows such a request belongs to it. Returns how many entries come after them, or
 * nothing if that failed: then both are as they were.
 */
[[nodiscard]] std::optional<size_t> add_to_recording(const std::string& path, VerifiedSession& session, std::vector<RecordedEntry> added,
                                                     bool datagrams, std::string& error);

} // namespace pl::cli
