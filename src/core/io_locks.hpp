#pragma once

/*
 * The locks of an open device. Each direction has its own, so that a read which waits for data holds up no write, and a
 * write which waits for room holds up no read. What both directions touch is under `state`, which nobody holds while
 * waiting. Always taken in the order rx, tx, state.
 *
 * Opening and closing take all of them with IoLocks::All. A wait in progress looks at interrupted() every kIoSliceMs and
 * gives up, so closing a device never takes as long as a read that waits for nothing.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <thread>

#if !defined(_WIN32)
#include <poll.h>
#endif

namespace pl {

inline constexpr int kIoSliceMs = 25;

class IoLocks {
public:
    std::mutex rx;
    std::mutex tx;
    std::mutex state;

    [[nodiscard]] bool interrupted() const noexcept { return closing_.load() > 0; }

    class All {
    public:
        explicit All(IoLocks& locks) : locks_(locks) {
            ++locks_.closing_;
            locks_.rx.lock();
            locks_.tx.lock();
            locks_.state.lock();
            --locks_.closing_;
        }
        ~All() {
            locks_.state.unlock();
            locks_.tx.unlock();
            locks_.rx.unlock();
        }
        All(const All&) = delete;
        All& operator=(const All&) = delete;

    private:
        IoLocks& locks_;
    };

private:
    std::atomic<int> closing_{0};
};

/* The time of one call, waited for in slices. */
class IoWait {
public:
    explicit IoWait(uint32_t deadline_ms) : until_(std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms)) {}
    [[nodiscard]] bool over() const { return std::chrono::steady_clock::now() >= until_; }
    /* At most kIoSliceMs, and 0 only when the time is over. */
    [[nodiscard]] int slice_ms() const {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(until_ - std::chrono::steady_clock::now()).count();
        return static_cast<int>(std::clamp<int64_t>(left, 0, kIoSliceMs));
    }
    /* To save energy, macOS lets sleep_for end up to 75 ms late, but not poll. */
    void sleep() const {
#if defined(_WIN32)
        std::this_thread::sleep_for(std::chrono::milliseconds(slice_ms()));
#else
        (void)::poll(nullptr, 0, slice_ms());
#endif
    }

private:
    std::chrono::steady_clock::time_point until_;
};

} // namespace pl
