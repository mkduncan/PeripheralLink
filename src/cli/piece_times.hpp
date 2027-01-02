#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include "pl/recorder.hpp"
#include "pl/recording_limits.hpp"

namespace pl::cli {

/*
 * When the pieces of a reply came. What comes within 10 ms is one piece: how the system cuts a reply says nothing about the
 * device. If there are too many of them, the shortest pauses are left out.
 */
class PieceTimes {
public:
    /* Any clock will do, as long as it is the same one each time. */
    void add(size_t bytes, int64_t at_us) {
        if (bytes == 0) return;
        if (pieces_.empty()) began_us_ = at_us;
        const int64_t last_us = pieces_.empty() ? 0 : pieces_.back().after_us;
        const int64_t after_us = std::max(at_us - began_us_, last_us);
        if (!pieces_.empty() && after_us - last_us < apart_us_) pieces_.back().bytes += bytes;
        else pieces_.push_back({bytes, after_us});
        while (pieces_.size() > kMaxMessagePieces) join_closer_than(apart_us_ *= 2);
    }
    void add(const PieceTimes& later) {
        for (const MessagePiece& piece : later.pieces_) add(piece.bytes, later.began_us_ + piece.after_us);
    }

    /* Nothing if all of it came at once. */
    [[nodiscard]] std::vector<MessagePiece> pieces() const { return pieces_.size() > 1 ? pieces_ : std::vector<MessagePiece>{}; }

    [[nodiscard]] static int64_t now_us() {
        return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

private:
    void join_closer_than(int64_t apart_us) {
        size_t kept = 1;
        for (size_t i = 1; i < pieces_.size(); ++i) {
            if (pieces_[i].after_us - pieces_[kept - 1u].after_us < apart_us) pieces_[kept - 1u].bytes += pieces_[i].bytes;
            else pieces_[kept++] = pieces_[i];
        }
        pieces_.resize(kept);
    }

    std::vector<MessagePiece> pieces_;
    int64_t began_us_{0};
    int64_t apart_us_{10'000};
};

} // namespace pl::cli
