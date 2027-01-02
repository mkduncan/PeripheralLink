#pragma once
#include "pl/recorder.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/* A request and all that the device sent before the next one. */
struct RecordedExchange {
    struct SourceSlice {
        uint64_t seq{0};
        size_t offset{0}; // offset in the concatenated exchange buffer
        size_t length{0}; // byte length contributed by that entry
        int64_t timestamp_ns{0};
        std::vector<pl::MessagePiece> pieces{};

        /* When its last piece came. */
        [[nodiscard]] int64_t ended_ns() const;
    };
    std::vector<uint8_t> request; // empty if the device spoke first
    std::vector<pl::FieldRule> request_rules;
    std::vector<SourceSlice> request_slices;
    std::vector<std::vector<uint8_t>> replies; // one for each datagram; a stream has one at most
    std::vector<std::vector<pl::FieldRule>> reply_rules;
    std::vector<std::vector<SourceSlice>> reply_slices;
    uint64_t last_seq{0}; // of its last entry
    bool several_requests{false}; // over a stream: the request has several entries, or several lines
};

/* A piece of a message: where it begins, and how long after what was recorded before it it came. */
struct RecordedPiece {
    size_t at{0};
    std::chrono::nanoseconds after{0};
};
/* The pieces of each reply. The first one counts from the end of the request, if there is one. */
std::vector<std::vector<RecordedPiece>> reply_pieces(const RecordedExchange& ex);

bool is_udp_target_uri(std::string_view uri);

/* Over a stream, pieces that follow each other in the same direction belong together. */
bool group_exchanges(const std::vector<pl::RecordedEntry>& entries, bool datagrams, std::vector<RecordedExchange>& out, std::string& error);

/* The exchanges in which two recordings may differ, side by side. */
struct ExchangeAlignment {
    static constexpr size_t kAbsent = static_cast<size_t>(-1);
    std::vector<std::pair<size_t, size_t>> pairs; // kAbsent for one that the other recording lacks
    bool by_position{false};                      // too much differs to tell what belongs together
};
ExchangeAlignment align_exchanges(const std::vector<RecordedExchange>& old_ex, const std::vector<RecordedExchange>& new_ex);
