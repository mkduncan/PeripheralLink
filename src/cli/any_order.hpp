#pragma once
#include "exchanges.hpp"
#include "pl/recorder.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

/*
 * The requests of a recording for `serve --any-order`: each one once, with all that the device answered it. How they are
 * told apart is in docs/specs/simulation-and-faults.md.
 */

struct RecordedMessage {
    std::vector<uint8_t> bytes;
    std::vector<pl::FieldRule> rules;
    std::vector<RecordedPiece> pieces{}; // of a reply
};

/* One exchange of the recording. */
struct RecordedAnswer {
    size_t exchange{0}; // its number, from 1
    std::vector<size_t> before; // the other requests that were sent ahead of this one without a reply in between
    RecordedMessage request;
    std::vector<RecordedMessage> replies; // one for each datagram; a stream has one at most
    std::vector<RecordedMessage> unasked; // what the device sent later, and nobody had asked for
};

class RequestBook {
public:
    struct Request {
        std::vector<RecordedAnswer> answers; // in the order of the recording
        [[nodiscard]] const RecordedMessage& message() const { return answers.front().request; }
    };

    /* Two exchanges that the same message fits, and nothing tells which of them is meant. */
    using Ambiguous = std::pair<const RecordedAnswer*, const RecordedAnswer*>;

    RequestBook(const std::vector<RecordedExchange>& exchanges, bool datagrams);

    /* The recording has these exchanges now, the first with this number, and those behind them count higher. Returns their requests. */
    std::vector<size_t> add(std::span<const RecordedExchange> added, size_t number);

    [[nodiscard]] const std::vector<Request>& requests() const { return requests_; }
    /* What the device sends as soon as a client is there. */
    [[nodiscard]] const std::vector<RecordedMessage>& greeting() const { return greeting_; }
    [[nodiscard]] std::optional<Ambiguous> ambiguous() const;
    /* How many requests without a reply stand before a recorded answer at most. */
    [[nodiscard]] size_t longest_before() const { return longest_before_; }

    enum class Found {
        Whole,       // a request, and no other begins with it
        WholeOrMore, // a request that can also be the beginning of a longer one
        Part,        // the beginning of a request
        Unknown
    };
    struct Match {
        Found found{Found::Unknown};
        size_t request{0};         // if Part or Unknown: the most similar one
        size_t length{0};          // of the request, in the data
        pl::RuleCompareResult why; // if Part or Unknown: what is missing or different
    };
    /* What a stream begins with, or what a datagram is. */
    [[nodiscard]] Match find(std::span<const uint8_t> data) const;

private:
    std::vector<size_t> take(const RecordedExchange& ex, size_t number, std::vector<size_t>& before);

    bool datagrams_;
    std::vector<RecordedMessage> greeting_;
    std::vector<Request> requests_;
    size_t longest_before_{0};
    std::map<std::string, size_t, std::less<>> known_; // what is the same in all that fits a request
};

/* What one client has asked, and what it has been told. */
class ClientMemory {
public:
    explicit ClientMemory(const RequestBook& book);

    /*
     * The client sends this request. Its answers come one after another, and then the last one again. Those that were
     * recorded after the same other requests without a reply go first: the end of a longer request can be in several of
     * them. To send one again because no reply came is no other request.
     */
    const RecordedAnswer& ask(size_t request);
    /* It has the answer that ask() gave, or needs none. True if it is also to get what came unasked after it: that happens
     * once. */
    bool told();

    [[nodiscard]] bool has_asked(size_t request) const { return request < asked_.size() && asked_[request]; }

private:
    const RequestBook& book_;
    std::vector<bool> asked_;
    std::vector<std::vector<bool>> told_; // for each answer of each request
    std::vector<size_t> before_;          // what it has sent since the last reply, as far as an answer can depend on it
    size_t request_{0};
    size_t answer_{0};
};
