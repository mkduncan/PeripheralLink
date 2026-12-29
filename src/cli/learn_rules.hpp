#pragma once
#include "pl/recorder.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

/* What a part of a message is in the first recording, and what else it is in one of the others. */
struct SeenValues {
    std::vector<uint8_t> first;
    std::vector<uint8_t> other;
};

struct LearnedRule {
    size_t exchange{0}; // from 1
    bool request{false};
    uint64_t entry{0};
    pl::FieldRule rule; // places count in the entry
    SeenValues seen;
};

struct Unexplained {
    size_t exchange{0};
    bool request{false};
    size_t offset{0}; // in all that the first recording holds of the request or the reply
    std::string why;
    SeenValues seen;
};

struct LearnedRules {
    std::vector<LearnedRule> rules;
    std::vector<Unexplained> left;
};

/*
 * Compares recordings of the same conversation, at least two, and gives the first one the rules under which the others
 * are equal to it. A message whose pieces would divide a field or the range of a checksum becomes one entry.
 */
pl::Result<LearnedRules> learn_rules(std::vector<pl::VerifiedSession>& recordings);
