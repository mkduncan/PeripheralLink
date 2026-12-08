#pragma once

#include <string>
#include <vector>

#include "pl/json.hpp"
#include "pl/registry.hpp"

namespace pl {

/*
 * Reusable Provider Conformance Kit.
 * Parameterized strictly by a provider's declared capabilities and config schema;
 * executed identically against every built-in provider AND the out-of-tree plugin.
 */

struct ConformanceCheckResult {
    std::string check_name;
    bool passed{false};
    bool skipped{false};
    std::string detail;
    [[nodiscard]] JsonValue to_json() const;
};

struct ConformanceSuiteReport {
    std::string provider_id;
    std::string transport_kind;
    size_t passed_count{0};
    size_t failed_count{0};
    size_t skipped_count{0};
    std::vector<ConformanceCheckResult> checks;

    [[nodiscard]] bool all_passed() const noexcept { return failed_count == 0; }
    [[nodiscard]] JsonValue to_json() const;
};

ConformanceSuiteReport run_provider_conformance(ProviderRegistry& registry,
                                                std::string_view transport_kind,
                                                std::string_view valid_test_uri,
                                                std::string_view invalid_test_uri = {},
                                                bool expect_echo_or_reply = true);

} // namespace pl
