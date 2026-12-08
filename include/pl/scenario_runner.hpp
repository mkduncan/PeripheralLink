#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "pl/error.hpp"
#include "pl/json.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"

namespace pl {

/*
 * Multi-Interface Scenario Runner.
 * Executes one verification scenario across every interface of the target device
 * (no hardware or operator needed in virtual mode; same scenario runs against
 * physical hardware when supplied) and reports pass/fail/skipped + fidelity level.
 */

enum class InterfaceOutcome : uint8_t {
    Pass    = 0,
    Fail    = 1,
    Skipped = 2
};

struct InterfaceScenarioResult {
    std::string interface_name;
    std::string uri_or_endpoint;
    FidelityLevel fidelity{FidelityLevel::V1};
    InterfaceOutcome outcome{InterfaceOutcome::Skipped};
    uint32_t duration_ms{0};
    std::string detail;

    [[nodiscard]] JsonValue to_json() const;
};

struct MultiInterfaceScenarioReport {
    std::string scenario_name;
    uint64_t seed{0};
    size_t passed{0};
    size_t failed{0};
    size_t skipped{0};
    std::vector<InterfaceScenarioResult> results;

    [[nodiscard]] bool all_non_skipped_passed() const noexcept { return failed == 0; }
    [[nodiscard]] JsonValue to_json() const;
};

MultiInterfaceScenarioReport run_multi_interface_scenario(ProviderRegistry& registry,
                                                          std::shared_ptr<SimulationHub> sim_hub,
                                                          std::string_view scenario_name = "reference_printer_cross_interface");

} // namespace pl
