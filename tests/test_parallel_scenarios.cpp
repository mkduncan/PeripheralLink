#include <cstring>
#include <iostream>
#include <string>

#include "pl/conformance_kit.hpp"
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/scenario_runner.hpp"

namespace {

int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #c "\n"; ++g_fail; } } while (0)

void test_parallel_forward_channel_and_stuck_busy() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(707);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_parallel_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_serial_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_ethernet_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_bluetooth_provider_descriptor(hub)).has_value());
    CHECK(reg.register_provider(pl::make_wifi_provider_descriptor(hub)).has_value());

    auto par = reg.create_from_uri("sim-parallel:LPT1");
    CHECK(par && (*par)->open(pl::Deadline::from_ms(500)).has_value());

    /* Parallel forward channel is strictly a write-only sink (as_stream() == nullptr!) */
    CHECK((*par)->as_stream() == nullptr);
    auto* sink = (*par)->as_sink();
    CHECK(sink != nullptr);

    /* Write forward job -> verified via shared state on another link (Section 3.3) */
    const char* job = "@SET media.darkness=21\r\n@PRINT 3\r\n";
    auto w = sink->write_sink(std::span<const std::byte>(reinterpret_cast<const std::byte*>(job), std::strlen(job)), pl::Deadline::from_ms(500));
    CHECK(w.has_value() && *w == std::strlen(job));
    CHECK(hub->reference_printer->get_variable("media.darkness") == "21");
    CHECK(hub->reference_printer->labels_printed() == 3);

    /* IEEE 1284 device ID and status lines via management query */
    auto* mgmt = (*par)->as_management();
    CHECK(mgmt != nullptr);
    auto id1284 = mgmt->query("ieee1284_id", pl::JsonValue::object(), pl::Deadline::from_ms(500));
    CHECK(id1284.has_value() && id1284->find("ieee1284_id")->as_string().find("PL-REF-LP1") != std::string::npos);

    /* Stuck BUSY trait: writes and flushes MUST fail bounded with Busy and NEVER hang (Section 3.3 & 7.3) */
    auto traits = hub->reference_printer->traits();
    traits.parallel_stuck_busy = true;
    hub->reference_printer->set_traits(traits);

    auto busy_w = sink->write_sink(std::span<const std::byte>(reinterpret_cast<const std::byte*>(job), 6), pl::Deadline::from_ms(200));
    CHECK(!busy_w.has_value() && busy_w.error().code == pl::ErrorCode::Busy);
    auto busy_d = sink->drain_sink(pl::Deadline::from_ms(200));
    CHECK(!busy_d.has_value() && busy_d.error().code == pl::ErrorCode::Busy);

    auto st = mgmt->query("status_lines", pl::JsonValue::object(), pl::Deadline::from_ms(200));
    CHECK(st.has_value() && st->find("busy")->as_bool());

    traits.parallel_stuck_busy = false;
    hub->reference_printer->set_traits(traits);
    (void)(*par)->close();

    /* Provider Conformance Kit on parallel */
    auto rep = pl::run_provider_conformance(reg, "parallel", "sim-parallel:LPT1", "parallel:", false);
    CHECK(rep.all_passed());

    /* Full Multi-Interface Scenario Runner across ALL 10 interfaces -> ZERO skipped, ALL PASS! */
    auto scen = pl::run_multi_interface_scenario(reg, hub, "all_interfaces_end_to_end");
    CHECK(scen.failed == 0 && scen.skipped == 0 && scen.passed == 10);
}

} // namespace

int main() {
    test_parallel_forward_channel_and_stuck_busy();
    if (g_fail > 0) {
        std::cerr << "Parallel & scenario runner tests FAILED (" << g_fail << ")\n";
        return 1;
    }
    std::cout << "Parallel & 10-interface simulated scenario runner tests PASSED (0 skipped, 10/10 simulated interfaces passed).\n";
    return 0;
}
