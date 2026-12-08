#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "pl/diagnostics.hpp"
#include "pl/json.hpp"
#include "pl/profile.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/simulator.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string_view input(reinterpret_cast<const char*>(data), size);

    /* 1. Bounded JSON parser & schema validator */
    auto parsed = pl::parse_json(input, pl::JsonLimits{32, 65536, 4096});
    if (parsed) {
        (void)pl::DeviceProfile::from_json(*parsed);
        (void)pl::FaultRule::from_json(*parsed);
        (void)pl::validate_json_schema(*parsed, *parsed, 16);
    }

    /* 2. Sandbox device script evaluator */
    static pl::SimulationEngine eng(1);
    (void)eng.eval_sandbox_script(input, {{"k", "v"}}, 32);

    /* 3. URI parsers across all 6 built-in providers */
    static pl::DiagnosticsBus diag(64);
    static auto hub = pl::SimulationHub::create_default(1);
    static pl::ProviderRegistry* reg = []() {
        auto* r = new pl::ProviderRegistry(diag);
        (void)r->register_provider(pl::make_serial_provider_descriptor(hub));
        (void)r->register_provider(pl::make_ethernet_provider_descriptor(hub));
        (void)r->register_provider(pl::make_usb_provider_descriptor(hub));
        (void)r->register_provider(pl::make_parallel_provider_descriptor(hub));
        (void)r->register_provider(pl::make_bluetooth_provider_descriptor(hub));
        (void)r->register_provider(pl::make_wifi_provider_descriptor(hub));
        return r;
    }();
    (void)reg->parse_uri(input);
    return 0;
}
