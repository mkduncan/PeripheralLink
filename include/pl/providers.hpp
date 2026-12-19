#pragma once

#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "pl/diagnostics.hpp"
#include "pl/extension_abi.h"
#include "pl/reference_printer.hpp"
#include "pl/registry.hpp"
#include "pl/simulator.hpp"

namespace pl {

/*
 * Shared simulation runtime context that built-in V1/V2 simulation endpoints
 * attach to. Native physical/OS endpoints do not depend on this context.
 */
struct SimulationHub {
    std::shared_ptr<SimulationEngine> engine;
    std::shared_ptr<ReferenceLabelPrinter> reference_printer;

    static std::shared_ptr<SimulationHub> create_default(uint64_t seed = 0x504C4B31ULL);
};

/*
 * Built-in provider factory descriptors. Every built-in family is registered
 * exclusively via ProviderRegistry::register_provider(PlProviderDescriptorV1)
 * using the exact same public extension ABI as out-of-tree plugins (Section 9.2).
 */
PlProviderDescriptorV1 make_serial_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub = nullptr);
PlProviderDescriptorV1 make_ethernet_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub = nullptr);
PlProviderDescriptorV1 make_usb_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub = nullptr);
PlProviderDescriptorV1 make_parallel_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub = nullptr);
PlProviderDescriptorV1 make_bluetooth_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub = nullptr);
PlProviderDescriptorV1 make_wifi_provider_descriptor(std::shared_ptr<SimulationHub> sim_hub = nullptr);

/* Diagnose which process/service holds a serial/parallel/USB port (read-only, Section 9.7) */
struct PortOwnershipDiagnosis {
    std::string port_name;
    bool held_by_other_process{false};
    uint32_t owner_pid{0};
    std::string owner_process;
    std::string owner_service;
    std::string diagnostic_detail;

    [[nodiscard]] JsonValue to_json() const;
};

/* Classify Windows WinUSB fidelity strictly from VID/PID, service, and up to 4 ancestor instance IDs.
 * Returns V4 only for 0x1209:0x0004 bound to winusb under ROOT\PERIPHERALLINK_VUSBCONTROLLER\; V0 otherwise. */
FidelityLevel classify_winusb_fidelity(uint16_t vid, uint16_t pid,
                                       std::string_view service,
                                       std::span<const std::string> ancestor_instance_ids) noexcept;

PortOwnershipDiagnosis diagnose_port_ownership(std::string_view port_name, int64_t os_error = 0);

} // namespace pl
