#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/diagnostics.hpp"
#include "pl/error.hpp"
#include "pl/extension_abi.h"
#include "pl/json.hpp"

namespace pl {

struct ProviderInfo {
    std::string provider_id;
    std::string transport_kind;
    std::string display_name;
    std::string version;
    std::vector<std::string> uri_schemes;
    std::vector<std::string> capabilities;
    JsonValue config_schema;
    uint32_t supported_fidelity_mask{0};
    bool dynamic_plugin{false};
    std::string plugin_path;

    [[nodiscard]] JsonValue to_json() const;
};

/*
 * Open transport provider registry.
 * Built-in providers and dynamically loaded out-of-tree plugins register
 * through the exact same PlProviderDescriptorV1 ABI.
 */
class ProviderRegistry {
public:
    explicit ProviderRegistry(DiagnosticsBus& diag);
    ~ProviderRegistry();

    ProviderRegistry(const ProviderRegistry&) = delete;
    ProviderRegistry& operator=(const ProviderRegistry&) = delete;

    VoidResult register_provider(const PlProviderDescriptorV1& desc,
                                 bool dynamic_plugin = false,
                                 std::string plugin_path = {});

    VoidResult load_plugin(std::string_view shared_library_path);

    [[nodiscard]] std::vector<ProviderInfo> list_providers() const;
    [[nodiscard]] Result<ProviderInfo> find_by_scheme(std::string_view scheme) const;
    [[nodiscard]] Result<ProviderInfo> find_by_kind(std::string_view kind) const;

    /* URI grammar parsing delegates to the provider owning the scheme */
    Result<std::pair<std::string, JsonValue>> parse_uri(std::string_view uri) const;

    Result<DevicePtr> create_device(std::string_view transport_kind, const JsonValue& config) const;
    Result<DevicePtr> create_from_uri(std::string_view uri) const;

    Result<std::vector<DeviceIdentity>> discover_all(const JsonValue& filter = JsonValue::object()) const;
    Result<std::vector<DeviceIdentity>> discover_kind(std::string_view kind, const JsonValue& filter = JsonValue::object()) const;

    const PlHostApiV1& host_api() const noexcept { return host_api_; }

    /* Refcounted provider entry keeping dynamic library alive while devices exist */
    struct RegisteredEntry {
        ProviderInfo info;
        PlProviderDescriptorV1 desc{};
        void* native_module{nullptr};
        ~RegisteredEntry();
    };

private:
    VoidResult register_provider_internal(const PlProviderDescriptorV1& desc,
                                          bool dynamic_plugin,
                                          std::string plugin_path,
                                          void* native_module);
    std::shared_ptr<RegisteredEntry> lookup_scheme_locked(std::string_view scheme) const;
    std::shared_ptr<RegisteredEntry> lookup_kind_locked(std::string_view kind) const;

    DiagnosticsBus& diag_;
    PlHostApiV1 host_api_{};
    mutable std::mutex mu_;
    std::vector<std::shared_ptr<RegisteredEntry>> entries_;
};

} // namespace pl
