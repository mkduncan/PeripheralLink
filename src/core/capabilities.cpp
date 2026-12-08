#include "pl/capabilities.hpp"

#include <algorithm>
#include <map>

namespace pl {

JsonValue DeviceIdentity::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["logical_device_id"] = logical_device_id;
    obj["topology_key"] = topology_key;
    obj["transport_kind"] = transport_kind;
    obj["display_name"] = display_name;
    obj["manufacturer"] = manufacturer;
    obj["model"] = model;
    obj["serial_number"] = serial_number;
    JsonValue prev = JsonValue::array();
    for (const auto& s : previous_serial_numbers) prev.push_back(s);
    obj["previous_serial_numbers"] = std::move(prev);
    obj["usb_vid"] = static_cast<int64_t>(usb_vid);
    obj["usb_pid"] = static_cast<int64_t>(usb_pid);
    obj["ieee1284_id"] = ieee1284_id;
    obj["snmp_sys_object_id"] = snmp_sys_object_id;
    obj["mac_address"] = mac_address;
    obj["bt_address"] = bt_address;
    obj["is_virtual"] = is_virtual;
    obj["is_bluetooth_serial"] = is_bluetooth_serial;
    obj["is_non_peripheral_port"] = is_non_peripheral_port;
    obj["fidelity"] = std::string(fidelity_name(fidelity));

    JsonValue b_arr = JsonValue::array();
    for (const auto& b : bindings) {
        JsonValue bo = JsonValue::object();
        bo["scheme"] = b.scheme;
        bo["locator"] = b.locator;
        bo["driver_binding"] = b.driver_binding;
        bo["fidelity"] = std::string(fidelity_name(b.fidelity));
        bo["is_virtual"] = b.is_virtual;
        bo["priority"] = b.priority;
        JsonValue caps = JsonValue::array();
        for (const auto& c : b.capabilities) caps.push_back(c);
        bo["capabilities"] = std::move(caps);
        b_arr.push_back(std::move(bo));
    }
    obj["bindings"] = std::move(b_arr);
    return obj;
}

std::vector<DeviceIdentity> deduplicate_devices(std::vector<DeviceIdentity> raw_devices) {
    /*
     * Section 3.1 & 9.3: One physical or logical unit exposed under multiple driver
     * bindings (e.g. USBPRINT + WinUSB + OS Print Queue) must be merged into a
     * single DeviceIdentity with ordered bindings, while keeping non-peripheral
     * ports deprioritized.
     */
    std::vector<DeviceIdentity> merged;
    std::map<std::string, size_t> key_to_index;

    auto make_correlation_key = [](const DeviceIdentity& d) -> std::string {
        if (!d.topology_key.empty()) {
            return "topo:" + d.topology_key;
        }
        if (d.usb_vid != 0 && d.usb_pid != 0 && !d.serial_number.empty()) {
            return "usb:" + std::to_string(d.usb_vid) + ":" + std::to_string(d.usb_pid) + ":" + d.serial_number;
        }
        if (!d.mac_address.empty()) {
            return "mac:" + d.mac_address;
        }
        return "id:" + d.logical_device_id;
    };

    for (auto& d : raw_devices) {
        std::string key = make_correlation_key(d);
        auto it = key_to_index.find(key);
        if (it == key_to_index.end()) {
            key_to_index[key] = merged.size();
            merged.push_back(std::move(d));
        } else {
            auto& target = merged[it->second];
            if (target.display_name.empty()) target.display_name = d.display_name;
            if (target.manufacturer.empty()) target.manufacturer = d.manufacturer;
            if (target.model.empty()) target.model = d.model;
            if (target.serial_number.empty()) target.serial_number = d.serial_number;
            if (target.ieee1284_id.empty()) target.ieee1284_id = d.ieee1284_id;
            if (target.snmp_sys_object_id.empty()) target.snmp_sys_object_id = d.snmp_sys_object_id;
            if (static_cast<uint8_t>(d.fidelity) > static_cast<uint8_t>(target.fidelity)) {
                target.fidelity = d.fidelity;
            }
            for (auto& b : d.bindings) {
                bool dup = false;
                for (const auto& eb : target.bindings) {
                    if (eb.scheme == b.scheme && eb.locator == b.locator && eb.driver_binding == b.driver_binding) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) target.bindings.push_back(std::move(b));
            }
        }
    }

    for (auto& dev : merged) {
        std::sort(dev.bindings.begin(), dev.bindings.end(),
                  [](const DeviceBinding& a, const DeviceBinding& b) { return a.priority < b.priority; });
    }
    /* Sort non-peripheral ports (out-of-band Serial-over-LAN management, print monitors) last */
    std::stable_sort(merged.begin(), merged.end(), [](const DeviceIdentity& a, const DeviceIdentity& b) {
        return a.is_non_peripheral_port < b.is_non_peripheral_port;
    });
    return merged;
}

} // namespace pl
