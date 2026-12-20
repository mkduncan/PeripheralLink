#pragma once

#include "pl/providers.hpp"

#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace pl::winusb_check {

struct LabelCheckSummary {
    bool ok{true};
    bool found_pl_vusb{false};
    std::string pl_vusb_fidelity{"missing"};
    int pl_vusb_seen{0};
    int other_native_checked{0};
    int failures{0};
};

inline bool has_winusb_binding(const DeviceIdentity& d) {
    for (const auto& b : d.bindings) {
        if (b.driver_binding == "winusb") return true;
    }
    return false;
}

inline LabelCheckSummary validate_winusb_discovery_labels(
    const char* phase,
    std::span<const DeviceIdentity> devs,
    const std::unordered_map<std::string, FidelityLevel>* explicit_expected = nullptr,
    std::ostream& err = std::cerr) {
    LabelCheckSummary s;
    for (const auto& d : devs) {
        if (d.is_virtual) continue;
        const std::string_view dfid = fidelity_name(d.fidelity);
        bool expect_v4 = false;
        if (explicit_expected != nullptr) {
            auto it = explicit_expected->find(d.topology_key);
            if (it == explicit_expected->end()) {
                err << "FAIL [" << phase << "]: unexpected injected device key=" << d.topology_key << "\n";
                s.ok = false;
                ++s.failures;
                continue;
            }
            expect_v4 = (it->second == FidelityLevel::V4);
        } else {
            expect_v4 = (d.usb_vid == 0x1209u && d.usb_pid == 0x0004u && has_winusb_binding(d));
        }

        if (expect_v4) {
            s.found_pl_vusb = true;
            s.pl_vusb_fidelity = std::string(dfid);
            ++s.pl_vusb_seen;
            if (dfid != "V4") {
                err << "FAIL [" << phase << "]: pl_vusb device fidelity=" << dfid
                    << " expected=V4 key=" << d.topology_key << "\n";
                s.ok = false;
                ++s.failures;
            }
            for (const auto& b : d.bindings) {
                if (b.driver_binding == "winusb" && fidelity_name(b.fidelity) != "V4") {
                    err << "FAIL [" << phase << "]: pl_vusb winusb binding fidelity="
                        << fidelity_name(b.fidelity) << " expected=V4\n";
                    s.ok = false;
                    ++s.failures;
                }
            }
        } else {
            ++s.other_native_checked;
            if (dfid != "unverified") {
                err << "FAIL [" << phase << "]: non-pl_vusb device fidelity=" << dfid
                    << " expected=unverified key=" << d.topology_key << "\n";
                s.ok = false;
                ++s.failures;
            }
            for (const auto& b : d.bindings) {
                if (!b.is_virtual && fidelity_name(b.fidelity) != "unverified") {
                    err << "FAIL [" << phase << "]: non-pl_vusb binding fidelity="
                        << fidelity_name(b.fidelity) << " expected=unverified\n";
                    s.ok = false;
                    ++s.failures;
                }
            }
        }
    }
    return s;
}

struct InjectedWinUsbNode {
    std::string key;
    uint16_t vid{0};
    uint16_t pid{0};
    std::string service;
    std::vector<std::string> ancestors;
    FidelityLevel expected{FidelityLevel::V0};
};

inline std::vector<InjectedWinUsbNode> injected_winusb_tree() {
    return {
        {
            "injected:pl_vusb",
            0x1209u, 0x0004u, "WINUSB",
            {"ROOT\\PERIPHERALLINK_VUSBCONTROLLER\\0000"},
            FidelityLevel::V4,
        },
        {
            "injected:other_parent_same_vid_pid",
            0x1209u, 0x0004u, "WINUSB",
            {"PCI\\VEN_FFFF&DEV_FFFF\\0&00000000&0&00"},
            FidelityLevel::V0,
        },
        {
            "injected:pl_vusb_parent_wrong_pid",
            0x1209u, 0x0009u, "WINUSB",
            {"ROOT\\PERIPHERALLINK_VUSBCONTROLLER\\0000"},
            FidelityLevel::V0,
        },
        {
            "injected:pl_vusb_parent_wrong_service",
            0x1209u, 0x0004u, "usbprint",
            {"ROOT\\PERIPHERALLINK_VUSBCONTROLLER\\0000"},
            FidelityLevel::V0,
        },
        {
            "injected:depth_5_ancestor",
            0x1209u, 0x0004u, "WINUSB",
            {"USB\\HUB\\1", "USB\\HUB\\2", "USB\\HUB\\3", "USB\\HUB\\4", "ROOT\\PERIPHERALLINK_VUSBCONTROLLER\\0000"},
            FidelityLevel::V0,
        },
    };
}

inline LabelCheckSummary run_injected_winusb_tree_check(bool plant_v4_on_other,
                                                        bool plant_v4_on_binding = false,
                                                        std::ostream& err = std::cerr) {
    std::vector<DeviceIdentity> devs;
    std::unordered_map<std::string, FidelityLevel> expected;
    for (const auto& n : injected_winusb_tree()) {
        const FidelityLevel fid = classify_winusb_fidelity(n.vid, n.pid, n.service, n.ancestors);
        expected[n.key] = n.expected;
        DeviceIdentity d;
        d.topology_key = n.key;
        d.usb_vid = n.vid;
        d.usb_pid = n.pid;
        d.is_virtual = false;
        d.fidelity = (plant_v4_on_other && n.key == "injected:other_parent_same_vid_pid")
                         ? FidelityLevel::V4
                         : fid;
        std::string bname = "winusb";
        if (n.service == "usbprint") bname = "usbprint";
        const FidelityLevel bfid = (plant_v4_on_binding && n.key == "injected:other_parent_same_vid_pid")
                                       ? FidelityLevel::V4
                                       : fid;
        d.bindings.push_back({"usb", n.key, bname, {"device"}, bfid, false, 0});
        devs.push_back(std::move(d));
    }
    return validate_winusb_discovery_labels("injected_tree", devs, &expected, err);
}

} // namespace pl::winusb_check
