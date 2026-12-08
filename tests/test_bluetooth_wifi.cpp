#include <iostream>
#include <string>
#include <vector>

#include "pl/ble_provisioning.hpp"
#include "pl/conformance_kit.hpp"
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "pl/session.hpp"

namespace {

int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #c "\n"; ++g_fail; } } while (0)

void test_ble_wifi_provisioning_end_to_end() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(606);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_bluetooth_provider_descriptor(hub)).has_value());

    /* Enable stale-bond fault trait (Section 3.5) — client MUST replace bond cleanly and succeed! */
    auto traits = hub->reference_printer->traits();
    traits.ble_stale_bond_fault = true;
    hub->reference_printer->set_traits(traits);

    auto ble_dev = reg.create_from_uri("ble:02:50:4C:00:00:01");
    CHECK(ble_dev && (*ble_dev)->open(pl::Deadline::from_ms(1000)).has_value());
    auto* gatt = (*ble_dev)->as_gatt();
    CHECK(gatt != nullptr);

    /* GATT is NOT hidden behind a byte stream — as_stream() MUST be nullptr */
    CHECK((*ble_dev)->as_stream() == nullptr);
    CHECK((*ble_dev)->as_gatt() != nullptr);

    /* Management query MUST enforce stale_bond_pending until explicit replace_stale_bond */
    auto mgmt_blocked = (*ble_dev)->as_management()->query("ble_prov_get_status", pl::JsonValue::object(), pl::Deadline::from_ms(500));
    CHECK(!mgmt_blocked.has_value() && mgmt_blocked.error().code == pl::ErrorCode::Security);

    /* Discover Nordic Wi-Fi Provisioning Service UUID 14387800-130c-49e7-b877-2881c89cb258 */
    auto svcs = gatt->discover_services(pl::Deadline::from_ms(500));
    CHECK(svcs.has_value() && svcs->as_array()[0].find("uuid")->as_string() == pl::proto::kNordicWifiProvServiceUuid);

    /* Before provisioning: adv flags == 0x00 (unprovisioned, disconnected) */
    auto flags0 = pl::proto::parse_wifi_prov_adv_flags(hub->reference_printer->ble_advertisement_flags());
    CHECK(!flags0.provisioned && !flags0.wifi_connected);

    /* Run full provisioning client flow: Scan -> SetConfig -> GetStatus -> ForgetConfig */
    pl::proto::BleWifiProvisioningClient prov(*gatt);
    auto scan = prov.scan_networks(pl::Deadline::from_ms(1000));
    CHECK(scan.has_value() && scan->status == pl::proto::WifiProvStatus::Success && scan->scan_results.size() >= 2);
    /* Verify JustWorks security level 2 + unauthenticated warning surfaced to caller (Section 7.4) */
    CHECK(scan->security_level == 2 && scan->unauthenticated_link_warning);

    auto set = prov.set_config("LabTestNet-5G", "ephemeral-wifi-pass", 3, pl::Deadline::from_ms(1000));
    CHECK(set.has_value() && set->provisioned && set->wifi_connected && set->ssid == "LabTestNet-5G");

    /* Adv flags updated to provisioned + connected! */
    auto flags1 = pl::proto::parse_wifi_prov_adv_flags(hub->reference_printer->ble_advertisement_flags());
    CHECK(flags1.provisioned && flags1.wifi_connected);

    /* Shared state visible via Classic BT SPP! */
    auto bt_spp = reg.create_from_uri("bt:02:50:4C:00:00:01");
    CHECK(bt_spp && (*bt_spp)->open(pl::Deadline::from_ms(1000)).has_value());
    pl::DeviceSession spp_sess(**bt_spp, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500});
    auto r = spp_sess.send_command("@GET wifi.ssid", true, pl::Deadline::from_ms(1000));
    CHECK(r.has_value() && r->reply == "wifi.ssid=LabTestNet-5G");

    auto fgt = prov.forget_config(pl::Deadline::from_ms(1000));
    CHECK(fgt.has_value() && !fgt->provisioned && !fgt->wifi_connected);
    auto flags2 = pl::proto::parse_wifi_prov_adv_flags(hub->reference_printer->ble_advertisement_flags());
    CHECK(!flags2.provisioned && !flags2.wifi_connected);

    /* Malformed protobuf cleanly rejected */
    std::vector<uint8_t> bad_pb = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CHECK(!pl::proto::wifi_prov_decode_request(bad_pb).has_value());

    /* BLE Protobuf RSSI field with huge varint 0x80000000 decodes safely without signed overflow UB */
    std::vector<uint8_t> rssi_edge = {
        0x62, 0x08,                                 /* field 12 (scan_results), len 8 */
        0x20, 0x80, 0x80, 0x80, 0x80, 0x08,         /* field 4 (rssi_dbm) = 0x80000000 */
        0x28, 0x06                                  /* field 5 (channel) = 6 */
    };
    auto edge_dec = pl::proto::wifi_prov_decode_response(rssi_edge);
    CHECK(edge_dec.has_value() && edge_dec->scan_results.size() == 1 && edge_dec->scan_results[0].rssi_dbm == 127);

    (void)(*ble_dev)->close();
    (void)(*bt_spp)->close();

    auto rep = pl::run_provider_conformance(reg, "bluetooth", "bt:02:50:4C:00:00:01", "bt:");
    CHECK(rep.all_passed());
}

void test_wifi_provider_and_safety_guard() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(607);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_wifi_provider_descriptor(hub)).has_value());

    /* Virtual radio allows scan, associate, disassociate, and auth-rejection fault */
    auto vwifi = reg.create_from_uri("sim-wifi:vradio0");
    CHECK(vwifi && (*vwifi)->open(pl::Deadline::from_ms(500)).has_value());
    auto* mgmt = (*vwifi)->as_management();
    CHECK(mgmt != nullptr);
    auto scan = mgmt->query("scan", pl::JsonValue::object(), pl::Deadline::from_ms(500));
    CHECK(scan.has_value() && scan->find("networks")->as_array().size() >= 2);

    pl::JsonValue assoc_args = pl::JsonValue::object();
    assoc_args["ssid"] = "LabTestNet-5G";
    auto assoc = mgmt->query("associate", assoc_args, pl::Deadline::from_ms(500));
    CHECK(assoc.has_value() && assoc->find("associated")->as_bool());
    (void)(*vwifi)->close();

    /* Non-virtual host Wi-Fi adapter refuses associate unless allow_explicit_associate=true (Section 7.6),
     * and never fabricates scan/status/associate results when native Wi-Fi is unimplemented. */
    auto hwifi = reg.create_from_uri("wifi:wlan0");
    CHECK(hwifi && (*hwifi)->open(pl::Deadline::from_ms(500)).has_value());
    auto denied = (*hwifi)->as_management()->query("associate", assoc_args, pl::Deadline::from_ms(500));
    CHECK(!denied.has_value() && denied.error().code == pl::ErrorCode::PermissionDenied);
    auto native_scan = (*hwifi)->as_management()->query("scan", pl::JsonValue::object(), pl::Deadline::from_ms(500));
    CHECK(!native_scan.has_value() && native_scan.error().code == pl::ErrorCode::Unsupported);
    auto native_status = (*hwifi)->as_management()->query("status", pl::JsonValue::object(), pl::Deadline::from_ms(500));
    CHECK(!native_status.has_value() && native_status.error().code == pl::ErrorCode::Unsupported);
    (void)(*hwifi)->close();

    /* Even with allow_explicit_associate=true, native Wi-Fi associate returns Unsupported instead of faking success */
    pl::JsonValue explicit_cfg = pl::JsonValue::object();
    explicit_cfg["adapter"] = "wlan0";
    explicit_cfg["virtual"] = false;
    explicit_cfg["allow_explicit_associate"] = true;
    auto hwifi2 = reg.create_device("wifi", explicit_cfg);
    CHECK(hwifi2 && (*hwifi2)->open(pl::Deadline::from_ms(500)).has_value());
    auto native_assoc = (*hwifi2)->as_management()->query("associate", assoc_args, pl::Deadline::from_ms(500));
    CHECK(!native_assoc.has_value() && native_assoc.error().code == pl::ErrorCode::Unsupported);
    (void)(*hwifi2)->close();

    /* Discovered non-virtual Wi-Fi entries must never claim V5 */
    auto discovered_wifi = reg.discover_kind("wifi");
    CHECK(discovered_wifi.has_value());
    if (discovered_wifi) {
        for (const auto& d : *discovered_wifi) {
            if (!d.is_virtual) {
                CHECK(d.fidelity != pl::FidelityLevel::V5);
            }
        }
    }

    auto rep = pl::run_provider_conformance(reg, "wifi", "sim-wifi:vradio0", "wifi:", false);
    CHECK(rep.all_passed());
}

} // namespace

int main() {
    test_ble_wifi_provisioning_end_to_end();
    test_wifi_provider_and_safety_guard();
    if (g_fail > 0) {
        std::cerr << "Bluetooth & Wi-Fi tests FAILED (" << g_fail << ")\n";
        return 1;
    }
    std::cout << "Bluetooth & Wi-Fi tests PASSED (Classic SPP, BLE GATT, Nordic Wi-Fi Provisioning Protobuf, stale bond recovery, JustWorks warning, Wi-Fi guard, Conformance Kit).\n";
    return 0;
}
