/*
 * PeripheralLink SDK — Windows Native WinUSB Verification against pl_vusb
 * (0x1209:0x0004, MS OS 2.0 GUID {7A4E2F10-9C3B-4D8E-A512-6F8B1C4D9E24}).
 *
 * Runs strictly inside a disposable Windows CI VM (hosted windows-2025 or
 * Windows Server 2025 Eval KVM guest) while pl_vusb's broker is serving
 * VENDOR_BULK 0x1209:0x0004. Never runs against physical hardware.
 *
 * Tests the exact same bulk transfer sizes as test_linux_usbfs_gadget_v4.cpp:
 *   {1, 63, 64, 256, 512 (+ explicit ZLP), 513, 4096} bytes, byte-for-byte,
 * plus SetupAPI discovery, EP0 control transfers, timeout, and std::stop_token
 * cancellation via WinUsb_AbortPipe.
 */
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "winusb_label_check.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace {
int g_failures = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond "\n"; \
        ++g_failures; \
    } \
} while (0)

constexpr const char* kPlVUsbWinUsbGuid = "{7A4E2F10-9C3B-4D8E-A512-6F8B1C4D9E24}";

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20u) out += "?";
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    std::string json_out;
    std::string run_id = "unset";
    std::string lab_commit = "unset";
    std::string sdk_commit = "unset";
    std::string rig_name = "unset";
    bool require_live_other = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test-planted-v4") == 0) {
            auto bad = pl::winusb_check::run_injected_winusb_tree_check(true, false);
            if (!bad.ok && bad.failures >= 1) {
                std::cerr << "WINUSB_PLANTED_V4_REJECTED failures=" << bad.failures << "\n";
                return 1;
            }
            std::cerr << "ERROR: planted V4 was NOT rejected\n";
            return 0;
        }
        if (std::strcmp(argv[i], "--require-live-other") == 0) {
            require_live_other = true;
        }
    }
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--json-out") == 0) {
            json_out = argv[++i];
        } else if (std::strcmp(argv[i], "--run-id") == 0) {
            run_id = argv[++i];
        } else if (std::strcmp(argv[i], "--lab-commit") == 0) {
            lab_commit = argv[++i];
        } else if (std::strcmp(argv[i], "--sdk-commit") == 0) {
            sdk_commit = argv[++i];
        } else if (std::strcmp(argv[i], "--rig") == 0) {
            rig_name = argv[++i];
        }
    }

    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(4040);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    bool discover_guid_ok = false;
    bool discover_auto_ok = false;
    bool label_assert_ok = true;
    std::string pl_vusb_fidelity = "missing";
    int pl_vusb_seen = 0;
    int other_native_live_checked = 0;
    int other_native_injected_checked = 0;
    bool planted_v4_rejected = false;
    bool planted_v4_live_rejected = false;
    bool ctrl_ok = false;
    bool bulk_sizes_ok = true;
    bool zlp_ok = false;
    bool timeout_ok = false;
    bool cancel_ok = false;
    bool post_cancel_ok = false;

    auto verify_discovered_labels = [&](const char* phase, const std::vector<pl::DeviceIdentity>& devs, bool& found_pl_vusb) {
        auto s = pl::winusb_check::validate_winusb_discovery_labels(phase, devs);
        if (s.found_pl_vusb) {
            found_pl_vusb = true;
            pl_vusb_fidelity = s.pl_vusb_fidelity;
        }
        pl_vusb_seen += s.pl_vusb_seen;
        other_native_live_checked += s.other_native_checked;
        if (!s.ok) {
            label_assert_ok = false;
            g_failures += s.failures;
        }
    };

    /* 1. SetupAPI discovery by explicit interface GUID */
    {
        pl::JsonValue f = pl::JsonValue::object();
        f["include_virtual"] = false;
        f["interface_guid"] = kPlVUsbWinUsbGuid;
        auto devs = reg.discover_kind("usb", f);
        CHECK(devs.has_value());
        if (devs) verify_discovered_labels("discover_guid", *devs, discover_guid_ok);
        CHECK(discover_guid_ok);
    }

    /* 2. Automatic SetupAPI discovery (DeviceInterfaceGUIDs registry lookup) */
    {
        pl::JsonValue f = pl::JsonValue::object();
        f["include_virtual"] = false;
        auto devs = reg.discover_kind("usb", f);
        CHECK(devs.has_value());
        if (devs) {
            verify_discovered_labels("discover_auto", *devs, discover_auto_ok);
            if (other_native_live_checked >= 1) {
                auto mutated = *devs;
                bool planted_one = false;
                for (auto& d : mutated) {
                    if (d.is_virtual) continue;
                    const bool is_pl_vusb = (d.usb_vid == 0x1209u && d.usb_pid == 0x0004u &&
                                             pl::winusb_check::has_winusb_binding(d));
                    if (!is_pl_vusb) {
                        d.fidelity = pl::FidelityLevel::V4;
                        planted_one = true;
                        break;
                    }
                }
                if (planted_one) {
                    std::ostringstream live_sink;
                    auto live_bad = pl::winusb_check::validate_winusb_discovery_labels(
                        "live_planted_v4", mutated, nullptr, live_sink);
                    planted_v4_live_rejected = (!live_bad.ok && live_bad.failures >= 1);
                }
                if (!planted_v4_live_rejected) {
                    std::cerr << "FAIL [live_planted_v4]: planted V4 on live non-pl_vusb device was not rejected\n";
                    label_assert_ok = false;
                    ++g_failures;
                }
            }
        }
        CHECK(discover_auto_ok);
    }
    /* 2b. Injected non-pl_vusb device tree + planted V4 negative check (guarantees non-vacuous unverified coverage) */
    {
        auto inj_ok = pl::winusb_check::run_injected_winusb_tree_check(false, false);
        other_native_injected_checked = inj_ok.other_native_checked;
        if (!inj_ok.ok || !inj_ok.found_pl_vusb || other_native_injected_checked < 1) {
            label_assert_ok = false;
            g_failures += (inj_ok.failures > 0 ? inj_ok.failures : 1);
        }
        std::ostringstream sink;
        auto inj_bad = pl::winusb_check::run_injected_winusb_tree_check(true, false, sink);
        planted_v4_rejected = (!inj_bad.ok && inj_bad.failures >= 1);
        if (!planted_v4_rejected) {
            std::cerr << "FAIL [injected_tree]: planted V4 on non-pl_vusb device was not rejected\n";
            label_assert_ok = false;
            ++g_failures;
        }
    }
    if (require_live_other && (other_native_live_checked < 1 || !planted_v4_live_rejected)) {
        std::cerr << "FAIL [require_live_other]: expected other_native_live_checked>=1 and planted_v4_live_rejected=true"
                  << " (got other_native_live_checked=" << other_native_live_checked
                  << " planted_v4_live_rejected=" << (planted_v4_live_rejected ? "true" : "false") << ")\n";
        label_assert_ok = false;
        ++g_failures;
    }
    if (!discover_guid_ok || !discover_auto_ok || pl_vusb_seen < 2) {
        label_assert_ok = false;
    }
    CHECK(label_assert_ok);
    if (label_assert_ok) {
        std::cout << "WINUSB_LABEL_ASSERT_OK pl_vusb_fidelity=" << pl_vusb_fidelity
                  << " pl_vusb_seen=" << pl_vusb_seen
                  << " other_native_checked=" << other_native_live_checked
                  << " other_native_live_checked=" << other_native_live_checked
                  << " other_native_injected_checked=" << other_native_injected_checked
                  << " planted_v4_rejected=" << (planted_v4_rejected ? "true" : "false")
                  << " planted_v4_live_rejected=" << (planted_v4_live_rejected ? "true" : "false")
                  << "\n" << std::flush;
    }

    /* 3. Open WinUSB device via SDK URI */
    std::string uri = std::string("usb:winusb:1209:0004?guid=") + kPlVUsbWinUsbGuid;
    auto dev = reg.create_from_uri(uri);
    CHECK(dev.has_value());
    if (dev) {
        auto op = (*dev)->open(pl::Deadline::from_ms(5000));
        if (!op) {
            std::cerr << "open(" << uri << ") failed: " << op.error().message
                      << " os=" << op.error().os_error << "\n";
        }
        CHECK(op.has_value());
        if (op) {
            auto* ep = (*dev)->as_usb();
            CHECK(ep != nullptr);
            if (ep) {
                auto dj = ep->descriptors();
                CHECK(dj.has_value());
                if (dj) {
                    CHECK((*dj)["idVendor"].as_int() == 0x1209);
                    CHECK((*dj)["idProduct"].as_int() == 0x0004);
                }

                /* 4. EP0 Control transfers via WinUsb_ControlTransfer */
                std::vector<std::byte> dev_desc(18);
                auto dn = ep->control_transfer({0x80, 0x06, 0x0100, 0, 18}, dev_desc, pl::Deadline::from_ms(2000));
                std::vector<std::byte> cfg_val(1);
                auto cn = ep->control_transfer({0x80, 0x08, 0x0000, 0, 1}, cfg_val, pl::Deadline::from_ms(2000));
                bool dev_ok = dn.has_value() && *dn == 18 &&
                              std::to_integer<uint8_t>(dev_desc[8]) == 0x09 &&
                              std::to_integer<uint8_t>(dev_desc[9]) == 0x12 &&
                              std::to_integer<uint8_t>(dev_desc[10]) == 0x04 &&
                              std::to_integer<uint8_t>(dev_desc[11]) == 0x00;
                bool cfg_ok = cn.has_value() && *cn == 1 && std::to_integer<uint8_t>(cfg_val[0]) == 1;
                ctrl_ok = dev_ok && cfg_ok;
                CHECK(ctrl_ok);

                /* 5. Bulk loopback sizes matching test_linux_usbfs_gadget_v4.cpp */
                const size_t sizes[] = {1, 63, 64, 256, 512, 513, 4096};
                for (size_t sz : sizes) {
                    std::vector<std::byte> tx(sz);
                    for (size_t i = 0; i < sz; ++i) {
                        tx[i] = static_cast<std::byte>((sz * 31u + i * 17u + 0x5Au) & 0xFFu);
                    }
                    size_t sent = 0;
                    while (sent < sz) {
                        auto wn = ep->bulk_transfer(0x01, std::span<std::byte>(tx.data() + sent, sz - sent),
                                                    pl::Deadline::from_ms(5000));
                        if (!wn || *wn == 0) {
                            std::cerr << "bulk OUT failed sz=" << sz << " sent=" << sent
                                      << " err=" << (wn ? "0" : wn.error().message) << "\n";
                            bulk_sizes_ok = false;
                            break;
                        }
                        sent += *wn;
                    }
                    if (sent != sz) break;

                    if (sz == 512) {
                        std::vector<std::byte> empty;
                        auto zn = ep->bulk_transfer(0x01, empty, pl::Deadline::from_ms(2000));
                        zlp_ok = zn.has_value() && *zn == 0;
                        CHECK(zlp_ok);
                    }

                    std::vector<std::byte> rx(sz);
                    size_t got = 0;
                    auto r_end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                    while (got < sz && std::chrono::steady_clock::now() < r_end) {
                        auto rn = ep->bulk_transfer(0x81, std::span<std::byte>(rx.data() + got, sz - got),
                                                    pl::Deadline::from_ms(5000));
                        if (!rn) {
                            std::cerr << "bulk IN failed sz=" << sz << " got=" << got
                                      << " err=" << rn.error().message << " os=" << rn.error().os_error << "\n";
                            bulk_sizes_ok = false;
                            break;
                        }
                        if (*rn == 0) continue;
                        got += *rn;
                    }
                    if (got != sz || std::memcmp(rx.data(), tx.data(), sz) != 0) {
                        std::cerr << "bulk mismatch sz=" << sz << " got=" << got << "\n";
                        bulk_sizes_ok = false;
                        break;
                    }
                    std::cout << "WINUSB_BULK_OK sz=" << sz << "\n" << std::flush;
                }
                CHECK(bulk_sizes_ok);

                /* 6. Empty Bulk IN timeout */
                {
                    std::vector<std::byte> tmp(512);
                    auto t0 = std::chrono::steady_clock::now();
                    auto tr = ep->bulk_transfer(0x81, tmp, pl::Deadline::from_ms(200));
                    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();
                    timeout_ok = (!tr.has_value() && tr.error().code == pl::ErrorCode::Timeout && ms < 3000);
                    if (!timeout_ok) {
                        std::cerr << "timeout failed has_val=" << tr.has_value() << " ms=" << ms << "\n";
                    }
                    CHECK(timeout_ok);
                }

                /* 7. Active std::stop_token cancellation (WinUsb_AbortPipe) */
                {
                    std::stop_source ss;
                    std::thread killer([&ss]() {
                        std::this_thread::sleep_for(std::chrono::milliseconds(80));
                        ss.request_stop();
                    });
                    std::vector<std::byte> tmp(512);
                    auto t0 = std::chrono::steady_clock::now();
                    auto cr = ep->bulk_transfer(0x81, tmp, pl::Deadline::from_ms(10000), ss.get_token());
                    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();
                    killer.join();
                    cancel_ok = (!cr.has_value() && cr.error().code == pl::ErrorCode::Cancelled && ms < 3000);
                    if (!cancel_ok) {
                        std::cerr << "cancel failed has_val=" << cr.has_value() << " ms=" << ms << "\n";
                    }
                    CHECK(cancel_ok);
                }

                /* 8. Pipe remains usable after WinUsb_AbortPipe + clear_halt */
                CHECK(ep->clear_halt(0x81).has_value());
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                {
                    const char msg[] = "PL-POST-CANCEL16";
                    std::vector<std::byte> tx(16), rx(16);
                    std::memcpy(tx.data(), msg, 16);
                    auto wn = ep->bulk_transfer(0x01, tx, pl::Deadline::from_ms(3000));
                    auto rn = ep->bulk_transfer(0x81, rx, pl::Deadline::from_ms(3000));
                    post_cancel_ok = wn.has_value() && *wn == 16 && rn.has_value() && *rn == 16 &&
                                     std::memcmp(rx.data(), tx.data(), 16) == 0;
                    CHECK(post_cancel_ok);
                }

                /* 9. A write does not wait for the read of another thread */
                if (auto* strm = (*dev)->as_stream()) {
                    double slowest_write_ms = 0;
                    for (int round = 0; round < 5; ++round) {
                        std::vector<std::byte> tx(64, static_cast<std::byte>(round + 1)), rx(64);
                        pl::Result<size_t> waited = size_t{0};
                        std::thread reader([&]() { waited = strm->read(rx, pl::Deadline::from_ms(5000)); });
                        std::this_thread::sleep_for(std::chrono::milliseconds(200));
                        auto t0 = std::chrono::steady_clock::now();
                        auto w = strm->write(tx, pl::Deadline::from_ms(5000));
                        slowest_write_ms = std::max(slowest_write_ms,
                                                    std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
                        reader.join();
                        CHECK(w.has_value() && *w == 64 && waited.has_value() && *waited == 64 && rx == tx);
                    }
                    std::cout << "WINUSB_WRITE_WHILE_READING_MS=" << slowest_write_ms << "\n" << std::flush;
                    CHECK(slowest_write_ms < 50);

                    /* 10. A write that the device has no room for ends with its time, and the next one goes through once there is room */
                    std::vector<std::byte> block(4096, std::byte{0x5A}), back(4096);
                    size_t taken = 0;
                    pl::Result<size_t> full = size_t{0};
                    double waited_ms = 0;
                    while (taken < 1024u * 1024u) {
                        const auto t0 = std::chrono::steady_clock::now();
                        full = strm->write(block, pl::Deadline::from_ms(500));
                        waited_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                        if (!full) break;
                        taken += *full;
                    }
                    std::cout << "WINUSB_WRITE_WITHOUT_ROOM_MS=" << waited_ms << " taken=" << taken << "\n" << std::flush;
                    CHECK(!full && full.error().code == pl::ErrorCode::Timeout);
                    CHECK(waited_ms >= 450 && waited_ms < 1500);
                    size_t came = 0;
                    while (came < taken) {
                        const auto n = strm->read(back, pl::Deadline::from_ms(1000));
                        if (!n) break;
                        came += *n;
                    }
                    CHECK(came == taken);
                    const auto again = strm->write(std::span(block).first(64), pl::Deadline::from_ms(2000));
                    const auto read_again = strm->read(back, pl::Deadline::from_ms(2000));
                    CHECK(again && *again == 64 && read_again && *read_again == 64);
                } else {
                    CHECK(false);
                }
            }
            (void)(*dev)->close();
        }
    }

    if (!json_out.empty()) {
        std::ofstream jf(json_out);
        jf << "{\n"
           << "  \"status\": \"" << (g_failures == 0 ? "pass" : "fail") << "\",\n"
           << "  \"failures\": " << g_failures << ",\n"
           << "  \"rig\": \"" << json_escape(rig_name) << "\",\n"
           << "  \"run_id\": \"" << json_escape(run_id) << "\",\n"
           << "  \"lab_commit\": \"" << json_escape(lab_commit) << "\",\n"
           << "  \"sdk_commit\": \"" << json_escape(sdk_commit) << "\",\n"
           << "  \"discover_guid_ok\": " << (discover_guid_ok ? "true" : "false") << ",\n"
           << "  \"discover_auto_ok\": " << (discover_auto_ok ? "true" : "false") << ",\n"
           << "  \"label_assert_ok\": " << (label_assert_ok ? "true" : "false") << ",\n"
           << "  \"pl_vusb_fidelity\": \"" << json_escape(pl_vusb_fidelity) << "\",\n"
           << "  \"pl_vusb_seen\": " << pl_vusb_seen << ",\n"
           << "  \"other_native_checked\": " << other_native_live_checked << ",\n"
           << "  \"other_native_live_checked\": " << other_native_live_checked << ",\n"
           << "  \"other_native_injected_checked\": " << other_native_injected_checked << ",\n"
           << "  \"planted_v4_rejected\": " << (planted_v4_rejected ? "true" : "false") << ",\n"
           << "  \"planted_v4_live_rejected\": " << (planted_v4_live_rejected ? "true" : "false") << ",\n"
           << "  \"control_ok\": " << (ctrl_ok ? "true" : "false") << ",\n"
           << "  \"bulk_sizes_ok\": " << (bulk_sizes_ok ? "true" : "false") << ",\n"
           << "  \"sizes\": [1, 63, 64, 256, 512, 513, 4096],\n"
           << "  \"zlp_512_ok\": " << (zlp_ok ? "true" : "false") << ",\n"
           << "  \"timeout_ok\": " << (timeout_ok ? "true" : "false") << ",\n"
           << "  \"cancel_abort_pipe_ok\": " << (cancel_ok ? "true" : "false") << ",\n"
           << "  \"post_cancel_ok\": " << (post_cancel_ok ? "true" : "false") << "\n"
           << "}\n";
    }

    if (g_failures == 0) {
        std::cout << "SDK_WINDOWS_WINUSB_V4_OK\n" << std::flush;
        return 0;
    }
    std::cerr << "SDK_WINDOWS_WINUSB_V4_FAILED failures=" << g_failures << "\n";
    return 1;
}
