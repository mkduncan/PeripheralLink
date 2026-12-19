#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stop_token>
#include <string>
#include <vector>

#if defined(__linux__)
  #include <filesystem>
  #include <fstream>
  #include <unistd.h>
#endif

#include "pl/capabilities.hpp"
#include "pl/conformance_kit.hpp"
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
#include "winusb_label_check.hpp"
#include "pl/session.hpp"

namespace {

int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #c "\n"; ++g_fail; } } while (0)

void test_usb_printer_class_and_three_access_paths() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(404);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    /* 1. Multi-binding deduplication: USBPRINT + WinUSB + PrintQueue collapse into ONE logical device (Section 3.1) */
    auto discovered = reg.discover_kind("usb");
    CHECK(discovered.has_value());
    CHECK(discovered->size() == 1);
    CHECK((*discovered)[0].bindings.size() == 3);
    CHECK((*discovered)[0].usb_vid == 0x1209u && (*discovered)[0].usb_pid == 0x0001u);

    /* 2. Access path A: OS Class Driver (usbprint) + IEEE 1284 GET_DEVICE_ID + GET_PORT_STATUS + SOFT_RESET stall tolerance */
    auto traits = hub->reference_printer->traits();
    traits.usb_stall_soft_reset = true;
    traits.usb_post_enum_silence_ms = 20;
    hub->reference_printer->set_traits(traits);

    auto dev_up = reg.create_from_uri("sim-usb:usbprint:ref-lp1");
    CHECK(dev_up && (*dev_up)->open(pl::Deadline::from_ms(1000)).has_value());
    auto* ep = (*dev_up)->as_usb();
    CHECK(ep != nullptr);

    auto descs = ep->descriptors();
    CHECK(descs.has_value() && (*descs)["bMaxPacketSize0"].as_int() == 8);
    CHECK((*descs)["interfaces"].as_array()[0].find("bInterfaceClass")->as_int() == 0x07);

    /* GET_DEVICE_ID (0xA1, 0x00) */
    std::vector<std::byte> id_buf(256);
    auto id_n = ep->control_transfer({0xA1, 0x00, 0, 0, 256}, id_buf, pl::Deadline::from_ms(500));
    CHECK(id_n.has_value() && *id_n > 10);
    std::string id_str(reinterpret_cast<const char*>(id_buf.data() + 2), *id_n - 2);
    CHECK(id_str.find("MDL:PL-REF-LP1") != std::string::npos);

    /* GET_PORT_STATUS (0xA1, 0x01) */
    std::vector<std::byte> st_buf(1);
    auto st_n = ep->control_transfer({0xA1, 0x01, 0, 0, 1}, st_buf, pl::Deadline::from_ms(500));
    CHECK(st_n.has_value() && *st_n == 1 && (static_cast<uint8_t>(st_buf[0]) & 0x18u) == 0x18u);

    /* Raw SOFT_RESET returns Stalled when trait enabled; Device::reset() treats stall as NORMAL (Section 3.1) */
    auto raw_sr = ep->control_transfer({0x21, 0x02, 0, 0, 0}, {}, pl::Deadline::from_ms(500));
    CHECK(!raw_sr.has_value() && raw_sr.error().code == pl::ErrorCode::Stalled);
    CHECK((*dev_up)->reset(pl::Deadline::from_ms(500)).has_value());

    /* Session command over USBPRINT */
    pl::DeviceSession sess(*(*dev_up), pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500});
    auto r1 = sess.send_command("@SET media.speed=6", false, pl::Deadline::from_ms(1000));
    CHECK(r1.has_value() && r1->reply == "OK media.speed=6");

    /* 3. Access path B: Generic WinUSB bulk reads shared state mutated over USBPRINT */
    auto dev_winusb = reg.create_from_uri("sim-usb:winusb:ref-lp1");
    CHECK(dev_winusb && (*dev_winusb)->open(pl::Deadline::from_ms(1000)).has_value());
    pl::DeviceSession sess_w(*(*dev_winusb), pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500});
    auto r2 = sess_w.send_command("@GET media.speed", true, pl::Deadline::from_ms(1000));
    CHECK(r2.has_value() && r2->reply == "media.speed=6");

    /* 4. Access path C: OS Print Queue RAW job (write-only sink!) */
    auto dev_pq = reg.create_from_uri("printqueue:sim:PL-REF-LP1");
    CHECK(dev_pq && (*dev_pq)->open(pl::Deadline::from_ms(1000)).has_value());
    auto* sink = (*dev_pq)->as_sink();
    CHECK(sink != nullptr);
    const char* raw_job = "@PRINT 4\r\n";
    auto w = sink->write_sink(std::span<const std::byte>(reinterpret_cast<const std::byte*>(raw_job), std::strlen(raw_job)),
                              pl::Deadline::from_ms(500));
    CHECK(w.has_value() && *w == std::strlen(raw_job));
    CHECK(hub->reference_printer->labels_printed() == 4);

    /* PrintQueue is a write-only sink; stream capability MUST NOT be exposed */
    CHECK((*dev_pq)->as_stream() == nullptr);
    CHECK((*dev_pq)->as_sink() != nullptr);

    (void)(*dev_up)->close();
    (void)(*dev_winusb)->close();
    (void)(*dev_pq)->close();
}

void test_usb_classes_and_conformance() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(405);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    /* CDC-ACM */
    {
        auto d = reg.create_from_uri("sim-usb:cdc:ref-lp1");
        CHECK(d && (*d)->open(pl::Deadline::from_ms(500)).has_value());
        auto desc = (*d)->as_usb()->descriptors();
        CHECK(desc && (*desc)["interfaces"].as_array().size() == 2);
        pl::DeviceSession s(**d, pl::ProfileSessionConfig{pl::LineEnding::CRLF, 20, 500});
        auto r = s.send_command("@ID?", true, pl::Deadline::from_ms(500));
        CHECK(r && r->reply.find("PL-REF-LP1") != std::string::npos);
    }
    /* HID */
    {
        auto d = reg.create_from_uri("sim-usb:hid:test");
        CHECK(d && (*d)->open(pl::Deadline::from_ms(500)).has_value());
        std::vector<std::byte> rep = {std::byte{0x01}, std::byte{0xAA}, std::byte{0xBB}};
        CHECK((*d)->as_usb()->interrupt_transfer(0x01, rep, pl::Deadline::from_ms(500)).has_value());
        std::vector<std::byte> in(8);
        auto n = (*d)->as_usb()->interrupt_transfer(0x81, in, pl::Deadline::from_ms(500));
        CHECK(n && *n == 3 && in[1] == std::byte{0xAA});
        /* HID SET_REPORT (0x21, 0x09) + GET_REPORT (0xA1, 0x01) must NOT be shadowed by Printer GET_PORT_STATUS */
        std::vector<std::byte> feat = {std::byte{0x02}, std::byte{0xCC}, std::byte{0xDD}};
        auto sn = (*d)->as_usb()->control_transfer({0x21, 0x09, 0x0302, 0, 3}, feat, pl::Deadline::from_ms(500));
        CHECK(sn.has_value() && *sn == 3);
        std::vector<std::byte> get_rep(8);
        auto gn = (*d)->as_usb()->control_transfer({0xA1, 0x01, 0x0302, 0, 8}, get_rep, pl::Deadline::from_ms(500));
        CHECK(gn.has_value() && *gn == 3 && get_rep[0] == std::byte{0x02} && get_rep[1] == std::byte{0xCC});
    }
    /* Vendor Bulk */
    {
        auto d = reg.create_from_uri("sim-usb:vendor:test");
        CHECK(d && (*d)->open(pl::Deadline::from_ms(500)).has_value());
        std::vector<std::byte> out = {std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};
        CHECK((*d)->as_usb()->bulk_transfer(0x01, out, pl::Deadline::from_ms(500)).has_value());
        std::vector<std::byte> in(8);
        auto n = (*d)->as_usb()->bulk_transfer(0x81, in, pl::Deadline::from_ms(500));
        CHECK(n && *n == 4 && in[0] == std::byte{0xDE} && in[3] == std::byte{0xEF});
    }
    /* Composite (Printer + CDC-ACM) */
    {
        auto d = reg.create_from_uri("sim-usb:composite:ref");
        CHECK(d && (*d)->open(pl::Deadline::from_ms(500)).has_value());
        auto desc = (*d)->as_usb()->descriptors();
        CHECK(desc && (*desc)["interfaces"].as_array().size() == 3);
    }
    /* Mass Storage virtual test fixture (CBW -> CSW) */
    {
        auto d = reg.create_from_uri("sim-usb:msc:fixture");
        CHECK(d && (*d)->open(pl::Deadline::from_ms(500)).has_value());
        std::vector<std::byte> cbw(31, std::byte{0});
        cbw[0]=std::byte{'U'}; cbw[1]=std::byte{'S'}; cbw[2]=std::byte{'B'}; cbw[3]=std::byte{'C'};
        cbw[4]=std::byte{0x42};
        CHECK((*d)->as_usb()->bulk_transfer(0x01, cbw, pl::Deadline::from_ms(500)).has_value());
        std::vector<std::byte> csw(13);
        auto n = (*d)->as_usb()->bulk_transfer(0x81, csw, pl::Deadline::from_ms(500));
        CHECK(n && *n == 13 && csw[0] == std::byte{'U'} && csw[3] == std::byte{'S'} && csw[4] == std::byte{0x42});
    }

    /* Full Provider Conformance Kit */
    auto rep = pl::run_provider_conformance(reg, "usb", "sim-usb:usbprint:ref-lp1", "usb:");
    CHECK(rep.all_passed());
}

void test_usb_uri_and_cancellation() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(406);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    /* Native usbfs / VID:PID URIs must remain non-virtual (including test VID 0x1209) */
    {
        auto p1 = reg.parse_uri("usb:/dev/bus/usb/001/002");
        CHECK(p1.has_value());
        CHECK((*p1).second["virtual"].as_bool() == false);
        CHECK((*p1).second["access_path"].as_string() == "usbfs");
        CHECK((*p1).second["selector"].as_string() == "/dev/bus/usb/001/002");

        auto p2 = reg.parse_uri("usb:usbfs:/dev/bus/usb/001/002");
        CHECK(p2.has_value());
        CHECK((*p2).second["virtual"].as_bool() == false);
        CHECK((*p2).second["access_path"].as_string() == "usbfs");
        CHECK((*p2).second["selector"].as_string() == "/dev/bus/usb/001/002");

        auto p3 = reg.parse_uri("usb:1209:0006?config=1");
        CHECK(p3.has_value());
        CHECK((*p3).second["virtual"].as_bool() == false);
        CHECK((*p3).second["vid"].as_int() == 0x1209);
        CHECK((*p3).second["pid"].as_int() == 0x0006);
        CHECK((*p3).second["configuration"].as_int() == 1);

        auto p4 = reg.parse_uri("usb:vid=1209,pid=0001,sn=PL-VUSB-0001?backend=usbfs&iface=1&alt=0&config=1&detach=1");
        CHECK(p4.has_value());
        CHECK((*p4).second["virtual"].as_bool() == false);
        CHECK((*p4).second["access_path"].as_string() == "usbfs");
        CHECK((*p4).second["vid"].as_int() == 0x1209);
        CHECK((*p4).second["pid"].as_int() == 0x0001);
        CHECK((*p4).second["serial_number"].as_string() == "PL-VUSB-0001");
        CHECK((*p4).second["interface"].as_int() == 1);
        CHECK((*p4).second["alt_setting"].as_int() == 0);
        CHECK((*p4).second["configuration"].as_int() == 1);
        CHECK((*p4).second["detach_kernel_driver"].as_bool() == true);

        auto d_nat = reg.create_from_uri("usb:1209:0006");
        CHECK(d_nat.has_value() && (*d_nat)->identity().is_virtual == false);

        auto d_sim = reg.create_from_uri("usb:sim:ref-lp1");
        CHECK(d_sim.has_value() && (*d_sim)->identity().is_virtual == true);
    }

    /* Path traversal and invalid backend must be rejected */
    CHECK(!reg.parse_uri("usb:/dev/bus/usb/../001/002").has_value());
    CHECK(!reg.parse_uri("usb:1209:0001?backend=bogus").has_value());

    /* Pre-cancelled stop_token must abort control, bulk, and interrupt transfers with Cancelled */
    {
        auto d = reg.create_from_uri("sim-usb:vendor:cancel");
        CHECK(d.has_value() && (*d)->open(pl::Deadline::from_ms(500)).has_value());
        auto* ep = (*d)->as_usb();
        CHECK(ep != nullptr);

        std::stop_source ss;
        ss.request_stop();
        std::vector<std::byte> buf(16, std::byte{0});

        auto c_res = ep->control_transfer({0x80, 0x06, 0x0100, 0, 16}, buf, pl::Deadline::from_ms(500), ss.get_token());
        CHECK(!c_res.has_value() && c_res.error().code == pl::ErrorCode::Cancelled);

        auto b_res = ep->bulk_transfer(0x81, buf, pl::Deadline::from_ms(500), ss.get_token());
        CHECK(!b_res.has_value() && b_res.error().code == pl::ErrorCode::Cancelled);

        auto i_res = ep->interrupt_transfer(0x81, buf, pl::Deadline::from_ms(500), ss.get_token());
        CHECK(!i_res.has_value() && i_res.error().code == pl::ErrorCode::Cancelled);

        (void)(*d)->close();
    }
}

#if defined(__linux__)
void test_linux_usbfs_synthetic_sysfs_discovery() {
    namespace fs = std::filesystem;
    std::string tmpl = "/tmp/pl-usbfs-unit-XXXXXX";
    std::vector<char> mutable_tmpl(tmpl.begin(), tmpl.end());
    mutable_tmpl.push_back('\0');
    char* tmp_dir = ::mkdtemp(mutable_tmpl.data());
    CHECK(tmp_dir != nullptr);
    if (!tmp_dir) return;

    fs::path root(tmp_dir);
    auto write_txt = [](const fs::path& p, const std::string& s) {
        std::ofstream f(p, std::ios::binary);
        f.write(s.data(), static_cast<std::streamsize>(s.size()));
    };
    auto write_bin = [](const fs::path& p, const std::vector<uint8_t>& b) {
        std::ofstream f(p, std::ios::binary);
        f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    };

    /* Root hub usb1 (must be filtered out) */
    fs::create_directories(root / "usb1");
    write_txt(root / "usb1/busnum", "1\n");
    write_txt(root / "usb1/devnum", "1\n");
    write_txt(root / "usb1/idVendor", "1d6b\n");
    write_txt(root / "usb1/idProduct", "0002\n");
    write_txt(root / "usb1/bDeviceClass", "09\n");

    /* 1-1: sslb-like 0x1209:0x0006 with bulk endpoints across 2 interfaces, symlinked under dummy_hcd.0 (V4) */
    fs::path dummy_1_1 = root / "backing" / "dummy_hcd.0" / "usb1" / "1-1";
    fs::create_directories(dummy_1_1);
    fs::create_directory_symlink(dummy_1_1, root / "1-1");
    write_txt(root / "1-1/busnum", "1\n");
    write_txt(root / "1-1/devnum", "2\n");
    write_txt(root / "1-1/idVendor", "1209\n");
    write_txt(root / "1-1/idProduct", "0006\n");
    write_txt(root / "1-1/bDeviceClass", "ff\n");
    write_txt(root / "1-1/bConfigurationValue", "1\n");
    write_txt(root / "1-1/manufacturer", "PeripheralLink Lab\n");
    write_txt(root / "1-1/product", "PL-VSSLB-01\n");
    write_txt(root / "1-1/serial", "PL-VUSB-0001\n");
    write_txt(root / "1-1/speed", "480\n");
    std::vector<uint8_t> sslb_desc = {
        /* Device (18) */
        18, 1, 0x00, 0x02, 0xFF, 0x00, 0x00, 64, 0x09, 0x12, 0x06, 0x00, 0x00, 0x01, 1, 2, 3, 1,
        /* Config (9, total 55) */
        9, 2, 55, 0, 2, 1, 4, 0x80, 50,
        /* Iface 0: SourceSink (bulk OUT 0x01, bulk IN 0x81) */
        9, 4, 0, 0, 2, 0xFF, 0x00, 0x00, 0,
        7, 5, 0x01, 0x02, 0x00, 0x02, 0,
        7, 5, 0x81, 0x02, 0x00, 0x02, 0,
        /* Iface 1: Loopback (bulk OUT 0x02, bulk IN 0x82) */
        9, 4, 1, 0, 2, 0xFF, 0x00, 0x00, 0,
        7, 5, 0x02, 0x02, 0x00, 0x02, 0,
        7, 5, 0x82, 0x02, 0x00, 0x02, 0
    };
    write_bin(root / "1-1/descriptors", sslb_desc);

    /* 1-2: interrupt-only HID 0x1209:0x0003 (must NOT advertise stream capability) */
    fs::create_directories(root / "1-2");
    write_txt(root / "1-2/busnum", "1\n");
    write_txt(root / "1-2/devnum", "3\n");
    write_txt(root / "1-2/idVendor", "1209\n");
    write_txt(root / "1-2/idProduct", "0003\n");
    write_txt(root / "1-2/bDeviceClass", "00\n");
    write_txt(root / "1-2/bConfigurationValue", "1\n");
    write_txt(root / "1-2/product", "PL-VHID-01\n");
    std::vector<uint8_t> hid_desc = {
        18, 1, 0x00, 0x02, 0x00, 0x00, 0x00, 64, 0x09, 0x12, 0x03, 0x00, 0x00, 0x01, 1, 2, 3, 1,
        9, 2, 41, 0, 1, 1, 4, 0x80, 50,
        9, 4, 0, 0, 2, 0x03, 0x00, 0x00, 0,
        9, 0x21, 0x11, 0x01, 0, 1, 0x22, 31, 0,
        7, 5, 0x81, 0x03, 16, 0, 1,
        7, 5, 0x01, 0x03, 16, 0, 1
    };
    write_bin(root / "1-2/descriptors", hid_desc);

    /* 1-3: truncated descriptor should not crash or report false stream capability */
    fs::create_directories(root / "1-3");
    write_txt(root / "1-3/busnum", "1\n");
    write_txt(root / "1-3/devnum", "4\n");
    write_txt(root / "1-3/idVendor", "1209\n");
    write_txt(root / "1-3/idProduct", "0009\n");
    write_txt(root / "1-3/bDeviceClass", "ff\n");
    write_bin(root / "1-3/descriptors", {18, 1, 0x00, 0x02, 0xFF});

    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(407);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    pl::JsonValue filter = pl::JsonValue::object();
    filter["include_virtual"] = false;
    filter["sysfs_root"] = root.string();
    filter["usbfs_root"] = "/dev/bus/usb";

    auto devs = reg.discover_kind("usb", filter);
    CHECK(devs.has_value());
    CHECK(devs->size() == 3);

    bool found_sslb = false;
    bool found_hid = false;
    for (const auto& d : *devs) {
        CHECK(!d.is_virtual);
        CHECK(d.usb_vid != 0x1d6bu);
        CHECK(!d.bindings.empty());
        CHECK(d.bindings[0].driver_binding == "usbfs");
        if (d.usb_pid == 0x0006u) {
            CHECK(d.fidelity == pl::FidelityLevel::V4);
            CHECK(d.bindings[0].fidelity == pl::FidelityLevel::V4);
            found_sslb = true;
            const auto& caps = d.bindings[0].capabilities;
            bool has_stream = std::find(caps.begin(), caps.end(), "stream") != caps.end();
            bool has_ep = std::find(caps.begin(), caps.end(), "usb_endpoint") != caps.end();
            CHECK(has_stream && has_ep);
            CHECK(d.bindings[0].locator == "usbfs:/dev/bus/usb/001/002");
        } else if (d.usb_pid == 0x0003u) {
            CHECK(d.fidelity == pl::FidelityLevel::V0);
            CHECK(d.bindings[0].fidelity == pl::FidelityLevel::V0);
            found_hid = true;
            const auto& caps = d.bindings[0].capabilities;
            bool has_stream = std::find(caps.begin(), caps.end(), "stream") != caps.end();
            bool has_ep = std::find(caps.begin(), caps.end(), "usb_endpoint") != caps.end();
            CHECK(!has_stream && has_ep);
        } else {
            CHECK(d.fidelity == pl::FidelityLevel::V0);
            CHECK(d.bindings[0].fidelity == pl::FidelityLevel::V0);
        }
    }
    CHECK(found_sslb && found_hid);

    std::error_code ec;
    fs::remove_all(root, ec);
}
#endif

void test_winusb_uri_parsing() {
    pl::DiagnosticsBus diag;
    auto hub = pl::SimulationHub::create_default(408);
    pl::ProviderRegistry reg(diag);
    CHECK(reg.register_provider(pl::make_usb_provider_descriptor(hub)).has_value());

    auto ok = reg.parse_uri("usb:winusb:1209:0004?guid={7A4E2F10-9C3B-4D8E-A512-6F8B1C4D9E24}");
    CHECK(ok.has_value());
    if (ok) {
        CHECK(ok->second["access_path"].as_string() == "winusb");
        CHECK(ok->second["vid"].as_int() == 0x1209);
        CHECK(ok->second["pid"].as_int() == 0x0004);
        CHECK(ok->second["interface_guid"].as_string() == "{7A4E2F10-9C3B-4D8E-A512-6F8B1C4D9E24}");
    }
    CHECK(!reg.parse_uri("usb:winusb:1209:0004?guid=not-a-guid").has_value());
    CHECK(!reg.parse_uri("usb:winusb:1209:0004?guid={ZZZZZZZZ-0000-0000-0000-000000000000}").has_value());
    CHECK(pl::fidelity_name(pl::FidelityLevel::V0) == "unverified");
    CHECK(pl::fidelity_name(pl::FidelityLevel::V4) == "V4");
#if defined(_WIN32)
    {
        pl::JsonValue f = pl::JsonValue::object();
        f["include_virtual"] = false;
        auto devs = reg.discover_kind("usb", f);
        CHECK(devs.has_value());
        if (devs) {
            for (const auto& d : *devs) {
                if (d.is_virtual) continue;
                bool is_pl_vusb_cand = (d.usb_vid == 0x1209u && d.usb_pid == 0x0004u);
                if (!is_pl_vusb_cand) {
                    CHECK(pl::fidelity_name(d.fidelity) == "unverified");
                    for (const auto& b : d.bindings) {
                        if (!b.is_virtual) CHECK(pl::fidelity_name(b.fidelity) == "unverified");
                    }
                }
            }
        }
    }
#endif
}

void test_winusb_fidelity_injected_device_tree() {
    auto ok = pl::winusb_check::run_injected_winusb_tree_check(false, false);
    CHECK(ok.ok);
    CHECK(ok.found_pl_vusb && ok.pl_vusb_seen == 1 && ok.pl_vusb_fidelity == "V4");
    CHECK(ok.other_native_checked == 4);

    std::ostringstream sink_dev;
    auto bad_dev = pl::winusb_check::run_injected_winusb_tree_check(true, false, sink_dev);
    CHECK(!bad_dev.ok && bad_dev.failures >= 1);
    CHECK(sink_dev.str().find("expected=unverified") != std::string::npos);

    std::ostringstream sink_bind;
    auto bad_bind = pl::winusb_check::run_injected_winusb_tree_check(false, true, sink_bind);
    CHECK(!bad_bind.ok && bad_bind.failures >= 1);
    CHECK(sink_bind.str().find("non-pl_vusb binding") != std::string::npos);

    if (ok.ok && !bad_dev.ok && !bad_bind.ok) {
        std::cout << "WINUSB_INJECTED_TREE_AND_PLANTED_V4_FAIL_OK other_native_injected_checked="
                  << ok.other_native_checked << "\n";
    }
}

} // namespace

int main() {
    test_usb_printer_class_and_three_access_paths();
    test_usb_classes_and_conformance();
    test_usb_uri_and_cancellation();
    test_winusb_uri_parsing();
    test_winusb_fidelity_injected_device_tree();
#if defined(__linux__)
    test_linux_usbfs_synthetic_sysfs_discovery();
#endif
    if (g_fail > 0) {
        std::cerr << "USB provider tests FAILED (" << g_fail << ")\n";
        return 1;
    }
    std::cout << "USB provider tests PASSED (Printer Class 0x07/0x01/0x02, 3 access paths, dedup, SOFT_RESET stall, post-enum silence, CDC/HID/Vendor/Composite/MSC, Conformance Kit).\n";
    return 0;
}
