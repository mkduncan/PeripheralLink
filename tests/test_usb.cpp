#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "pl/capabilities.hpp"
#include "pl/conformance_kit.hpp"
#include "pl/diagnostics.hpp"
#include "pl/providers.hpp"
#include "pl/registry.hpp"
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

} // namespace

int main() {
    test_usb_printer_class_and_three_access_paths();
    test_usb_classes_and_conformance();
    if (g_fail > 0) {
        std::cerr << "USB provider tests FAILED (" << g_fail << ")\n";
        return 1;
    }
    std::cout << "USB provider tests PASSED (Printer Class 0x07/0x01/0x02, 3 access paths, dedup, SOFT_RESET stall, post-enum silence, CDC/HID/Vendor/Composite/MSC, Conformance Kit).\n";
    return 0;
}
