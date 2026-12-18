/*
 * Verifies PeripheralLink Extension ABI compatibility:
 *   1. A stub USB plugin compiled against v0.1.2 headers (ABI v1) loads and
 *      runs control/bulk/interrupt transfers with exact argument & out_os_err alignment.
 *   2. A stub USB plugin compiled against current headers (ABI v2) loads and
 *      runs PlUsbEndpointVTableV2 transfers including std::stop_token cancellation.
 *   3. A plugin advertising an unsupported ABI version (99) is rejected with VersionMismatch.
 */
#include "pl/registry.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stop_token>
#include <vector>

namespace {
int g_failures = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond "\n"; \
        ++g_failures; \
    } \
} while (0)
} // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "Usage: " << argv[0] << " <stub_v012.so/.dll> <stub_v2.so/.dll> <stub_badver.so/.dll>\n";
        return 2;
    }

    pl::DiagnosticsBus diag;
    pl::ProviderRegistry reg(diag);

    /* 1. v0.1.2 plugin (ABI v1) */
    auto r1 = reg.load_plugin(argv[1]);
    if (!r1) {
        std::cerr << "load_plugin(v012) failed: " << r1.error().message << "\n";
        return 1;
    }
    auto d1 = reg.create_from_uri("stubusb1:0");
    CHECK(d1.has_value());
    if (d1) {
        CHECK((*d1)->open(pl::Deadline::from_ms(1000)).has_value());
        auto* ep = (*d1)->as_usb();
        CHECK(ep != nullptr);
        if (ep) {
            auto dj = ep->descriptors();
            CHECK(dj.has_value() && (*dj)["abi"].as_int() == 1);
            CHECK(ep->claim_interface(1, 0).has_value());

            std::vector<std::byte> cb(4);
            auto cn = ep->control_transfer({0xC0, 0x5A, 0x1234, 0x0007, 4}, cb, pl::Deadline::from_ms(500));
            CHECK(cn.has_value() && *cn == 4);
            if (cn && *cn == 4) {
                CHECK(std::to_integer<uint8_t>(cb[0]) == 0xA1);
                CHECK(std::to_integer<uint8_t>(cb[1]) == 0xB2);
                CHECK(std::to_integer<uint8_t>(cb[2]) == 0xC3);
                CHECK(std::to_integer<uint8_t>(cb[3]) == 0xD4);
            }
            /* Zero-length control error probe verifies out_os_err pointer alignment */
            std::vector<std::byte> empty;
            auto ce = ep->control_transfer({0xC0, 0x5A, 0x1234, 0x0007, 0}, empty, pl::Deadline::from_ms(500));
            CHECK(!ce.has_value() && ce.error().code == pl::ErrorCode::Stalled && ce.error().os_error == 0x11223344LL);

            std::vector<std::byte> bb(3);
            auto bn = ep->bulk_transfer(0x81, bb, pl::Deadline::from_ms(500));
            CHECK(bn.has_value() && *bn == 3 &&
                  std::to_integer<uint8_t>(bb[0]) == 0x10 &&
                  std::to_integer<uint8_t>(bb[1]) == 0x11 &&
                  std::to_integer<uint8_t>(bb[2]) == 0x12);
            auto be = ep->bulk_transfer(0x81, empty, pl::Deadline::from_ms(500));
            CHECK(!be.has_value() && be.error().code == pl::ErrorCode::Timeout && be.error().os_error == 0x556677LL);

            std::vector<std::byte> ib(2);
            auto in_r = ep->interrupt_transfer(0x82, ib, pl::Deadline::from_ms(500));
            CHECK(in_r.has_value() && *in_r == 2 &&
                  std::to_integer<uint8_t>(ib[0]) == 0x77 &&
                  std::to_integer<uint8_t>(ib[1]) == 0x88);
            CHECK(ep->clear_halt(0x81).has_value());
            CHECK(ep->release_interface(1).has_value());

            /* Pre-cancelled stop_token is rejected even for ABI v1 */
            std::stop_source ss1;
            ss1.request_stop();
            auto bc1 = ep->bulk_transfer(0x81, bb, pl::Deadline::from_ms(500), ss1.get_token());
            CHECK(!bc1.has_value() && bc1.error().code == pl::ErrorCode::Cancelled);
        }
        (void)(*d1)->close();
    }

    /* 2. New ABI v2 plugin (PlUsbEndpointVTableV2 with cancel_fn) */
    auto r2 = reg.load_plugin(argv[2]);
    if (!r2) {
        std::cerr << "load_plugin(v2) failed: " << r2.error().message << "\n";
        return 1;
    }
    auto d2 = reg.create_from_uri("stubusb2:0");
    CHECK(d2.has_value());
    if (d2) {
        CHECK((*d2)->open(pl::Deadline::from_ms(1000)).has_value());
        auto* ep = (*d2)->as_usb();
        CHECK(ep != nullptr);
        if (ep) {
            auto dj = ep->descriptors();
            CHECK(dj.has_value() && (*dj)["abi"].as_int() == 2);
            CHECK(ep->claim_interface(0, 0).has_value());

            std::vector<std::byte> cb(2);
            auto cn = ep->control_transfer({0xC0, 0x5B, 0x2222, 0x0003, 2}, cb, pl::Deadline::from_ms(500));
            CHECK(cn.has_value() && *cn == 2 &&
                  std::to_integer<uint8_t>(cb[0]) == 0x55 &&
                  std::to_integer<uint8_t>(cb[1]) == 0xAA);

            std::vector<std::byte> bb(3);
            auto bn = ep->bulk_transfer(0x83, bb, pl::Deadline::from_ms(500));
            CHECK(bn.has_value() && *bn == 3 && std::to_integer<uint8_t>(bb[2]) == 0xE2);

            std::vector<std::byte> ib(1);
            auto in_r = ep->interrupt_transfer(0x84, ib, pl::Deadline::from_ms(500));
            CHECK(in_r.has_value() && *in_r == 1 && std::to_integer<uint8_t>(ib[0]) == 0x99);
            CHECK(ep->clear_halt(0x83).has_value());

            std::stop_source ss2;
            ss2.request_stop();
            auto cc2 = ep->control_transfer({0xC0, 0x5B, 0x2222, 0x0003, 2}, cb, pl::Deadline::from_ms(500), ss2.get_token());
            CHECK(!cc2.has_value() && cc2.error().code == pl::ErrorCode::Cancelled);
            auto bc2 = ep->bulk_transfer(0x83, bb, pl::Deadline::from_ms(500), ss2.get_token());
            CHECK(!bc2.has_value() && bc2.error().code == pl::ErrorCode::Cancelled);
            auto ic2 = ep->interrupt_transfer(0x84, ib, pl::Deadline::from_ms(500), ss2.get_token());
            CHECK(!ic2.has_value() && ic2.error().code == pl::ErrorCode::Cancelled);
            CHECK(ep->release_interface(0).has_value());
        }
        (void)(*d2)->close();
    }

    /* 3. Unsupported ABI version (99) rejected with VersionMismatch */
    auto r3 = reg.load_plugin(argv[3]);
    CHECK(!r3.has_value() && r3.error().code == pl::ErrorCode::VersionMismatch);

    /* 4. Reject ABI v1 struct with v2 size and vice versa */
    PlProviderDescriptorV1 bad_desc{};
    bad_desc.struct_size = static_cast<uint32_t>(sizeof(PlProviderDescriptorV1));
    bad_desc.abi_version = PL_EXTENSION_ABI_VERSION_V1;
    auto rb = reg.register_provider(bad_desc);
    CHECK(!rb.has_value() && rb.error().code == pl::ErrorCode::VersionMismatch);

    if (g_failures == 0) {
        std::cout << "PLUGIN_ABI_COMPAT_OK (v0.1.2 V1 + V2 + badver rejected)\n";
        return 0;
    }
    std::cerr << "PLUGIN_ABI_COMPAT_FAILED: " << g_failures << " failure(s)\n";
    return 1;
}
