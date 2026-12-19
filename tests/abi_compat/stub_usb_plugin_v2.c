/*
 * Stub USB provider plugin compiled against current include/pl/extension_abi.h
 * (ABI v2) supplying PlUsbEndpointVTableV2 (cancel-aware USB signatures).
 */
#include "pl/extension_abi.h"

#include <string.h>

#if PL_EXTENSION_ABI_VERSION != 2
#error "stub_usb_plugin_v2.c must be compiled against ABI v2 headers"
#endif

#if defined(_WIN32)
#define STUB_EXPORT __declspec(dllexport)
#else
#define STUB_EXPORT __attribute__((visibility("default")))
#endif

static int g_handle = 0x202;
static const char* const kSchemes[] = {"stubusb2", NULL};
static const char* const kCaps[] = {"device", "usb_endpoint", NULL};

static int32_t stub_open(PlTransportHandle h, uint32_t deadline_ms,
                         PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    (void)h; (void)deadline_ms; (void)cancel_fn; (void)cancel_ctx; (void)out_os_err;
    return PL_OK;
}
static int32_t stub_close(PlTransportHandle h) { (void)h; return PL_OK; }
static int32_t stub_get_info(PlTransportHandle h, char* out, size_t* len) {
    const char* j = "{\"display_name\":\"StubUSB-v2\",\"fidelity\":\"V1\"}";
    size_t n = strlen(j);
    (void)h;
    if (*len < n + 1) { *len = n + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    memcpy(out, j, n + 1);
    *len = n;
    return PL_OK;
}
static int32_t stub_get_state(PlTransportHandle h) { (void)h; return 1; }

static int32_t stub_desc(PlTransportHandle h, char* out, size_t* len) {
    const char* j = "{\"abi\":2,\"idVendor\":4617}";
    size_t n = strlen(j);
    (void)h;
    if (*len < n + 1) { *len = n + 1; return PL_ERR_BUFFER_TOO_SMALL; }
    memcpy(out, j, n + 1);
    *len = n;
    return PL_OK;
}
static int32_t stub_claim(PlTransportHandle h, uint8_t iface, uint8_t alt) {
    (void)h; return (iface == 0 && alt == 0) ? PL_OK : PL_ERR_INVALID_ARG;
}
static int32_t stub_release(PlTransportHandle h, uint8_t iface) {
    (void)h; return (iface == 0) ? PL_OK : PL_ERR_INVALID_ARG;
}
static int32_t stub_ctrl_v2(PlTransportHandle h, uint8_t bm, uint8_t req,
                            uint16_t wval, uint16_t widx,
                            uint8_t* data, uint16_t wlen, size_t* out_actual,
                            uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx,
                            int64_t* out_os_err) {
    (void)h;
    if (!cancel_fn || !out_os_err || deadline_ms == 0) return PL_ERR_PROTOCOL;
    if (cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    if (bm != 0xC0 || req != 0x5B || wval != 0x2222 || widx != 0x0003) return PL_ERR_PROTOCOL;
    if (wlen < 2 || !data || !out_actual) return PL_ERR_INVALID_ARG;
    data[0] = 0x55; data[1] = 0xAA;
    *out_actual = 2;
    *out_os_err = 0;
    return PL_OK;
}
static int32_t stub_bulk_v2(PlTransportHandle h, uint8_t ep, uint8_t* data, size_t len,
                            size_t* out_actual, uint32_t deadline_ms,
                            PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    size_t i;
    (void)h;
    if (ep != 0x83 || !cancel_fn || !out_os_err || !out_actual || deadline_ms == 0) return PL_ERR_PROTOCOL;
    if (cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    for (i = 0; i < len; ++i) data[i] = (uint8_t)(0xE0u + i);
    *out_actual = len;
    *out_os_err = 0;
    return PL_OK;
}
static int32_t stub_intr_v2(PlTransportHandle h, uint8_t ep, uint8_t* data, size_t len,
                            size_t* out_actual, uint32_t deadline_ms,
                            PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err) {
    (void)h;
    if (ep != 0x84 || !cancel_fn || !out_os_err || !out_actual || deadline_ms == 0) return PL_ERR_PROTOCOL;
    if (cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    if (len < 1) return PL_ERR_INVALID_ARG;
    data[0] = 0x99;
    *out_actual = 1;
    *out_os_err = 0;
    return PL_OK;
}
static int32_t stub_clear_halt(PlTransportHandle h, uint8_t ep, int64_t* out_os_err) {
    (void)h;
    if (out_os_err) *out_os_err = 0;
    return (ep == 0x83) ? PL_OK : PL_ERR_INVALID_ARG;
}

static int32_t stub_parse_uri(void* ctx, const char* uri, char* out, size_t* len) {
    const char* j = "{}";
    (void)ctx; (void)uri;
    if (*len < 3) { *len = 3; return PL_ERR_BUFFER_TOO_SMALL; }
    memcpy(out, j, 3);
    *len = 2;
    return PL_OK;
}
static int32_t stub_validate(void* ctx, const char* cfg, char* err, size_t cap) {
    (void)ctx; (void)cfg; (void)err; (void)cap; return PL_OK;
}
static int32_t stub_create(void* ctx, const char* cfg, PlTransportHandle* h) {
    (void)ctx; (void)cfg; *h = &g_handle; return PL_OK;
}
static void stub_destroy(void* ctx, PlTransportHandle h) { (void)ctx; (void)h; }

static const PlDeviceVTableV1 kDevVt = {stub_open, stub_close, NULL, stub_get_info, stub_get_state};
static const PlUsbEndpointVTableV2 kUsbVtV2 = {
    (uint32_t)sizeof(PlUsbEndpointVTableV2), 0u,
    stub_desc, stub_claim, stub_release, stub_ctrl_v2, stub_bulk_v2, stub_intr_v2, stub_clear_halt
};

STUB_EXPORT int32_t pl_provider_v1_init(const PlHostApiV1* host_api, PlProviderDescriptorV1* out_desc) {
    if (!host_api || !out_desc) return PL_ERR_INVALID_ARG;
    if (host_api->abi_version != PL_EXTENSION_ABI_VERSION || host_api->struct_size < sizeof(PlHostApiV1)) {
        return PL_ERR_VERSION_MISMATCH;
    }
    memset(out_desc, 0, sizeof(*out_desc));
    out_desc->struct_size = (uint32_t)sizeof(PlProviderDescriptorV1);
    out_desc->abi_version = PL_EXTENSION_ABI_VERSION;
    out_desc->provider_id = "io.github.mkduncan.peripherallink.test.stubusb_v2";
    out_desc->transport_kind = "stubusb2";
    out_desc->display_name = "Stub USB v2";
    out_desc->version = "0.4.0";
    out_desc->uri_schemes = kSchemes;
    out_desc->capabilities = kCaps;
    out_desc->config_schema_json = "{\"type\":\"object\"}";
    out_desc->supported_fidelity_mask = PL_FIDELITY_V1;
    out_desc->parse_uri = stub_parse_uri;
    out_desc->validate_config = stub_validate;
    out_desc->create_instance = stub_create;
    out_desc->destroy_instance = stub_destroy;
    out_desc->device_vtable = &kDevVt;
    out_desc->usb_vtable_v2 = &kUsbVtV2;
    return PL_OK;
}
