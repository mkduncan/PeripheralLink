/*
 * Stub plugin reporting an unknown ABI version (99) to verify the registry
 * refuses incompatible plugins with PL_ERR_VERSION_MISMATCH.
 */
#include "pl/extension_abi.h"

#include <string.h>

#if defined(_WIN32)
#define STUB_EXPORT __declspec(dllexport)
#else
#define STUB_EXPORT __attribute__((visibility("default")))
#endif

STUB_EXPORT int32_t pl_provider_v1_init(const PlHostApiV1* host_api, PlProviderDescriptorV1* out_desc) {
    if (!host_api || !out_desc) return PL_ERR_INVALID_ARG;
    memset(out_desc, 0, sizeof(*out_desc));
    out_desc->struct_size = (uint32_t)sizeof(PlProviderDescriptorV1);
    out_desc->abi_version = UINT32_C(99);
    return PL_OK;
}
