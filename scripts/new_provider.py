#!/usr/bin/env python3
"""
PeripheralLink Transport Provider Scaffolding Generator.
Generates a complete out-of-tree CMake transport provider plugin using ONLY
the public `pl/extension_abi.h` ABI.
"""
import argparse
import os
import sys

CMAKE_TMPL = """cmake_minimum_required(VERSION 3.24)
project(PeripheralLinkProvider_{NAME_CAP} VERSION 0.4.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 23)
set(PL_SDK_INCLUDE_DIR "${{CMAKE_CURRENT_SOURCE_DIR}}/../PeripheralLink/include" CACHE PATH "PeripheralLink public include dir")
add_library(pl_provider_{NAME} SHARED src/{NAME}_provider.cpp)
target_include_directories(pl_provider_{NAME} PRIVATE "${{PL_SDK_INCLUDE_DIR}}")
"""

SRC_TMPL = """#include <cstring>
#include "pl/extension_abi.h"

#if defined(_WIN32)
  #define PL_PLUGIN_EXPORT __declspec(dllexport)
#else
  #define PL_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

static const char* const kSchemes[] = {{ "{SCHEME}", nullptr }};
static const char* const kCaps[]    = {{ "device", "stream", nullptr }};
static const char* kSchema = R"({{"type":"object","required":["endpoint"],"properties":{{"endpoint":{{"type":"string","minLength":1}}}}}})";

static int32_t p_open(PlTransportHandle, uint32_t, PlCancelCheckFn, void*, int64_t*) {{ return PL_OK; }}
static int32_t p_close(PlTransportHandle) {{ return PL_OK; }}
static int32_t p_reset(PlTransportHandle, uint32_t, int64_t*) {{ return PL_OK; }}
static int32_t p_info(PlTransportHandle, char* out, size_t* len) {{
    const char* j = "{{\\"display_name\\":\\"{NAME} device\\"}}";
    size_t n = std::strlen(j);
    if (n + 1 > *len) {{ *len = n + 1; return PL_ERR_BUFFER_TOO_SMALL; }}
    std::memcpy(out, j, n + 1); *len = n; return PL_OK;
}}
static int32_t p_state(PlTransportHandle) {{ return 1; }}
static int32_t p_create(void*, const char*, PlTransportHandle* out) {{ *out = reinterpret_cast<void*>(1); return PL_OK; }}
static void    p_destroy(void*, PlTransportHandle) {{}}
static const PlDeviceVTableV1 kDevVt = {{ &p_open, &p_close, &p_reset, &p_info, &p_state }};

extern "C" PL_PLUGIN_EXPORT int32_t pl_provider_v1_init(const PlHostApiV1*, PlProviderDescriptorV1* out) {{
    if (!out) return PL_ERR_INVALID_ARG;
    std::memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(PlProviderDescriptorV1);
    out->abi_version = PL_EXTENSION_ABI_VERSION;
    out->provider_id = "io.github.mkduncan.peripherallink.ext.{NAME}";
    out->transport_kind = "{NAME}";
    out->display_name = "{NAME_CAP} Custom Transport Provider";
    out->version = "0.4.0";
    out->uri_schemes = kSchemes;
    out->capabilities = kCaps;
    out->config_schema_json = kSchema;
    out->supported_fidelity_mask = PL_FIDELITY_V1;
    out->create_instance = &p_create;
    out->destroy_instance = &p_destroy;
    out->device_vtable = &kDevVt;
    return PL_OK;
}}
"""

def main():
    ap = argparse.ArgumentParser(description="Scaffold a new out-of-tree PeripheralLink transport provider")
    ap.add_argument("name", help="Lowercase provider name (e.g. gpib, can, rfc2217)")
    ap.add_argument("--scheme", help="URI scheme (defaults to name)")
    ap.add_argument("--out-dir", default=".", help="Parent directory to create plugin project in")
    args = ap.parse_args()
    name = args.name.lower()
    scheme = (args.scheme or name).lower()
    name_cap = name.capitalize()
    proj_dir = os.path.join(args.out_dir, f"PeripheralLink-Provider-{name_cap}")
    os.makedirs(os.path.join(proj_dir, "src"), exist_ok=True)
    with open(os.path.join(proj_dir, "CMakeLists.txt"), "w", encoding="utf-8") as f:
        f.write(CMAKE_TMPL.format(NAME=name, NAME_CAP=name_cap))
    with open(os.path.join(proj_dir, "src", f"{name}_provider.cpp"), "w", encoding="utf-8") as f:
        f.write(SRC_TMPL.format(NAME=name, NAME_CAP=name_cap, SCHEME=scheme))
    print(f"Generated out-of-tree provider scaffold at: {proj_dir}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
