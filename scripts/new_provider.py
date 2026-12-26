#!/usr/bin/env python3
"""
PeripheralLink Transport Provider Scaffolding Generator.

Generates a complete out-of-tree CMake transport provider plugin using ONLY
the public `pl/extension_abi.h` ABI (ABI v2, backwards-compatible with v1).

The generated provider builds cleanly against an unpacked PeripheralLink SDK
release archive via `find_package(PeripheralLink CONFIG REQUIRED)` (or via
`-DPL_SDK_INCLUDE_DIR=<path>/include`), exposes a conforming `stream` device
supporting `@ID?` and binary-transparent `@PUT <name> <len>` (IEEE CRC-32),
enforces URI/config validation, double-open rejection, and cooperative
cancellation, and passes `pl-cli --plugin <lib> verify`.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

CMAKE_TMPL = """cmake_minimum_required(VERSION 3.24)
project(PeripheralLinkProvider_{NAME_CAP} VERSION 0.10.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(PL_SDK_INCLUDE_DIR "" CACHE PATH "Optional override for PeripheralLink public include dir")
if(PL_SDK_INCLUDE_DIR STREQUAL "")
    find_package(PeripheralLink CONFIG REQUIRED)
    set(_pl_inc "")
    if(TARGET PeripheralLink::_peripherallink_lib)
        get_target_property(_pl_inc PeripheralLink::_peripherallink_lib INTERFACE_INCLUDE_DIRECTORIES)
    elseif(TARGET PeripheralLink::peripherallink)
        get_target_property(_pl_inc PeripheralLink::peripherallink INTERFACE_INCLUDE_DIRECTORIES)
    endif()
    set(PL_SDK_INCLUDE_DIR "")
    foreach(_dir IN LISTS _pl_inc)
        if(EXISTS "${{_dir}}/pl/extension_abi.h")
            set(PL_SDK_INCLUDE_DIR "${{_dir}}")
            break()
        endif()
    endforeach()
    if(PL_SDK_INCLUDE_DIR STREQUAL "" AND EXISTS "${{PeripheralLink_DIR}}/../../../include/pl/extension_abi.h")
        set(PL_SDK_INCLUDE_DIR "${{PeripheralLink_DIR}}/../../../include")
    endif()
endif()

if(NOT EXISTS "${{PL_SDK_INCLUDE_DIR}}/pl/extension_abi.h")
    message(FATAL_ERROR
        "Could not locate pl/extension_abi.h. Pass -DCMAKE_PREFIX_PATH=<unpacked-sdk> "
        "or -DPL_SDK_INCLUDE_DIR=<unpacked-sdk>/include."
    )
endif()

add_library(pl_provider_{NAME} SHARED src/{NAME}_provider.cpp)
set_target_properties(pl_provider_{NAME} PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_include_directories(pl_provider_{NAME} PRIVATE "${{PL_SDK_INCLUDE_DIR}}")

if(MSVC)
    target_compile_options(pl_provider_{NAME} PRIVATE /W4 /permissive- /utf-8)
    target_compile_definitions(pl_provider_{NAME} PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(pl_provider_{NAME} PRIVATE -Wall -Wextra -Wpedantic)
endif()
"""

SRC_TMPL = """#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "pl/extension_abi.h"

#if defined(_WIN32)
  #define PL_PLUGIN_EXPORT __declspec(dllexport)
#else
  #define PL_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

namespace {{

static const char* const kSchemes[] = {{ {SCHEMES_INIT} }};
static const char* const kCaps[]    = {{ "device", "stream", nullptr }};
static const char* kSchema =
    R"({{"type":"object","required":["endpoint"],"properties":{{"endpoint":{{"type":"string","minLength":1}}}}}})";

struct ProviderInstance {{
    std::string endpoint;
    bool open{{false}};
    std::vector<uint8_t> rx_buf;
    std::string cmd_line;
    bool in_put{{false}};
    std::string put_name;
    size_t put_expected{{0}};
    std::vector<uint8_t> put_data;
}};

uint32_t crc32_ieee(const uint8_t* data, size_t len) {{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {{
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {{
            uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }}
    }}
    return ~crc;
}}

void append_rx(ProviderInstance* inst, const std::string& s) {{
    inst->rx_buf.insert(inst->rx_buf.end(), s.begin(), s.end());
}}

bool has_ctrl_chars(const char* s) {{
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p; ++p) {{
        if (*p < 0x20u || *p == 0x7Fu) return true;
    }}
    return false;
}}

std::string json_escape(const std::string& in) {{
    std::string out;
    out.reserve(in.size() + 4);
    for (char c : in) {{
        if (c == '\\\\') out += "\\\\\\\\";
        else if (c == '"') out += "\\\\\\"";
        else out.push_back(c);
    }}
    return out;
}}

bool extract_endpoint(const char* json_cfg, std::string& out_ep) {{
    if (!json_cfg) return false;
    const char* key = std::strstr(json_cfg, "\\"endpoint\\"");
    if (!key) return false;
    const char* p = key + 10;
    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') ++p;
    if (*p != ':') return false;
    ++p;
    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') ++p;
    if (*p != '"') return false;
    ++p;
    std::string val;
    while (*p && *p != '"') {{
        if (*p == '\\\\' && *(p + 1)) {{
            ++p;
            val.push_back(*p);
        }} else {{
            if (static_cast<unsigned char>(*p) < 0x20u || static_cast<unsigned char>(*p) == 0x7Fu) {{
                return false;
            }}
            val.push_back(*p);
        }}
        ++p;
    }}
    if (*p != '"' || val.empty()) return false;
    out_ep = std::move(val);
    return true;
}}

void process_line(ProviderInstance* inst, const std::string& line) {{
    if (line == "@ID?") {{
        append_rx(inst, "PL-EXT-{NAME_UPPER} v0.10.0 READY\\r\\n");
        return;
    }}
    if (line.rfind("@PUT ", 0) == 0) {{
        const char* rest = line.c_str() + 5;
        const char* sp = std::strchr(rest, ' ');
        if (sp && sp > rest) {{
            std::string name(rest, static_cast<size_t>(sp - rest));
            char* endp = nullptr;
            unsigned long long expected = std::strtoull(sp + 1, &endp, 10);
            if (endp && *endp == '\\0' && expected <= (16ull * 1024ull * 1024ull)) {{
                if (expected == 0) {{
                    char resp[192];
                    std::snprintf(resp, sizeof(resp), "OK STORED %s 0 00000000\\r\\n", name.c_str());
                    append_rx(inst, resp);
                }} else {{
                    inst->in_put = true;
                    inst->put_name = std::move(name);
                    inst->put_expected = static_cast<size_t>(expected);
                    inst->put_data.clear();
                    inst->put_data.reserve(inst->put_expected);
                }}
                return;
            }}
        }}
        append_rx(inst, "ERR BAD_PUT\\r\\n");
        return;
    }}
    append_rx(inst, "OK ECHO " + line + "\\r\\n");
}}

int32_t p_parse_uri(void*, const char* uri, char* out_json_cfg, size_t* inout_len) {{
    if (!uri || !inout_len || has_ctrl_chars(uri)) return PL_ERR_INVALID_ARG;
    const char* ep = nullptr;
    for (size_t i = 0; kSchemes[i] != nullptr; ++i) {{
        const std::string prefix = std::string(kSchemes[i]) + ":";
        if (std::strncmp(uri, prefix.c_str(), prefix.size()) == 0) {{
            ep = uri + prefix.size();
            break;
        }}
    }}
    if (!ep || *ep == '\\0') return PL_ERR_INVALID_ARG;
    const std::string json = "{{\\"endpoint\\":\\"" + json_escape(ep) + "\\"}}";
    if (json.size() + 1 > *inout_len || !out_json_cfg) {{
        *inout_len = json.size() + 1;
        return PL_ERR_BUFFER_TOO_SMALL;
    }}
    std::memcpy(out_json_cfg, json.c_str(), json.size() + 1);
    *inout_len = json.size();
    return PL_OK;
}}

int32_t p_validate_config(void*, const char* json_cfg, char* err_buf, size_t err_cap) {{
    std::string ep;
    if (!extract_endpoint(json_cfg, ep)) {{
        if (err_buf && err_cap > 0) {{
            std::snprintf(err_buf, err_cap, "Config requires non-empty string field 'endpoint'");
        }}
        return PL_ERR_SCHEMA_INVALID;
    }}
    return PL_OK;
}}

int32_t p_create(void*, const char* json_cfg, PlTransportHandle* out) {{
    if (!out) return PL_ERR_INVALID_ARG;
    std::string ep;
    if (!extract_endpoint(json_cfg, ep)) return PL_ERR_SCHEMA_INVALID;
    auto* inst = new ProviderInstance();
    inst->endpoint = std::move(ep);
    *out = inst;
    return PL_OK;
}}

void p_destroy(void*, PlTransportHandle h) {{
    delete static_cast<ProviderInstance*>(h);
}}

int32_t p_open(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {{
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    if (inst->open) return PL_ERR_ALREADY_OPEN;
    inst->open = true;
    inst->rx_buf.clear();
    inst->cmd_line.clear();
    inst->in_put = false;
    inst->put_data.clear();
    inst->put_expected = 0;
    return PL_OK;
}}

int32_t p_close(PlTransportHandle h) {{
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    inst->open = false;
    inst->rx_buf.clear();
    inst->cmd_line.clear();
    inst->in_put = false;
    inst->put_data.clear();
    inst->put_expected = 0;
    return PL_OK;
}}

int32_t p_reset(PlTransportHandle h, uint32_t, int64_t*) {{
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    inst->rx_buf.clear();
    inst->cmd_line.clear();
    inst->in_put = false;
    inst->put_data.clear();
    inst->put_expected = 0;
    return PL_OK;
}}

int32_t p_info(PlTransportHandle h, char* out, size_t* len) {{
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst || !len) return PL_ERR_INVALID_ARG;
    const std::string j =
        "{{\\"display_name\\":\\"{NAME} device (" + json_escape(inst->endpoint) + ")\\",\\"fidelity\\":\\"V1\\"}}";
    if (j.size() + 1 > *len || !out) {{
        *len = j.size() + 1;
        return PL_ERR_BUFFER_TOO_SMALL;
    }}
    std::memcpy(out, j.c_str(), j.size() + 1);
    *len = j.size();
    return PL_OK;
}}

int32_t p_state(PlTransportHandle h) {{
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst) return 0;
    return inst->open ? 1 : 0;
}}

int32_t s_write(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {{
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst || !out_written) return PL_ERR_INVALID_ARG;
    if (!inst->open) return PL_ERR_NOT_OPEN;
    for (size_t i = 0; i < len; ++i) {{
        if (inst->in_put) {{
            inst->put_data.push_back(data[i]);
            if (inst->put_data.size() == inst->put_expected) {{
                const uint32_t crc = crc32_ieee(inst->put_data.data(), inst->put_data.size());
                char resp[256];
                std::snprintf(resp, sizeof(resp), "OK STORED %s %zu %08X\\r\\n",
                              inst->put_name.c_str(), inst->put_expected, crc);
                append_rx(inst, resp);
                inst->in_put = false;
                inst->put_data.clear();
                inst->put_expected = 0;
                inst->put_name.clear();
            }}
        }} else {{
            const char c = static_cast<char>(data[i]);
            if (c == '\\n') {{
                if (!inst->cmd_line.empty() && inst->cmd_line.back() == '\\r') {{
                    inst->cmd_line.pop_back();
                }}
                process_line(inst, inst->cmd_line);
                inst->cmd_line.clear();
            }} else {{
                inst->cmd_line.push_back(c);
            }}
        }}
    }}
    *out_written = len;
    return PL_OK;
}}

int32_t s_read(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
               uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {{
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst || !out_read) return PL_ERR_INVALID_ARG;
    if (!inst->open) return PL_ERR_NOT_OPEN;
    if (inst->rx_buf.empty()) {{
        *out_read = 0;
        return PL_ERR_TIMEOUT;
    }}
    const size_t n = std::min(cap, inst->rx_buf.size());
    std::memcpy(buf, inst->rx_buf.data(), n);
    inst->rx_buf.erase(inst->rx_buf.begin(), inst->rx_buf.begin() + static_cast<std::ptrdiff_t>(n));
    *out_read = n;
    return PL_OK;
}}

int32_t s_drain(PlTransportHandle h, uint32_t, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t*) {{
    if (cancel_fn && cancel_fn(cancel_ctx)) return PL_ERR_CANCELLED;
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    return inst->open ? PL_OK : PL_ERR_NOT_OPEN;
}}

int32_t s_flush(PlTransportHandle h, int64_t*) {{
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst) return PL_ERR_INVALID_ARG;
    return inst->open ? PL_OK : PL_ERR_NOT_OPEN;
}}

int32_t s_available(PlTransportHandle h, size_t* out_bytes) {{
    auto* inst = static_cast<ProviderInstance*>(h);
    if (!inst || !out_bytes) return PL_ERR_INVALID_ARG;
    *out_bytes = inst->rx_buf.size();
    return PL_OK;
}}

static const PlDeviceVTableV1 kDevVt = {{ &p_open, &p_close, &p_reset, &p_info, &p_state }};
static const PlStreamVTableV1 kStreamVt = {{ &s_write, &s_read, &s_drain, &s_flush, &s_available }};

}} // namespace

extern "C" PL_PLUGIN_EXPORT int32_t pl_provider_v1_init(const PlHostApiV1* host_api, PlProviderDescriptorV1* out) {{
    if (!host_api || !out) return PL_ERR_INVALID_ARG;
    if (host_api->struct_size < sizeof(PlHostApiV1) ||
        host_api->abi_version != PL_EXTENSION_ABI_VERSION) {{
        return PL_ERR_VERSION_MISMATCH;
    }}
    std::memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(PlProviderDescriptorV1);
    out->abi_version = PL_EXTENSION_ABI_VERSION;
    out->provider_id = "io.github.mkduncan.peripherallink.ext.{NAME}";
    out->transport_kind = "{NAME}";
    out->display_name = "{NAME_CAP} Custom Transport Provider";
    out->version = "0.10.0";
    out->uri_schemes = kSchemes;
    out->capabilities = kCaps;
    out->config_schema_json = kSchema;
    out->supported_fidelity_mask = PL_FIDELITY_V1;
    out->parse_uri = &p_parse_uri;
    out->validate_config = &p_validate_config;
    out->create_instance = &p_create;
    out->destroy_instance = &p_destroy;
    out->device_vtable = &kDevVt;
    out->stream_vtable = &kStreamVt;
    return PL_OK;
}}
"""


def generate_provider(name_raw: str, scheme_raw: str | None, out_dir: str) -> tuple[int, str]:
    name = name_raw.lower()
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name):
        return 2, f"ERROR: invalid provider name '{name}' (must match [a-z][a-z0-9_]{{0,31}})"
    scheme = (scheme_raw if scheme_raw is not None else name).lower()
    if not re.fullmatch(r"[a-z][a-z0-9+.-]{0,31}", scheme):
        return 2, f"ERROR: invalid scheme '{scheme}' (must match [a-z][a-z0-9+.-]{{0,31}})"
    name_cap = name.capitalize()
    name_upper = name.upper()
    if scheme.startswith("sim-"):
        schemes_init = f'"{scheme}", nullptr'
    else:
        schemes_init = f'"{scheme}", "sim-{scheme}", nullptr'
    proj_dir = os.path.join(out_dir, f"PeripheralLink-Provider-{name_cap}")
    os.makedirs(os.path.join(proj_dir, "src"), exist_ok=True)
    with open(os.path.join(proj_dir, "CMakeLists.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(CMAKE_TMPL.format(NAME=name, NAME_CAP=name_cap))
    with open(os.path.join(proj_dir, "src", f"{name}_provider.cpp"), "w", encoding="utf-8", newline="\n") as f:
        f.write(SRC_TMPL.format(NAME=name, NAME_CAP=name_cap, NAME_UPPER=name_upper, SCHEME=scheme, SCHEMES_INIT=schemes_init))
    return 0, proj_dir


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="pl_new_prov_selftest_") as td:
        # 1. Valid generation
        rc, proj_str = generate_provider("sample", None, td)
        if rc != 0:
            print(f"SELF-TEST FAIL: valid sample failed: {proj_str}", file=sys.stderr)
            return 1
        proj = Path(proj_str)
        cmake_p = proj / "CMakeLists.txt"
        src_p = proj / "src" / "sample_provider.cpp"
        if not cmake_p.is_file() or not src_p.is_file():
            print("SELF-TEST FAIL: missing generated CMakeLists.txt or sample_provider.cpp", file=sys.stderr)
            return 1
        cmake_txt = cmake_p.read_text(encoding="utf-8")
        src_txt = src_p.read_text(encoding="utf-8")
        for needle in (
            "set(CMAKE_CXX_STANDARD 17)",
            "find_package(PeripheralLink CONFIG REQUIRED)",
            "${PeripheralLink_DIR}/../../../include/pl/extension_abi.h",
            "add_library(pl_provider_sample SHARED src/sample_provider.cpp)",
        ):
            if needle not in cmake_txt:
                print(f"SELF-TEST FAIL: CMakeLists.txt missing {needle!r}", file=sys.stderr)
                return 1
        for needle in (
            "#include <cstddef>",
            '#include "pl/extension_abi.h"',
            "PL_EXTENSION_ABI_VERSION",
            "PL_ERR_VERSION_MISMATCH",
            "sim-sample",
            "pl_provider_v1_init",
            "if (inst->open) return PL_ERR_ALREADY_OPEN;",
            "crc32_ieee",
            "PL_ERR_CANCELLED",
        ):
            if needle not in src_txt:
                print(f"SELF-TEST FAIL: sample_provider.cpp missing {needle!r}", file=sys.stderr)
                return 1

        # 2. Invalid names must fail
        for bad_name in ("1bad", "a-b", "a/b", ""):
            brc, _ = generate_provider(bad_name, None, td)
            if brc == 0:
                print(f"SELF-TEST FAIL: invalid name {bad_name!r} unexpectedly succeeded", file=sys.stderr)
                return 1

        # 3. Invalid schemes must fail
        for bad_scheme in ("1bad", "bad_scheme", "bad/scheme", ""):
            brc, _ = generate_provider("okname", bad_scheme, td)
            if brc == 0:
                print(f"SELF-TEST FAIL: invalid scheme {bad_scheme!r} unexpectedly succeeded", file=sys.stderr)
                return 1

    print(
        "NEW_PROVIDER_SELF_TEST_OK "
        "(valid_sample=pass, invalid_names=4_rejected, invalid_schemes=4_rejected)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Scaffold a new out-of-tree PeripheralLink transport provider")
    ap.add_argument("name", nargs="?", help="Lowercase provider name (e.g. gpib, can, rfc2217)")
    ap.add_argument("--scheme", help="URI scheme (defaults to name)")
    ap.add_argument("--out-dir", default=".", help="Parent directory to create plugin project in")
    ap.add_argument("--self-test", action="store_true", help="Run generator validation self-test")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.name:
        ap.error("name is required unless --self-test is passed")
    rc, msg = generate_provider(args.name, args.scheme, args.out_dir)
    if rc != 0:
        print(msg, file=sys.stderr)
        return rc
    print(f"Generated out-of-tree provider scaffold at: {msg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
