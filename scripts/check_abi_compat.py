#!/usr/bin/env python3
"""
Compiler-verified ABI compatibility checker for PeripheralLink public C headers:
  - include/pl/c_api.h
  - include/pl/extension_abi.h

Compares candidate headers against a baseline git ref (default: v0.5.0) using
two independent compiler-verified layers:
  Layer A (Clang JSON AST, when clang is available / required via --require-clang):
    Verifies every baseline function signature, typedef, enum/constant, and
    struct field list (including vtable callback parameter/return types).
    Unversioned structs (first field != struct_size) cannot change field count.
    Versioned structs (first field == struct_size) may only append fields.
  Layer B (Compiled C11 layout/macro probe + consumer signature compile check):
    Compiles and runs a C11 probe against both baseline and candidate headers
    checking exact values of PL_* macros, enum constants, typedef sizeof/alignof,
    and struct sizeof/alignof plus every baseline field offsetof and sizeof.
    Also compiles a C11 consumer TU binding every baseline PL_C_API function to
    a function pointer of its exact baseline signature.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ABI_HEADERS = ("c_api.h", "extension_abi.h")
SKIP_MACROS = {"PL_C_API_H", "PL_EXTENSION_ABI_H", "PL_C_API"}


def norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())


def canonical_type(node: dict) -> str:
    t = node.get("type") or {}
    raw = t.get("desugaredQualType") or t.get("qualType") or ""
    return norm_ws(raw)


def find_compiler(requested: Optional[str], require_clang: bool) -> Tuple[str, bool]:
    """Return (compiler_exe, is_msvc)."""
    if requested:
        is_msvc = Path(requested).stem.lower() == "cl"
        if require_clang and "clang" not in Path(requested).name.lower():
            raise RuntimeError(f"--require-clang specified but --compiler={requested!r} is not clang")
        return requested, is_msvc
    candidates = ["clang-19", "clang"] if require_clang else ["clang-19", "clang", "gcc", "cc", "cl"]
    for c in candidates:
        path = shutil.which(c)
        if path:
            return path, (Path(path).stem.lower() == "cl")
    if require_clang:
        raise RuntimeError("No clang compiler found (required by --require-clang)")
    raise RuntimeError("No C compiler found (tried clang-19, clang, gcc, cc, cl)")


def compiler_is_clang(exe: str) -> bool:
    return "clang" in Path(exe).name.lower()


def extract_baseline_headers(repo_root: Path, baseline_ref: str, dest_inc_dir: Path) -> None:
    pl_dir = dest_inc_dir / "pl"
    pl_dir.mkdir(parents=True, exist_ok=True)
    for name in ABI_HEADERS:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"{baseline_ref}:include/pl/{name}"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to extract {baseline_ref}:include/pl/{name}: {res.stderr.strip()}"
            )
        (pl_dir / name).write_text(res.stdout, encoding="utf-8", newline="\n")


def copy_candidate_headers(cand_inc_dir: Path, dest_inc_dir: Path) -> None:
    pl_dir = dest_inc_dir / "pl"
    pl_dir.mkdir(parents=True, exist_ok=True)
    for name in ABI_HEADERS:
        src = cand_inc_dir / "pl" / name
        if not src.is_file():
            raise RuntimeError(f"Missing candidate header: {src}")
        (pl_dir / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def parse_header_metadata(inc_dir: Path) -> dict:
    """Lightweight C header extractor for macros, enums, structs, typedefs, and PL_C_API prototypes."""
    macros: Dict[str, str] = {}
    enums: Dict[str, List[str]] = {}
    structs: Dict[str, List[str]] = {}
    typedefs: List[str] = []
    functions: List[Tuple[str, str, str]] = []  # (name, return_type, params)

    for hdr in ABI_HEADERS:
        raw = (inc_dir / "pl" / hdr).read_text(encoding="utf-8")
        # Macros (must inspect before comment stripping or after single-line comment strip)
        for line in raw.splitlines():
            m = re.match(r"^\s*#define\s+(PL_[A-Z0-9_]+)\s+(.+?)\s*$", line)
            if not m:
                continue
            name, val = m.group(1), m.group(2)
            if name in SKIP_MACROS or "(" in name:
                continue
            val = re.sub(r"/\*.*?\*/", "", val).strip()
            if val.startswith('"') and val.endswith('"'):
                macros[name] = "string"
            else:
                macros[name] = "uint"

        clean = strip_comments(raw)

        # Enums: typedef enum PlFoo { ... } PlFoo;
        for m in re.finditer(r"typedef\s+enum\s+(Pl\w+)\s*\{([^}]*)\}\s*\1\s*;", clean, flags=re.S):
            ename, body = m.group(1), m.group(2)
            consts: List[str] = []
            for item in body.split(","):
                item = item.strip()
                if not item:
                    continue
                cm = re.match(r"([A-Za-z_]\w*)", item)
                if cm:
                    consts.append(cm.group(1))
            enums[ename] = consts

        # Structs: typedef struct PlFoo { ... } PlFoo;
        for m in re.finditer(r"typedef\s+struct\s+(Pl\w+)\s*\{([^}]*)\}\s*\1\s*;", clean, flags=re.S):
            sname, body = m.group(1), m.group(2)
            fields: List[str] = []
            for stmt in body.split(";"):
                stmt = norm_ws(stmt)
                if not stmt:
                    continue
                # Function pointer field: ret (*name)(args)
                fm = re.search(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\(", stmt)
                if fm:
                    fields.append(fm.group(1))
                    continue
                # Regular field: type name
                rm = re.search(r"([A-Za-z_]\w*)\s*$", stmt)
                if rm:
                    fields.append(rm.group(1))
            structs[sname] = fields

        # Non-struct/non-enum typedefs of interest
        for m in re.finditer(r"typedef\s+[^;{}]+\b((?:Pl|pl_)\w+)\s*(?:\([^;{}]*\))?\s*;", clean):
            tname = m.group(1)
            if tname not in structs and tname not in enums and tname not in typedefs:
                # Filter out function-pointer typedefs matched awkwardly; include exact ones
                typedefs.append(tname)

        # Function-pointer typedefs: typedef ret (*PlName)(...);
        for m in re.finditer(r"typedef\s+[^;]+\(\s*\*\s*(Pl\w+)\s*\)\s*\([^;]*\)\s*;", clean):
            tname = m.group(1)
            if tname not in typedefs:
                typedefs.append(tname)

        # PL_C_API function prototypes
        for m in re.finditer(r"\bPL_C_API\s+([^;(]+?)\b(pl_[a-zA-Z0-9_]+)\s*\(([^)]*)\)\s*;", clean, flags=re.S):
            ret = norm_ws(m.group(1))
            fname = m.group(2)
            params = norm_ws(m.group(3))
            functions.append((fname, ret, params))

    return {
        "macros": macros,
        "enums": enums,
        "structs": structs,
        "typedefs": typedefs,
        "functions": functions,
    }


def dump_clang_ast(clang_exe: str, inc_dir: Path, tmp_dir: Path, label: str) -> dict:
    tu = tmp_dir / f"ast_{label}.c"
    tu.write_text('#include "pl/c_api.h"\n#include "pl/extension_abi.h"\n', encoding="utf-8", newline="\n")
    res = subprocess.run(
        [
            clang_exe, "-x", "c", "-std=c11", "-fsyntax-only",
            "-Xclang", "-ast-dump=json", "-I", str(inc_dir), str(tu),
        ],
        capture_output=True,
        text=True,
        cwd=str(tmp_dir),
    )
    if res.returncode != 0:
        raise RuntimeError(f"Clang AST dump failed for {label}:\n{res.stderr}")
    data = json.loads(res.stdout)

    functions: Dict[str, str] = {}
    typedefs: Dict[str, str] = {}
    enums: Dict[str, List[str]] = {}
    structs: Dict[str, List[Tuple[str, str]]] = {}

    for node in data.get("inner", []):
        kind = node.get("kind")
        name = node.get("name") or ""
        if kind == "FunctionDecl" and name.startswith("pl_"):
            functions[name] = canonical_type(node)
        elif kind == "TypedefDecl" and (name.startswith("Pl") or name.startswith("pl_")):
            typedefs[name] = canonical_type(node)
        elif kind == "EnumDecl" and name.startswith("Pl"):
            consts = [c["name"] for c in node.get("inner", []) if c.get("kind") == "EnumConstantDecl" and "name" in c]
            if consts:
                enums[name] = consts
        elif kind == "RecordDecl" and node.get("tagUsed") == "struct" and node.get("completeDefinition") and name.startswith("Pl"):
            fields = [
                (f["name"], canonical_type(f))
                for f in node.get("inner", [])
                if f.get("kind") == "FieldDecl" and "name" in f
            ]
            if fields:
                structs[name] = fields

    if len(functions) < 20 or len(enums) < 2 or len(structs) < 10 or len(typedefs) < 6:
        raise RuntimeError(
            f"Unexpectedly small AST surface for {label}: "
            f"functions={len(functions)} enums={len(enums)} structs={len(structs)} typedefs={len(typedefs)}"
        )
    return {
        "functions": functions,
        "typedefs": typedefs,
        "enums": enums,
        "structs": structs,
    }


def compare_ast(base: dict, cand: dict) -> List[str]:
    errs: List[str] = []

    for fname, btype in sorted(base["functions"].items()):
        if fname not in cand["functions"]:
            errs.append(f"AST: removed function {fname}")
        elif cand["functions"][fname] != btype:
            errs.append(f"AST: function {fname} signature changed: '{btype}' -> '{cand['functions'][fname]}'")

    for tname, btype in sorted(base["typedefs"].items()):
        if tname not in cand["typedefs"]:
            errs.append(f"AST: removed typedef {tname}")
        elif cand["typedefs"][tname] != btype:
            errs.append(f"AST: typedef {tname} changed: '{btype}' -> '{cand['typedefs'][tname]}'")

    for ename, bconsts in sorted(base["enums"].items()):
        if ename not in cand["enums"]:
            errs.append(f"AST: removed enum {ename}")
            continue
        cconsts = set(cand["enums"][ename])
        for c in bconsts:
            if c not in cconsts:
                errs.append(f"AST: removed enum constant {ename}::{c}")

    for sname, bfields in sorted(base["structs"].items()):
        if sname not in cand["structs"]:
            errs.append(f"AST: removed struct {sname}")
            continue
        cfields = cand["structs"][sname]
        versioned = (bfields[0][0] == "struct_size")
        if len(cfields) < len(bfields):
            errs.append(f"AST: struct {sname} shrank from {len(bfields)} to {len(cfields)} fields")
            continue
        if not versioned and len(cfields) != len(bfields):
            errs.append(
                f"AST: unversioned struct {sname} field count changed from {len(bfields)} to {len(cfields)}"
            )
        for i, (bname, btype) in enumerate(bfields):
            cname, ctype = cfields[i]
            if cname != bname or ctype != btype:
                errs.append(
                    f"AST: struct {sname} field[{i}] changed: '{bname}: {btype}' -> '{cname}: {ctype}'"
                )

    return errs


def build_probe_c(meta: dict) -> str:
    lines = [
        "#include <stddef.h>",
        "#include <stdio.h>",
        "#include <stdint.h>",
        '#include "pl/c_api.h"',
        '#include "pl/extension_abi.h"',
        "int main(void) {",
        '  printf("{\\n");',
    ]

    lines.append('  printf("  \\"macros\\": {\\n");')
    macro_items = sorted(meta["macros"].items())
    for i, (mname, mkind) in enumerate(macro_items):
        comma = "," if i + 1 < len(macro_items) else ""
        if mkind == "string":
            lines.append(f'  printf("    \\"{mname}\\": \\"%s\\"{comma}\\n", (const char*){mname});')
        else:
            lines.append(f'  printf("    \\"{mname}\\": %llu{comma}\\n", (unsigned long long)({mname}));')
    lines.append('  printf("  },\\n");')

    lines.append('  printf("  \\"enums\\": {\\n");')
    enum_pairs = [(e, c) for e, cs in sorted(meta["enums"].items()) for c in cs]
    for i, (ename, cname) in enumerate(enum_pairs):
        comma = "," if i + 1 < len(enum_pairs) else ""
        lines.append(f'  printf("    \\"{ename}::{cname}\\": %lld{comma}\\n", (long long)({cname}));')
    lines.append('  printf("  },\\n");')

    lines.append('  printf("  \\"typedefs\\": {\\n");')
    td_items = sorted(meta["typedefs"])
    for i, tname in enumerate(td_items):
        comma = "," if i + 1 < len(td_items) else ""
        lines.append(
            f'  printf("    \\"{tname}\\": [%zu, %zu]{comma}\\n", sizeof({tname}), _Alignof({tname}));'
        )
    lines.append('  printf("  },\\n");')

    lines.append('  printf("  \\"structs\\": {\\n");')
    st_items = sorted(meta["structs"].items())
    for si, (sname, fields) in enumerate(st_items):
        scomma = "," if si + 1 < len(st_items) else ""
        lines.append(f'  printf("    \\"{sname}\\": {{\\n");')
        lines.append(f'  printf("      \\"size\\": %zu,\\n", sizeof({sname}));')
        lines.append(f'  printf("      \\"align\\": %zu,\\n", _Alignof({sname}));')
        lines.append('  printf("      \\"fields\\": {\\n");')
        for fi, fname in enumerate(fields):
            fcomma = "," if fi + 1 < len(fields) else ""
            lines.append(
                f'  printf("        \\"{fname}\\": [%zu, %zu]{fcomma}\\n", '
                f'offsetof({sname}, {fname}), sizeof((({sname}*)0)->{fname}));'
            )
        lines.append('  printf("      }\\n");')
        lines.append(f'  printf("    }}{scomma}\\n");')
    lines.append('  printf("  }\\n");')
    lines.append('  printf("}\\n");')
    lines.append("  return 0;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def build_consumer_c(meta: dict) -> str:
    lines = [
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <stdbool.h>",
        '#include "pl/c_api.h"',
        '#include "pl/extension_abi.h"',
        "void pl_abi_consumer_check(void) {",
    ]
    for i, (fname, ret, params) in enumerate(meta["functions"]):
        lines.append(f"  {ret} (*fn_{i})({params}) = &{fname};")
        lines.append(f"  (void)fn_{i};")
    for ename, consts in sorted(meta["enums"].items()):
        for c in consts:
            lines.append(f"  (void)(long long){c};")
    for sname, fields in sorted(meta["structs"].items()):
        for fname in fields:
            lines.append(f"  (void)offsetof({sname}, {fname});")
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_compile_and_exec(
    compiler: str,
    is_msvc: bool,
    src_path: Path,
    inc_dir: Path,
    out_exe: Path,
    tmp_dir: Path,
) -> dict:
    if is_msvc:
        obj_path = out_exe.with_suffix(".obj")
        cmd = [
            compiler, "/nologo", "/std:c11", "/W4", "/WX",
            f"/I{inc_dir}", str(src_path),
            f"/Fo:{obj_path}", f"/Fe:{out_exe}",
        ]
    else:
        cmd = [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-I", str(inc_dir), str(src_path), "-o", str(out_exe),
        ]
    comp = subprocess.run(cmd, capture_output=True, text=True, cwd=str(tmp_dir))
    if comp.returncode != 0:
        raise RuntimeError(f"Probe compile failed ({inc_dir.name}):\n{comp.stdout}\n{comp.stderr}")
    run = subprocess.run([str(out_exe)], capture_output=True, text=True, cwd=str(tmp_dir))
    if run.returncode != 0:
        raise RuntimeError(f"Probe execution failed ({inc_dir.name}):\n{run.stderr}")
    return json.loads(run.stdout)


def check_consumer_compile(
    compiler: str,
    is_msvc: bool,
    src_path: Path,
    inc_dir: Path,
    tmp_dir: Path,
) -> Optional[str]:
    obj_path = tmp_dir / "consumer.obj"
    if is_msvc:
        cmd = [
            compiler, "/nologo", "/std:c11", "/c", "/W4", "/WX",
            f"/I{inc_dir}", str(src_path), f"/Fo:{obj_path}",
        ]
    else:
        cmd = [
            compiler, "-std=c11", "-c",
            "-Werror=incompatible-pointer-types",
            "-Werror=implicit-function-declaration",
            "-Werror=int-conversion",
            "-I", str(inc_dir), str(src_path), "-o", str(obj_path),
        ]
    comp = subprocess.run(cmd, capture_output=True, text=True, cwd=str(tmp_dir))
    if comp.returncode != 0:
        msg = (comp.stdout + "\n" + comp.stderr).strip()
        return f"Consumer signature compile failed: {msg}"
    return None


def compare_probes(meta: dict, base_probe: dict, cand_probe: dict) -> List[str]:
    errs: List[str] = []

    for m, bv in sorted(base_probe["macros"].items()):
        cv = cand_probe["macros"].get(m)
        if cv != bv:
            errs.append(f"MACRO: {m} changed: {bv!r} -> {cv!r}")

    for k, bv in sorted(base_probe["enums"].items()):
        cv = cand_probe["enums"].get(k)
        if cv != bv:
            errs.append(f"ENUM: {k} value changed: {bv!r} -> {cv!r}")

    for t, bv in sorted(base_probe["typedefs"].items()):
        cv = cand_probe["typedefs"].get(t)
        if cv != bv:
            errs.append(f"TYPEDEF: {t} [size, align] changed: {bv!r} -> {cv!r}")

    for sname, binfo in sorted(base_probe["structs"].items()):
        cinfo = cand_probe["structs"].get(sname)
        if not cinfo:
            errs.append(f"STRUCT: missing {sname}")
            continue
        bfields = meta["structs"][sname]
        versioned = (len(bfields) > 0 and bfields[0] == "struct_size")
        if binfo["align"] != cinfo["align"]:
            errs.append(f"STRUCT: {sname} align changed: {binfo['align']} -> {cinfo['align']}")
        if versioned:
            if cinfo["size"] < binfo["size"]:
                errs.append(f"STRUCT: versioned {sname} shrank: {binfo['size']} -> {cinfo['size']}")
        else:
            if cinfo["size"] != binfo["size"]:
                errs.append(f"STRUCT: unversioned {sname} size changed: {binfo['size']} -> {cinfo['size']}")
        for fname, bfv in sorted(binfo["fields"].items()):
            cfv = cinfo["fields"].get(fname)
            if cfv != bfv:
                errs.append(f"STRUCT: {sname}.{fname} [offset, size] changed: {bfv!r} -> {cfv!r}")

    return errs


def run_check(
    baseline_dir: Path,
    cand_dir: Path,
    compiler: str,
    is_msvc: bool,
    baseline_label: str,
    quiet: bool = False,
) -> Tuple[bool, List[str], dict]:
    errs: List[str] = []
    meta = parse_header_metadata(baseline_dir)
    if len(meta["functions"]) < 20 or len(meta["structs"]) < 10 or len(meta["enums"]) < 2:
        raise RuntimeError(
            f"Unexpectedly small parsed header surface: "
            f"functions={len(meta['functions'])} structs={len(meta['structs'])} enums={len(meta['enums'])}"
        )

    ast_checked = False
    with tempfile.TemporaryDirectory(prefix="pl_abi_") as td:
        tmp = Path(td)

        # Layer A: Clang JSON AST
        if compiler_is_clang(compiler):
            ast_checked = True
            try:
                base_ast = dump_clang_ast(compiler, baseline_dir, tmp, "baseline")
                cand_ast = dump_clang_ast(compiler, cand_dir, tmp, "candidate")
                errs.extend(compare_ast(base_ast, cand_ast))
            except RuntimeError as ex:
                errs.append(f"AST: {ex}")

        # Layer B: Compiled C11 layout/macro probe + consumer signature compile check
        probe_src = tmp / "probe.c"
        probe_src.write_text(build_probe_c(meta), encoding="utf-8", newline="\n")
        base_exe = tmp / ("probe_base.exe" if is_msvc else "probe_base")
        cand_exe = tmp / ("probe_cand.exe" if is_msvc else "probe_cand")
        base_probe = run_compile_and_exec(compiler, is_msvc, probe_src, baseline_dir, base_exe, tmp)
        try:
            cand_probe = run_compile_and_exec(compiler, is_msvc, probe_src, cand_dir, cand_exe, tmp)
            errs.extend(compare_probes(meta, base_probe, cand_probe))
        except RuntimeError as ex:
            errs.append(f"PROBE: {ex}")

        consumer_src = tmp / "consumer.c"
        consumer_src.write_text(build_consumer_c(meta), encoding="utf-8", newline="\n")
        cerr = check_consumer_compile(compiler, is_msvc, consumer_src, cand_dir, tmp)
        if cerr:
            errs.append(f"CONSUMER: {cerr}")

    summary = {
        "baseline": baseline_label,
        "functions": len(meta["functions"]),
        "structs": len(meta["structs"]),
        "enums": len(meta["enums"]),
        "macros": len(meta["macros"]),
        "ast_checked": ast_checked,
    }
    if not quiet:
        if errs:
            print(f"ABI_COMPAT_FAILED baseline={baseline_label} violations={len(errs)}")
            for e in errs:
                print(f"  - {e}")
        else:
            print(
                f"ABI_COMPAT_OK baseline={baseline_label} "
                f"functions={summary['functions']} structs={summary['structs']} "
                f"enums={summary['enums']} macros={summary['macros']} "
                f"ast_checked={'true' if ast_checked else 'false'}"
            )
    return (len(errs) == 0), errs, summary


def run_self_test(baseline_dir: Path, compiler: str, is_msvc: bool) -> int:
    mutations = [
        (
            "change_pl_connect_uri_param",
            "c_api.h",
            "PL_C_API int32_t pl_connect_uri(pl_context_t ctx, const char* uri, uint32_t deadline_ms, pl_device_t* out_dev);",
            "PL_C_API int32_t pl_connect_uri(pl_context_t ctx, const char* uri, uint64_t deadline_ms, pl_device_t* out_dev);",
        ),
        (
            "remove_pl_sink_write",
            "c_api.h",
            "PL_C_API int32_t pl_sink_write(pl_device_t dev, const uint8_t* data, size_t len, size_t* out_written, uint32_t deadline_ms);\n",
            "",
        ),
        (
            "change_PL_ERR_IO_value",
            "extension_abi.h",
            "PL_ERR_IO                =  -9,",
            "PL_ERR_IO                = -90,",
        ),
        (
            "swap_PlStreamVTableV1_drain_flush",
            "extension_abi.h",
            "    int32_t (*drain)(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);\n"
            "    int32_t (*flush)(PlTransportHandle h, int64_t* out_os_err);",
            "    int32_t (*flush)(PlTransportHandle h, int64_t* out_os_err);\n"
            "    int32_t (*drain)(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);",
        ),
        (
            "append_unversioned_PlDeviceVTableV1",
            "extension_abi.h",
            "    int32_t (*get_state)(PlTransportHandle h); /* 0=Disconnected,1=Connected,2=Unverified,3=Faulted */\n} PlDeviceVTableV1;",
            "    int32_t (*get_state)(PlTransportHandle h); /* 0=Disconnected,1=Connected,2=Unverified,3=Faulted */\n"
            "    int32_t (*extra_field)(PlTransportHandle h);\n} PlDeviceVTableV1;",
        ),
        (
            "change_PL_FIDELITY_V4_macro",
            "extension_abi.h",
            "#define PL_FIDELITY_V4 UINT32_C(0x10)",
            "#define PL_FIDELITY_V4 UINT32_C(0x11)",
        ),
    ]

    rejected = 0
    for name, hdr, old, new in mutations:
        with tempfile.TemporaryDirectory(prefix="pl_abi_st_") as td:
            mut_dir = Path(td) / "inc"
            copy_candidate_headers(baseline_dir, mut_dir)
            hp = mut_dir / "pl" / hdr
            txt = hp.read_text(encoding="utf-8")
            if old not in txt:
                print(f"SELF_TEST_ERROR: pattern not found for {name} in {hdr}", file=sys.stderr)
                return 2
            hp.write_text(txt.replace(old, new, 1), encoding="utf-8", newline="\n")
            ok, errs, _ = run_check(baseline_dir, mut_dir, compiler, is_msvc, name, quiet=True)
            if ok:
                print(f"SELF_TEST_FAIL: breaking mutation {name} was unexpectedly ACCEPTED", file=sys.stderr)
                return 1
            rejected += 1
            print(f"  [rejected] {name}: {errs[0]}")

    # Additive change case must PASS
    with tempfile.TemporaryDirectory(prefix="pl_abi_st_add_") as td:
        add_dir = Path(td) / "inc"
        copy_candidate_headers(baseline_dir, add_dir)
        cp = add_dir / "pl" / "c_api.h"
        ctxt = cp.read_text(encoding="utf-8")
        anchor_c = "PL_C_API void    pl_last_error_json(pl_context_t ctx, char* out_json, size_t* inout_len);"
        assert anchor_c in ctxt
        cp.write_text(
            ctxt.replace(anchor_c, anchor_c + "\nPL_C_API int32_t pl_abi_probe_noop(void);", 1),
            encoding="utf-8", newline="\n",
        )
        ep = add_dir / "pl" / "extension_abi.h"
        etxt = ep.read_text(encoding="utf-8")
        anchor_e = "    PL_ERR_INTERNAL          = -99"
        anchor_p = "    const PlUsbEndpointVTableV2*   usb_vtable_v2;"
        assert anchor_e in etxt and anchor_p in etxt
        etxt = etxt.replace(anchor_e, "    PL_ERR_FUTURE            = -101,\n" + anchor_e, 1)
        etxt = etxt.replace(anchor_p, anchor_p + "\n    void* reserved_v3_future;", 1)
        ep.write_text(etxt, encoding="utf-8", newline="\n")
        ok, errs, _ = run_check(baseline_dir, add_dir, compiler, is_msvc, "additive", quiet=True)
        if not ok:
            print(f"SELF_TEST_FAIL: additive change was rejected: {errs}", file=sys.stderr)
            return 1
        print("  [accepted] additive_function_enum_and_versioned_struct_tail")

    print(f"ABI_COMPAT_SELF_TEST_OK ({rejected}/{len(mutations)} breaking mutations rejected, 1/1 additive change accepted)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Check PeripheralLink C API and Extension ABI compatibility.")
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--baseline-ref", default="v0.5.0")
    parser.add_argument("--baseline-dir", default=None)
    parser.add_argument("--candidate-dir", default=None)
    parser.add_argument("--compiler", default=None)
    parser.add_argument("--require-clang", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    compiler, is_msvc = find_compiler(args.compiler, args.require_clang)

    with tempfile.TemporaryDirectory(prefix="pl_abi_base_") as base_td:
        if args.baseline_dir:
            baseline_dir = Path(args.baseline_dir).resolve()
            baseline_label = str(baseline_dir)
        else:
            baseline_dir = Path(base_td) / "baseline"
            extract_baseline_headers(repo_root, args.baseline_ref, baseline_dir)
            baseline_label = args.baseline_ref

        if args.self_test:
            return run_self_test(baseline_dir, compiler, is_msvc)

        cand_dir = Path(args.candidate_dir).resolve() if args.candidate_dir else (repo_root / "include")
        ok, _, _ = run_check(baseline_dir, cand_dir, compiler, is_msvc, baseline_label, quiet=False)
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
