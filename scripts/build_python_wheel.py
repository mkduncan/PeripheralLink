#!/usr/bin/env python3
"""
Build the wheel of the Python package `peripherallink` for one platform, from `bindings/python` and the shared library
`peripherallink_c`. The same input gives the same file.

Stdlib-only: no setuptools, no wheel, no compiler.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
import tempfile
import zipfile
from pathlib import Path

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
CMAKE_VER_RE = re.compile(r"project\([^)]*VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)")
# The file name of the library, how such a file begins, and the runtime libraries that a user may not have.
LIBRARIES = {
    "windows-x64": ("peripherallink_c.dll", b"MZ", (b"MSVCP140", b"VCRUNTIME140")),
    "linux-x64": ("libperipherallink_c.so", b"\x7fELF", (b"libstdc++.so", b"libgcc_s.so")),
    "linux-arm64": ("libperipherallink_c.so", b"\x7fELF", (b"libstdc++.so", b"libgcc_s.so")),
    "macos-arm64": ("libperipherallink_c.dylib", b"\xcf\xfa\xed\xfe", ()),
}
MACHINES = {"linux-x64": "x86_64", "linux-arm64": "aarch64"}

SUMMARY = "Talks to devices over TCP, UDP, serial ports, USB and more, and to simulated ones"
DESCRIPTION = """\
The Python package of the PeripheralLink SDK. It needs Python 3.10 or later, and no compiler and no other package.

```python
import peripherallink

with peripherallink.open("sim-tcp:192.0.2.10:9100") as printer:
    printer.write(b"@ID?\\r\\n")
    print(printer.read().decode())
```

Documentation: https://github.com/mkduncan/PeripheralLink#python-example
"""


def platform_tag(platform: str, library: bytes) -> str:
    if platform == "windows-x64":
        return "win_amd64"
    if platform == "macos-arm64":
        return "macosx_14_0_arm64"  # it needs 13.3, and pip knows only whole versions since macOS 11
    needed = [(int(major), int(minor)) for major, minor in re.findall(rb"GLIBC_(\d+)\.(\d+)(?:\.\d+)?\0", library)]
    if not needed:
        raise ValueError("the library names no version of glibc")
    return "manylinux_{}_{}_{}".format(*max(needed), MACHINES[platform])


def build_wheel(repo_root: Path, library_path: Path, platform: str, out_dir: Path) -> Path:
    name, magic, unwanted = LIBRARIES[platform]
    library = library_path.read_bytes()
    if library_path.name != name or not library.startswith(magic):
        raise ValueError(f"{library_path} is no {name} for {platform}")
    for needed in unwanted:
        if needed.lower() in library.lower():
            raise ValueError(f"{library_path} needs {needed.decode()}, which a user may not have: build it with PL_STATIC_RUNTIME=ON")
    version = CMAKE_VER_RE.search((repo_root / "CMakeLists.txt").read_text(encoding="utf-8")).group(1)
    tag = f"py3-none-{platform_tag(platform, library)}"
    info = f"peripherallink-{version}.dist-info"
    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: peripherallink\n"
        f"Version: {version}\n"
        f"Summary: {SUMMARY}\n"
        "Home-page: https://github.com/mkduncan/PeripheralLink\n"
        "License: MIT\n"
        "Requires-Python: >=3.10\n"
        "Description-Content-Type: text/markdown\n"
        "\n" + DESCRIPTION
    )
    files = {f"peripherallink/{p.name}": p.read_bytes().replace(b"\r\n", b"\n")
             for p in sorted((repo_root / "bindings" / "python" / "peripherallink").glob("*.py"))}
    files[f"peripherallink/{name}"] = library
    files[f"{info}/LICENSE"] = (repo_root / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    files[f"{info}/METADATA"] = metadata.encode()
    files[f"{info}/WHEEL"] = f"Wheel-Version: 1.0\nGenerator: build_python_wheel.py\nRoot-Is-Purelib: false\nTag: {tag}\n".encode()
    record = [f"{path},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}"
              for path, data in files.items()]
    files[f"{info}/RECORD"] = "\n".join([*record, f"{info}/RECORD,,", ""]).encode()

    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"peripherallink-{version}-{tag}.whl"
    with zipfile.ZipFile(out, "w") as wheel:
        for path, data in files.items():
            entry = zipfile.ZipInfo(path, FIXED_ZIP_TIME)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o100644 << 16
            wheel.writestr(entry, data)
    return out


def self_test(repo_root: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="pl_wheel_st_") as td:
        tmp = Path(td)

        def library(name: str, data: bytes) -> Path:
            (tmp / name).write_bytes(data)
            return tmp / name

        elf = b"\x7fELF...GLIBC_2.2.5\0GLIBC_2.34\0GLIBC_2.4\0"
        good = library("libperipherallink_c.so", elf)
        first, second = (build_wheel(repo_root, good, "linux-x64", tmp / out) for out in ("a", "b"))
        assert first.name.endswith("-py3-none-manylinux_2_34_x86_64.whl"), first.name
        assert first.read_bytes() == second.read_bytes(), "the same input gives another file"
        with zipfile.ZipFile(first) as wheel:
            names = wheel.namelist()
            assert "peripherallink/__init__.py" in names and "peripherallink/libperipherallink_c.so" in names, names
            assert len(wheel.read(names[-1]).splitlines()) == len(names), "RECORD does not name every file"
        for data, platform, why in (
            (elf + b"libstdc++.so.6\0", "linux-x64", "needs libstdc++"),
            (b"MZ", "linux-x64", "another system's library"),
            (b"\x7fELF", "linux-x64", "no version of glibc"),
            (elf, "windows-x64", "another platform's file name"),
        ):
            try:
                build_wheel(repo_root, library("libperipherallink_c.so", data), platform, tmp / "bad")
            except ValueError:
                continue
            raise AssertionError(f"accepted a library that is wrong: {why}")
        try:
            build_wheel(repo_root, library("peripherallink_c.dll", b"MZ...MSVCP140.dll\0"), "windows-x64", tmp / "bad")
        except ValueError:
            pass
        else:
            raise AssertionError("accepted a DLL that needs the Visual C++ runtime")
    print("BUILD_PYTHON_WHEEL_SELF_TEST_OK")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the wheel of the Python package for one platform.")
    ap.add_argument("--library", type=Path, help="The shared library peripherallink_c, built with PL_BUILD_PYTHON=ON and PL_STATIC_RUNTIME=ON")
    ap.add_argument("--platform", choices=LIBRARIES)
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    repo_root = Path(__file__).resolve().parent.parent
    if args.self_test:
        self_test(repo_root)
        return 0
    if not (args.library and args.platform and args.out_dir):
        ap.error("--library, --platform, and --out-dir are required")
    out = build_wheel(repo_root, args.library, args.platform, args.out_dir)
    print(f"BUILD_PYTHON_WHEEL_OK {out} bytes={out.stat().st_size}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
