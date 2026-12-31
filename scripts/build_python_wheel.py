#!/usr/bin/env python3
"""
Build the wheel of the Python package `peripherallink` for one platform, from `bindings/python`, the shared library
`peripherallink_c`, and `pl-cli`. The same input gives the same file.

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
# The file names of the library and the program, how such files begin, and the runtime libraries that a user may not have.
BINARIES = {
    "windows-x64": ("peripherallink_c.dll", "pl-cli.exe", b"MZ", (b"MSVCP140", b"VCRUNTIME140")),
    "linux-x64": ("libperipherallink_c.so", "pl-cli", b"\x7fELF", (b"libstdc++.so", b"libgcc_s.so")),
    "linux-arm64": ("libperipherallink_c.so", "pl-cli", b"\x7fELF", (b"libstdc++.so", b"libgcc_s.so")),
    "macos-arm64": ("libperipherallink_c.dylib", "pl-cli", b"\xcf\xfa\xed\xfe", ()),
}
MACHINES = {"linux-x64": "x86_64", "linux-arm64": "aarch64"}

SUMMARY = "Talks to devices over TCP, serial ports, USB and more, and plays recorded ones for tests"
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


def platform_tag(platform: str, binaries: list[bytes]) -> str:
    if platform == "windows-x64":
        return "win_amd64"
    if platform == "macos-arm64":
        return "macosx_14_0_arm64"  # they need 13.3, and pip knows only whole versions since macOS 11
    needed = [re.findall(rb"GLIBC_(\d+)\.(\d+)(?:\.\d+)?\0", binary) for binary in binaries]
    if not all(needed):
        raise ValueError("a binary names no version of glibc")
    newest = max((int(major), int(minor)) for versions in needed for major, minor in versions)
    return "manylinux_{}_{}_{}".format(*newest, MACHINES[platform])


def build_wheel(repo_root: Path, library_path: Path, cli_path: Path, platform: str, out_dir: Path) -> Path:
    library_name, cli_name, magic, unwanted = BINARIES[platform]
    binaries = {}
    for path, name in ((library_path, library_name), (cli_path, cli_name)):
        binary = binaries[name] = path.read_bytes()
        if path.name != name or not binary.startswith(magic):
            raise ValueError(f"{path} is no {name} for {platform}")
        for needed in unwanted:
            if needed.lower() in binary.lower():
                raise ValueError(f"{path} needs {needed.decode()}, which a user may not have: build it with PL_STATIC_RUNTIME=ON")
    version = CMAKE_VER_RE.search((repo_root / "CMakeLists.txt").read_text(encoding="utf-8")).group(1)
    tag = f"py3-none-{platform_tag(platform, list(binaries.values()))}"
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
             for p in sorted((repo_root / "bindings" / "python" / "peripherallink").iterdir()) if p.suffix in (".py", ".typed")}
    files |= {f"peripherallink/{name}": binary for name, binary in binaries.items()}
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
            entry.external_attr = (0o100755 if path == f"peripherallink/{cli_name}" else 0o100644) << 16
            wheel.writestr(entry, data)
    return out


def self_test(repo_root: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="pl_wheel_st_") as td:
        tmp = Path(td)

        def binary(name: str, data: bytes) -> Path:
            (tmp / name).write_bytes(data)
            return tmp / name

        elf = b"\x7fELF...GLIBC_2.2.5\0GLIBC_2.34\0GLIBC_2.4\0"
        good = binary("libperipherallink_c.so", elf)
        cli = binary("pl-cli", elf + b"GLIBC_2.38\0")
        first, second = (build_wheel(repo_root, good, cli, "linux-x64", tmp / out) for out in ("a", "b"))
        assert first.name.endswith("-py3-none-manylinux_2_38_x86_64.whl"), first.name
        assert first.read_bytes() == second.read_bytes(), "the same input gives another file"
        with zipfile.ZipFile(first) as wheel:
            names = wheel.namelist()
            assert {"peripherallink/__init__.py", "peripherallink/py.typed", "peripherallink/libperipherallink_c.so", "peripherallink/pl-cli"} <= set(names), names
            assert [n for n in names if wheel.getinfo(n).external_attr >> 16 & 0o111] == ["peripherallink/pl-cli"], "what can be run"
            assert len(wheel.read(names[-1]).splitlines()) == len(names), "RECORD does not name every file"
        for data, platform, why in (
            (elf + b"libstdc++.so.6\0", "linux-x64", "needs libstdc++"),
            (b"MZ", "linux-x64", "another system's library"),
            (b"\x7fELF", "linux-x64", "no version of glibc"),
            (elf, "windows-x64", "another platform's file name"),
        ):
            try:
                build_wheel(repo_root, binary("libperipherallink_c.so", data), cli, platform, tmp / "bad")
            except ValueError:
                continue
            raise AssertionError(f"accepted a library that is wrong: {why}")
        for library, program in ((b"MZ...MSVCP140.dll\0", b"MZ"), (b"MZ", b"MZ...VCRUNTIME140.dll\0")):
            try:
                build_wheel(repo_root, binary("peripherallink_c.dll", library), binary("pl-cli.exe", program), "windows-x64", tmp / "bad")
            except ValueError:
                continue
            raise AssertionError("accepted a binary that needs the Visual C++ runtime")
    print("BUILD_PYTHON_WHEEL_SELF_TEST_OK")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the wheel of the Python package for one platform.")
    ap.add_argument("--library", type=Path, help="The shared library peripherallink_c, built with PL_BUILD_PYTHON=ON and PL_STATIC_RUNTIME=ON")
    ap.add_argument("--cli", type=Path, help="pl-cli of the same build")
    ap.add_argument("--platform", choices=BINARIES)
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    repo_root = Path(__file__).resolve().parent.parent
    if args.self_test:
        self_test(repo_root)
        return 0
    if not (args.library and args.cli and args.platform and args.out_dir):
        ap.error("--library, --cli, --platform, and --out-dir are required")
    out = build_wheel(repo_root, args.library, args.cli, args.platform, args.out_dir)
    print(f"BUILD_PYTHON_WHEEL_OK {out} bytes={out.stat().st_size}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
