#!/usr/bin/env python3
"""
Verify the PeripheralLink vcpkg overlay port by running:
  `vcpkg install peripherallink --overlay-ports=<ports_dir>`
followed by building and running the verbatim README C++ example using ONLY
`-DCMAKE_TOOLCHAIN_FILE=<vcpkg_root>/scripts/buildsystems/vcpkg.cmake`.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

EXPECTED_ID_REPLY = "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1"

FENCE_RE = re.compile(
    r"<!--\s*([a-z0-9:_-]+)\s*-->\s*\r?\n```[^\r\n]*\r?\n(.*?)\r?\n```",
    re.DOTALL | re.IGNORECASE,
)


def extract_readme_cpp_example(readme_path: Path) -> tuple[str, str]:
    text = readme_path.read_text(encoding="utf-8")
    blocks: dict[str, str] = {}
    for m in FENCE_RE.finditer(text):
        blocks[m.group(1).strip().lower()] = m.group(2)
    for key in ("pl-example:cpp-cmake", "pl-example:cpp-main"):
        if key not in blocks or not blocks[key].strip():
            raise ValueError(f"Missing or empty README block: <!-- {key} -->")
    return blocks["pl-example:cpp-cmake"], blocks["pl-example:cpp-main"]


def find_vcpkg(explicit_root: str | None = None) -> tuple[Path, Path]:
    cands: list[Path] = []
    if explicit_root:
        cands.append(Path(explicit_root))
    for env_key in ("VCPKG_INSTALLATION_ROOT", "VCPKG_ROOT"):
        val = os.environ.get(env_key, "")
        if val:
            cands.append(Path(val))
    which_vcpkg = shutil.which("vcpkg")
    if which_vcpkg:
        cands.append(Path(which_vcpkg).resolve().parent)

    exe_name = "vcpkg.exe" if os.name == "nt" else "vcpkg"
    for root in cands:
        exe = root / exe_name
        tc = root / "scripts" / "buildsystems" / "vcpkg.cmake"
        if exe.is_file() and tc.is_file():
            return root, exe
    raise FileNotFoundError(
        "Could not locate vcpkg installation with scripts/buildsystems/vcpkg.cmake "
        "(pass --vcpkg-root or set VCPKG_INSTALLATION_ROOT / VCPKG_ROOT)"
    )


def run_self_test() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    cmake_txt, main_cpp = extract_readme_cpp_example(repo_root / "README.md")
    assert "find_package(PeripheralLink CONFIG REQUIRED)" in cmake_txt, cmake_txt
    assert "PeripheralLink::SDK" in cmake_txt, cmake_txt
    assert EXPECTED_ID_REPLY in main_cpp, main_cpp

    with tempfile.TemporaryDirectory(prefix="pl_vcpkg_st_") as td:
        missing = Path(td) / "no-such-ports"
        r = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--ports-dir",
                str(missing),
                "--readme",
                str(repo_root / "README.md"),
            ],
            capture_output=True,
            text=True,
        )
        assert r.returncode != 0 and "not found" in (r.stderr + r.stdout).lower(), (
            r.returncode,
            r.stdout,
            r.stderr,
        )
    print("TEST_VCPKG_PORT_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Test PeripheralLink vcpkg overlay port with the README C++ example.")
    grp = ap.add_mutually_exclusive_group(required=False)
    grp.add_argument("--ports-dir", help="Path to directory holding peripherallink and peripherallink-contract ports")
    grp.add_argument("--ports-archive", help="Path to peripherallink-*-vcpkg-ports.tar.gz")
    ap.add_argument("--readme", default="README.md", help="Path to SDK README.md")
    ap.add_argument("--vcpkg-root", default=None, help="Path to vcpkg root directory")
    ap.add_argument("--self-test", action="store_true", help="Run offline self-test")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.ports_dir and not args.ports_archive:
        ap.error("Specify exactly one of --ports-dir or --ports-archive")

    readme_path = Path(args.readme).resolve()
    cmake_txt, main_cpp = extract_readme_cpp_example(readme_path)

    with tempfile.TemporaryDirectory(prefix="pl_vcpkg_test_") as td:
        tmp = Path(td)
        if args.ports_archive:
            arc = Path(args.ports_archive).resolve()
            if not arc.is_file():
                print(f"ERROR: ports archive not found: {arc}", file=sys.stderr)
                return 1
            ports_dir = tmp / "overlay-ports"
            ports_dir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(arc, "r:gz") as tf:
                tf.extractall(ports_dir)
        else:
            ports_dir = Path(args.ports_dir).resolve()
            if not ports_dir.is_dir():
                print(f"ERROR: ports directory not found: {ports_dir}", file=sys.stderr)
                return 1

        if not (ports_dir / "peripherallink" / "vcpkg.json").is_file():
            print(f"ERROR: missing peripherallink/vcpkg.json under {ports_dir}", file=sys.stderr)
            return 1

        vcpkg_root, vcpkg_exe = find_vcpkg(args.vcpkg_root)
        toolchain = vcpkg_root / "scripts" / "buildsystems" / "vcpkg.cmake"

        install_cmd = [str(vcpkg_exe), "install", "peripherallink", f"--overlay-ports={ports_dir}"]
        r_inst = subprocess.run(install_cmd, cwd=str(tmp), text=True, capture_output=False)
        if r_inst.returncode != 0:
            print(f"ERROR: vcpkg install failed (exit {r_inst.returncode})", file=sys.stderr)
            return 1

        consumer = tmp / "consumer"
        consumer.mkdir(parents=True, exist_ok=True)
        (consumer / "CMakeLists.txt").write_text(cmake_txt + "\n", encoding="utf-8")
        (consumer / "main.cpp").write_text(main_cpp + "\n", encoding="utf-8")

        bld = consumer / "build"
        r_cfg = subprocess.run(
            ["cmake", "-S", str(consumer), "-B", str(bld), f"-DCMAKE_TOOLCHAIN_FILE={toolchain}"],
            cwd=str(consumer),
            text=True,
            capture_output=False,
        )
        if r_cfg.returncode != 0:
            print(f"ERROR: cmake configure failed (exit {r_cfg.returncode})", file=sys.stderr)
            return 1

        bld_cmd = ["cmake", "--build", str(bld)]
        bld_env = os.environ.copy()
        if os.name == "nt":
            bld_cmd.extend(["--config", "Release"])
            # Prevent persistent MSBuild worker nodes from holding consumer/build open during temp cleanup.
            bld_env["MSBUILDDISABLENODEREUSE"] = "1"
        bld_cmd.extend(["--parallel", "4"])
        if os.name == "nt" and any(bld.glob("*.sln")):
            bld_cmd.extend(["--", "/nr:false"])
        r_bld = subprocess.run(bld_cmd, cwd=str(consumer), env=bld_env, text=True, capture_output=False)
        if r_bld.returncode != 0:
            print(f"ERROR: cmake build failed (exit {r_bld.returncode})", file=sys.stderr)
            return 1

        exe_name = "pl_cpp_consumer.exe" if os.name == "nt" else "pl_cpp_consumer"
        cands = [bld / "Release" / exe_name, bld / exe_name]
        exe = next((c for c in cands if c.is_file()), None)
        if exe is None:
            print(f"ERROR: built executable {exe_name} not found under {bld}", file=sys.stderr)
            return 1

        r_run = subprocess.run([str(exe)], cwd=str(consumer), text=True, capture_output=True, timeout=15)
        if r_run.returncode != 0 or EXPECTED_ID_REPLY not in r_run.stdout:
            print(
                f"ERROR: pl_cpp_consumer failed (rc={r_run.returncode})\n"
                f"STDOUT: {r_run.stdout}\nSTDERR: {r_run.stderr}",
                file=sys.stderr,
            )
            return 1

    print("VCPKG_OVERLAY_PORT_OK readme_cpp_ok=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
