#!/usr/bin/env python3
"""
Build a deterministic standalone PeripheralLink Java JAR (Java 8 bytecode)
with embedded platform native JNI libraries under `META-INF/native/<platform>/`.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

PLATFORM_LIB_NAMES: dict[str, str] = {
    "windows-x64": "peripherallink_jni.dll",
    "linux-x64": "libperipherallink_jni.so",
    "linux-arm64": "libperipherallink_jni.so",
    "macos-arm64": "libperipherallink_jni.dylib",
    "macos-x64": "libperipherallink_jni.dylib",
}

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
CMAKE_VER_RE = re.compile(r"project\([^)]*VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)")


def find_javac(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    java_home = os.environ.get("JAVA_HOME", "")
    if java_home:
        cand = Path(java_home) / "bin" / ("javac.exe" if os.name == "nt" else "javac")
        if cand.is_file():
            return str(cand)
    found = shutil.which("javac")
    if found:
        return found
    raise FileNotFoundError("Could not locate javac (set JAVA_HOME, add to PATH, or pass --javac)")


def read_sdk_version(repo_root: Path) -> str:
    cmake_txt = (repo_root / "CMakeLists.txt").read_text(encoding="utf-8")
    m = CMAKE_VER_RE.search(cmake_txt)
    if not m:
        raise ValueError(f"Could not parse project VERSION from {repo_root / 'CMakeLists.txt'}")
    return m.group(1)


def parse_native_specs(specs: list[str], *, allow_empty: bool = False) -> list[tuple[str, Path]]:
    seen: set[str] = set()
    parsed: list[tuple[str, Path]] = []
    for raw in specs:
        if "=" not in raw:
            raise ValueError(f"Invalid --native spec {raw!r} (expected <platform>=<path>)")
        plat, path_str = raw.split("=", 1)
        plat = plat.strip().lower()
        if plat not in PLATFORM_LIB_NAMES:
            raise ValueError(
                f"Unknown platform {plat!r} (expected one of: {', '.join(sorted(PLATFORM_LIB_NAMES))})"
            )
        if plat in seen:
            raise ValueError(f"Duplicate --native platform {plat!r}")
        lib_path = Path(path_str.strip())
        if not lib_path.is_file():
            raise ValueError(f"Native library file not found for {plat}: {lib_path}")
        if lib_path.stat().st_size == 0:
            raise ValueError(f"Native library file is empty for {plat}: {lib_path}")
        expected_name = PLATFORM_LIB_NAMES[plat]
        if lib_path.name != expected_name:
            raise ValueError(
                f"Native library filename mismatch for {plat}: got {lib_path.name!r}, expected {expected_name!r}"
            )
        seen.add(plat)
        parsed.append((plat, lib_path))
    if not parsed and not allow_empty:
        raise ValueError("At least one --native <platform>=<path> entry is required")
    return sorted(parsed, key=lambda item: item[0])


def compile_java_sources(repo_root: Path, classes_dir: Path, javac: str) -> None:
    src_dir = repo_root / "bindings" / "java" / "src" / "io" / "github" / "mkduncan" / "peripherallink"
    sources = sorted(str(p) for p in src_dir.glob("*.java"))
    if not sources:
        raise ValueError(f"No Java sources found under {src_dir}")
    cmd_rel = [javac, "--release", "8", "-encoding", "UTF-8", "-d", str(classes_dir)] + sources
    res = subprocess.run(cmd_rel, capture_output=True, text=True)
    if res.returncode != 0:
        if "invalid flag: --release" in (res.stderr + res.stdout) or "unrecognized option" in (res.stderr + res.stdout):
            cmd_fb = [javac, "-source", "8", "-target", "8", "-encoding", "UTF-8", "-d", str(classes_dir)] + sources
            res = subprocess.run(cmd_fb, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"javac failed (exit {res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )


def _add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zf.writestr(zi, data)


def build_jar(
    repo_root: Path,
    out_path: Path,
    natives: list[tuple[str, Path]],
    *,
    version: str | None = None,
    javac: str | None = None,
) -> dict[str, object]:
    ver = version.strip() if version else read_sdk_version(repo_root)
    javac_bin = find_javac(javac)
    license_path = repo_root / "LICENSE"
    if not license_path.is_file():
        raise FileNotFoundError(f"LICENSE not found at {license_path}")

    with tempfile.TemporaryDirectory(prefix="pl_java_jar_") as td:
        classes_dir = Path(td) / "classes"
        classes_dir.mkdir(parents=True, exist_ok=True)
        compile_java_sources(repo_root, classes_dir, javac_bin)

        manifest = (
            "Manifest-Version: 1.0\r\n"
            "Implementation-Title: PeripheralLink Java JNI Binding\r\n"
            f"Implementation-Version: {ver}\r\n"
            "Automatic-Module-Name: io.github.mkduncan.peripherallink\r\n"
            "\r\n"
        ).encode("utf-8")

        entries: list[tuple[str, bytes]] = [
            ("META-INF/MANIFEST.MF", manifest),
            ("META-INF/LICENSE", license_path.read_bytes()),
        ]
        for cls in sorted(classes_dir.rglob("*.class")):
            arc = cls.relative_to(classes_dir).as_posix()
            entries.append((arc, cls.read_bytes()))
        for plat, lib_path in natives:
            arc = f"META-INF/native/{plat}/{PLATFORM_LIB_NAMES[plat]}"
            entries.append((arc, lib_path.read_bytes()))

        # Keep MANIFEST.MF first per JAR specification, then sort remaining deterministically.
        head = entries[0]
        rest = sorted(entries[1:], key=lambda item: item[0])

        out_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            _add_bytes(zf, head[0], head[1])
            for arc, data in rest:
                _add_bytes(zf, arc, data)

    return {
        "out": str(out_path),
        "version": ver,
        "natives": [p for p, _ in natives],
        "bytes": out_path.stat().st_size,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="pl_build_jar_st_") as td:
        tmp = Path(td)
        fake_linux = tmp / "libperipherallink_jni.so"
        fake_win = tmp / "peripherallink_jni.dll"
        fake_wrong = tmp / "wrong_name.so"
        fake_empty = tmp / "libperipherallink_jni.dylib"
        fake_linux.write_bytes(b"\x7fELFfake-linux-jni")
        fake_win.write_bytes(b"MZfake-win-jni")
        fake_wrong.write_bytes(b"\x7fELFwrong")
        fake_empty.write_bytes(b"")

        # Negative validation checks
        def _expect_fail(specs: list[str], label: str) -> None:
            try:
                parse_native_specs(specs)
            except ValueError:
                return
            raise AssertionError(f"Expected validation failure for {label}: {specs}")

        _expect_fail(["freebsd-x64=" + str(fake_linux)], "unknown platform")
        _expect_fail(["linux-x64=" + str(fake_wrong)], "mismatched filename")
        _expect_fail(
            ["linux-x64=" + str(fake_linux), "linux-x64=" + str(fake_linux)],
            "duplicate platform",
        )
        _expect_fail(["linux-x64=" + str(tmp / "missing.so")], "missing file")
        _expect_fail(["macos-arm64=" + str(fake_empty)], "empty file")
        _expect_fail([], "empty native list")

        # Positive deterministic build check (if javac is installed on this host)
        repo_root = Path(__file__).resolve().parent.parent
        try:
            javac_bin = find_javac()
        except FileNotFoundError:
            print("BUILD_JAVA_JAR_SELF_TEST_OK (validation_only=true, javac_absent=true)")
            return 0

        natives = parse_native_specs([f"linux-x64={fake_linux}", f"windows-x64={fake_win}"])
        jar1 = tmp / "a.jar"
        jar2 = tmp / "b.jar"
        build_jar(repo_root, jar1, natives, version="0.10.0", javac=javac_bin)
        build_jar(repo_root, jar2, natives, version="0.10.0", javac=javac_bin)
        assert jar1.read_bytes() == jar2.read_bytes(), "JAR build is not byte-for-byte deterministic"
        with zipfile.ZipFile(jar1, "r") as zf:
            names = zf.namelist()
            assert names[0] == "META-INF/MANIFEST.MF", names[:3]
            mf = zf.read("META-INF/MANIFEST.MF").decode("utf-8")
            assert "Implementation-Version: 0.10.0" in mf, mf
            assert "Automatic-Module-Name: io.github.mkduncan.peripherallink" in mf, mf
            assert "META-INF/LICENSE" in names
            assert "META-INF/native/linux-x64/libperipherallink_jni.so" in names
            assert "META-INF/native/windows-x64/peripherallink_jni.dll" in names
            assert "io/github/mkduncan/peripherallink/PeripheralLink.class" in names

    print("BUILD_JAVA_JAR_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Build standalone PeripheralLink Java JAR with embedded native libs.")
    ap.add_argument("--repo-root", default=".", help="PeripheralLink SDK repository root")
    ap.add_argument("--out", help="Output .jar path")
    ap.add_argument("--version", default=None, help="Override Implementation-Version (defaults to CMakeLists.txt)")
    ap.add_argument(
        "--native",
        action="append",
        default=[],
        help="Embedded native library spec <platform>=<path> (repeatable)",
    )
    ap.add_argument("--allow-empty-natives", action="store_true", help="Allow building a JAR with no native libs (for negative testing)")
    ap.add_argument("--javac", default=None, help="Path to javac executable")
    ap.add_argument("--self-test", action="store_true", help="Run self-tests")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.out:
        ap.error("--out is required unless --self-test is passed")

    natives = parse_native_specs(args.native, allow_empty=args.allow_empty_natives)
    info = build_jar(
        Path(args.repo_root).resolve(),
        Path(args.out).resolve(),
        natives,
        version=args.version,
        javac=args.javac,
    )
    print(
        f"BUILD_JAVA_JAR_OK out={info['out']} natives={','.join(info['natives'])} bytes={info['bytes']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
