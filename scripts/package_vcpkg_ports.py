#!/usr/bin/env python3
"""
Package the PeripheralLink vcpkg overlay ports into a deterministic
`peripherallink-<tag>-vcpkg-ports.tar.gz` tarball containing:
  - peripherallink-contract/vcpkg.json
  - peripherallink-contract/portfile.cmake
  - peripherallink/vcpkg.json
  - peripherallink/portfile.cmake
  - peripherallink/src.tar.gz (CMakeLists.txt, cmake/, src/, include/, scripts/new_provider.py, LICENSE)

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import gzip
import io
import tarfile
import tempfile
from pathlib import Path

SOURCE_ITEMS = (
    "CMakeLists.txt",
    "cmake",
    "src",
    "include",
    "scripts/new_provider.py",
    "LICENSE",
)

PORT_FILES = (
    "ports/peripherallink-contract/vcpkg.json",
    "ports/peripherallink-contract/portfile.cmake",
    "ports/peripherallink/vcpkg.json",
    "ports/peripherallink/portfile.cmake",
)


def _iter_files(repo_root: Path, rel_item: str) -> list[tuple[str, Path]]:
    target = repo_root / rel_item
    if not target.exists():
        raise FileNotFoundError(f"Required vcpkg source item not found: {target}")
    if target.is_file():
        return [(Path(rel_item).as_posix(), target)]
    out: list[tuple[str, Path]] = []
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        out.append((p.relative_to(repo_root).as_posix(), p))
    return out


def _add_bytes_tar(tf: tarfile.TarFile, arcname: str, data: bytes) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mtime = 0
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.mode = 0o644
    tf.addfile(ti, io.BytesIO(data))


def _write_deterministic_tgz(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for arc, data in sorted(entries, key=lambda x: x[0]):
                _add_bytes_tar(tf, arc, data)
    return buf.getvalue()


def build_vcpkg_ports_archive(repo_root: Path, out_path: Path) -> dict[str, object]:
    src_entries: list[tuple[str, bytes]] = []
    for item in SOURCE_ITEMS:
        for arc, path in _iter_files(repo_root, item):
            src_entries.append((arc, path.read_bytes()))
    src_tgz = _write_deterministic_tgz(src_entries)

    port_entries: list[tuple[str, bytes]] = []
    for rel in PORT_FILES:
        p = repo_root / rel
        if not p.is_file():
            raise FileNotFoundError(f"Required port file not found: {p}")
        arc = p.relative_to(repo_root / "ports").as_posix()
        port_entries.append((arc, p.read_bytes()))
    port_entries.append(("peripherallink/src.tar.gz", src_tgz))

    bundle = _write_deterministic_tgz(port_entries)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bundle)
    return {
        "out": str(out_path),
        "bytes": len(bundle),
        "src_bytes": len(src_tgz),
        "src_files": len(src_entries),
    }


def run_self_test() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="pl_vcpkg_pkg_st_") as td:
        tmp = Path(td)
        a1 = tmp / "ports-1.tar.gz"
        a2 = tmp / "ports-2.tar.gz"
        build_vcpkg_ports_archive(repo_root, a1)
        build_vcpkg_ports_archive(repo_root, a2)
        assert a1.read_bytes() == a2.read_bytes(), "vcpkg ports tarball is not byte-for-byte deterministic"

        with tarfile.open(a1, "r:gz") as tf:
            names = tf.getnames()
            expected_top = [
                "peripherallink-contract/portfile.cmake",
                "peripherallink-contract/vcpkg.json",
                "peripherallink/portfile.cmake",
                "peripherallink/src.tar.gz",
                "peripherallink/vcpkg.json",
            ]
            assert names == expected_top, f"Unexpected entries: {names}"
            inner_bytes = tf.extractfile("peripherallink/src.tar.gz").read()
            with tarfile.open(fileobj=io.BytesIO(inner_bytes), mode="r:gz") as inner:
                inner_names = set(inner.getnames())
                for req in ("CMakeLists.txt", "src/core/session.cpp", "include/pl/session.hpp", "LICENSE"):
                    assert req in inner_names, f"src.tar.gz missing {req}"
                assert not any("__pycache__" in n or n.endswith(".pyc") for n in inner_names)
    print("PACKAGE_VCPKG_PORTS_SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Package PeripheralLink vcpkg overlay ports into a deterministic tar.gz.")
    ap.add_argument("--repo-root", default=".", help="PeripheralLink SDK repository root")
    ap.add_argument("--out", help="Output .tar.gz path")
    ap.add_argument("--self-test", action="store_true", help="Run offline self-test")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.out:
        ap.error("--out is required unless --self-test is passed")

    info = build_vcpkg_ports_archive(Path(args.repo_root).resolve(), Path(args.out).resolve())
    print(
        f"PACKAGE_VCPKG_PORTS_OK out={info['out']} bytes={info['bytes']} "
        f"src_bytes={info['src_bytes']} src_files={info['src_files']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
