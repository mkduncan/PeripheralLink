#!/usr/bin/env python3
"""
Standalone verification for a PeripheralLink Java JAR containing embedded
native JNI libraries.

Copies ONLY the jar into a clean isolated temporary directory outside any
repository checkout, compiles & runs a standalone Java program with ONLY that
jar on `-cp` (and NO `-Djava.library.path`), runs `PeripheralLinkJavaTest`
with zero arguments, and optionally verifies that a jar missing native
libraries fails with `UnsatisfiedLinkError`.

Stdlib-only and Python 3.9+ compatible.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_ID = "PL-REF-LP1 FW=1.0.0 SN=PLREF-000001 PROTO=PLDL-1"

STANDALONE_JAVA = """import io.github.mkduncan.peripherallink.PeripheralLink;

public class StandaloneJarApp {
    public static void main(String[] args) {
        try (PeripheralLink pl = new PeripheralLink();
             PeripheralLink.DeviceHandle dev = pl.connect("sim-tcp:192.0.2.10:9100", 2000);
             PeripheralLink.SessionHandle sess = dev.openSession("pl-ref-lp1")) {
            System.out.println(sess.sendCommand("@ID?", true, 2000));
        }
    }
}
"""


def find_jdk_tool(name: str, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    java_home = os.environ.get("JAVA_HOME", "")
    if java_home:
        cand = Path(java_home) / "bin" / (f"{name}.exe" if os.name == "nt" else name)
        if cand.is_file():
            return str(cand)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Could not locate {name} (set JAVA_HOME, add to PATH, or pass --{name})")


def compile_standalone(javac: str, jar_path: Path, src_path: Path, cwd: Path) -> None:
    cmd_rel = [javac, "--release", "8", "-cp", str(jar_path), str(src_path)]
    res = subprocess.run(cmd_rel, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        if "invalid flag: --release" in (res.stderr + res.stdout) or "unrecognized option" in (res.stderr + res.stdout):
            cmd_fb = [javac, "-source", "8", "-target", "8", "-cp", str(jar_path), str(src_path)]
            res = subprocess.run(cmd_fb, cwd=str(cwd), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"javac StandaloneJarApp failed (exit {res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify standalone PeripheralLink Java JAR with only the jar on -cp.")
    ap.add_argument("--jar", required=True, help="Path to peripherallink-<ver>.jar")
    ap.add_argument("--repo-root", default=None, help="SDK repo root (required with --self-test-missing-native)")
    ap.add_argument("--java", default=None, help="Path to java executable")
    ap.add_argument("--javac", default=None, help="Path to javac executable")
    ap.add_argument("--rfc2217-plugin", default=None, help="Optional RFC 2217 plugin path for PeripheralLinkJavaTest")
    ap.add_argument(
        "--self-test-missing-native",
        action="store_true",
        help="Also verify a jar missing native libs fails with UnsatisfiedLinkError",
    )
    args = ap.parse_args()

    jar_src = Path(args.jar).resolve()
    if not jar_src.is_file():
        print(f"ERROR: jar not found: {jar_src}", file=sys.stderr)
        return 1

    java_bin = find_jdk_tool("java", args.java)
    javac_bin = find_jdk_tool("javac", args.javac)
    cp_sep = ";" if os.name == "nt" else ":"

    with tempfile.TemporaryDirectory(prefix="pl_jar_test_") as td:
        tmp = Path(td)
        iso_jar = tmp / jar_src.name
        shutil.copy2(jar_src, iso_jar)
        app_src = tmp / "StandaloneJarApp.java"
        app_src.write_text(STANDALONE_JAVA, encoding="utf-8")

        compile_standalone(javac_bin, iso_jar, app_src, tmp)

        r_app = subprocess.run(
            [java_bin, "-cp", f".{cp_sep}{iso_jar.name}", "StandaloneJarApp"],
            cwd=str(tmp),
            capture_output=True,
            text=True,
            timeout=20,
        )
        if r_app.returncode != 0 or EXPECTED_ID not in r_app.stdout:
            print(
                f"ERROR: StandaloneJarApp failed (rc={r_app.returncode})\n"
                f"STDOUT: {r_app.stdout}\nSTDERR: {r_app.stderr}",
                file=sys.stderr,
            )
            return 1

        # Ten runs, the last four at the same time, and one more leave at most the library that Windows could not delete.
        jni_tmp = tmp / "jni-tmp"
        jni_tmp.mkdir()
        app_cmd = [java_bin, f"-Djava.io.tmpdir={jni_tmp}", "-cp", f".{cp_sep}{iso_jar.name}", "StandaloneJarApp"]
        for count in (1, 1, 1, 1, 1, 1, 4):
            procs = [
                subprocess.Popen(app_cmd, cwd=str(tmp), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(count)
            ]
            for proc in procs:
                out, err = proc.communicate(timeout=60)
                if proc.returncode != 0 or EXPECTED_ID not in out:
                    print(
                        f"ERROR: repeated StandaloneJarApp failed (rc={proc.returncode})\nSTDOUT: {out}\nSTDERR: {err}",
                        file=sys.stderr,
                    )
                    return 1
        subprocess.run(app_cmd, cwd=str(tmp), check=True, capture_output=True, timeout=60)
        leftovers = sorted(p.name for p in jni_tmp.iterdir())
        allowed = 1 if os.name == "nt" else 0
        if len(leftovers) > allowed:
            print(f"ERROR: the loader left {len(leftovers)} folders, expected at most {allowed}: {leftovers}", file=sys.stderr)
            return 1

        test_cmd = [java_bin, "-cp", iso_jar.name, "io.github.mkduncan.peripherallink.PeripheralLinkJavaTest"]
        if args.rfc2217_plugin:
            test_cmd.extend(["--bundled", str(Path(args.rfc2217_plugin).resolve())])
        r_test = subprocess.run(
            test_cmd,
            cwd=str(tmp),
            capture_output=True,
            text=True,
            timeout=20,
        )
        if (
            r_test.returncode != 0
            or "JAVA_JNI_8PLUS_TEST_PASSED" not in r_test.stdout
            or "loaded_from=bundled_jar" not in r_test.stdout
        ):
            print(
                f"ERROR: PeripheralLinkJavaTest (bundled) failed (rc={r_test.returncode})\n"
                f"STDOUT: {r_test.stdout}\nSTDERR: {r_test.stderr}",
                file=sys.stderr,
            )
            return 1

        missing_native_rejected = False
        if args.self_test_missing_native:
            if not args.repo_root:
                print("ERROR: --repo-root is required with --self-test-missing-native", file=sys.stderr)
                return 2
            repo_root = Path(args.repo_root).resolve()
            empty_jar = tmp / "empty-natives.jar"
            r_bld = subprocess.run(
                [
                    sys.executable,
                    str(repo_root / "scripts" / "build_java_jar.py"),
                    "--repo-root",
                    str(repo_root),
                    "--out",
                    str(empty_jar),
                    "--allow-empty-natives",
                    "--javac",
                    javac_bin,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if r_bld.returncode != 0:
                print(
                    f"ERROR: build empty-natives.jar failed (rc={r_bld.returncode})\n"
                    f"STDOUT: {r_bld.stdout}\nSTDERR: {r_bld.stderr}",
                    file=sys.stderr,
                )
                return 1
            r_neg = subprocess.run(
                [java_bin, "-cp", f".{cp_sep}{empty_jar.name}", "StandaloneJarApp"],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                timeout=20,
            )
            if (
                r_neg.returncode == 0
                or "UnsatisfiedLinkError" not in (r_neg.stderr + r_neg.stdout)
                or "META-INF/native/" not in (r_neg.stderr + r_neg.stdout)
            ):
                print(
                    f"ERROR: empty-natives.jar did not fail as expected (rc={r_neg.returncode})\n"
                    f"STDOUT: {r_neg.stdout}\nSTDERR: {r_neg.stderr}",
                    file=sys.stderr,
                )
                return 1
            missing_native_rejected = True

    print(
        f"JAVA_JAR_STANDALONE_OK jar={jar_src.name} bytes={jar_src.stat().st_size} "
        f"missing_native_rejected={str(missing_native_rejected).lower()} "
        f"runs=11 leftover_folders={len(leftovers)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
