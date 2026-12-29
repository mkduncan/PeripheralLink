"""Never merged: how often does pip end without a word on a busy Windows, with and without Ctrl+Break in other process groups?"""
import collections, os, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path

GROUP = subprocess.CREATE_NEW_PROCESS_GROUP
SCRIPT = """$ErrorActionPreference = 'Stop'
python -m venv pl-venv
"VENV $LASTEXITCODE"
.\pl-venv\Scripts\python -m pip install (Get-Item peripherallink-*.whl).FullName
"PIP $LASTEXITCODE"
.\pl-venv\Scripts\python -c "import peripherallink"
"IMPORT $LASTEXITCODE"
"""


def install(wheel: str, until: float) -> None:
    seen: collections.Counter = collections.Counter()
    environment = {**os.environ, "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    while time.time() < until:
        with tempfile.TemporaryDirectory(prefix="pl_wheel_", ignore_cleanup_errors=True) as td:
            shutil.copy(wheel, td)
            start = time.monotonic()
            done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SCRIPT], cwd=td, env=environment,
                                  text=True, capture_output=True, timeout=900)
            codes = tuple(line for line in done.stdout.splitlines() if line.startswith(("VENV", "PIP", "IMPORT")))
            seen[codes] += 1
            if codes != ("VENV 0", "PIP 0", "IMPORT 0"):
                print(f"FOUND at {time.strftime('%H:%M:%S')} after {time.monotonic() - start:.1f} s rc={done.returncode} {codes}\n--- out\n{done.stdout}\n--- err\n{done.stderr}", flush=True)
    print("INSTALLS", dict(seen), flush=True)


def stopper(until: float) -> None:
    ended: collections.Counter = collections.Counter()
    with tempfile.TemporaryDirectory(prefix="pl_stop_", ignore_cleanup_errors=True) as td:
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", "v"], cwd=td, check=True)
        python = str(Path(td) / "v/Scripts/python.exe")
        while time.time() < until:
            waits = subprocess.Popen([python, "-c", "import time; print('WAITS', flush=True)\nfor _ in range(600): time.sleep(0.1)"],
                                     stdout=subprocess.PIPE, text=True, creationflags=GROUP)
            waits.stdout.readline()
            waits.send_signal(signal.CTRL_BREAK_EVENT)
            ended[waits.wait(60)] += 1
    print("STOPPED", dict(ended), flush=True)


def main() -> int:
    if sys.argv[1] == "install":
        install(sys.argv[2], float(sys.argv[3]))
        return 0
    if sys.argv[1] == "stopper":
        stopper(float(sys.argv[2]))
        return 0
    wheel, minutes, ctrl = str(Path(sys.argv[2]).resolve()), float(sys.argv[3]), sys.argv[4] == "true"
    until = time.time() + minutes * 60
    busy = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(4)]
    parts = [subprocess.Popen([sys.executable, __file__, "install", wheel, str(until)], creationflags=GROUP) for _ in range(2)]
    if ctrl:
        parts.append(subprocess.Popen([sys.executable, __file__, "stopper", str(until)], creationflags=GROUP))
    codes = [part.wait() for part in parts]
    for one in busy:
        one.kill()
    print("PARTS", codes)
    return 0


sys.exit(main())
