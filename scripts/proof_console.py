"""Only on this branch: which process is left after `pl-cli terminal` has ended, and for how long."""
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cli_terminal as terminal

LOG = None


def say(*what) -> None:
    print(f"{time.strftime('%H:%M:%S')}", *what, file=LOG, flush=True)


def look(pid: int) -> list[str]:
    query = (f"Get-CimInstance Win32_Process -Filter 'ParentProcessId = {pid}' | ForEach-Object {{ "
             "\"$($_.ProcessId) | $($_.Name) | created $($_.CreationDate.ToString('HH:mm:ss.fff')) | $($_.CommandLine)\" }")
    r = subprocess.run(["powershell", "-NoProfile", "-Command", query], capture_output=True, text=True, timeout=120, check=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    return r.stdout.strip().splitlines()


def children_of(pid: int) -> str:
    began = time.monotonic()
    found = look(pid)
    alive = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW).stdout
    say(f"children of {pid} after {time.monotonic() - began:.1f} s, alive={'pl-cli' in alive}: {found}")
    if found and "pl-cli" not in alive:
        say("LEFT", pid, found)
        for _ in range(10):
            time.sleep(1)
            found = look(pid)
            say(f"  {time.monotonic() - began:.1f} s later: {found}")
            if not found:
                break
    return "\n".join(found)


def worker(number: str, cli: str, seconds: str) -> int:
    global LOG
    LOG = open(f"proof-console-{number}.txt", "w", encoding="utf-8")
    sys.stdout = LOG
    terminal.children_of = children_of
    until = time.monotonic() + float(seconds)
    rounds = bad = 0
    console = terminal.make_console()
    while time.monotonic() < until:
        rounds += 1
        try:
            terminal.test_the_console_is_restored([cli], console)
        except BaseException:
            bad += 1
            traceback.print_exc(file=LOG)
    say(f"WORKER {number} rounds={rounds} bad={bad}")
    LOG.flush()
    os._exit(0)


def main() -> int:
    if sys.argv[1] == "--worker":
        return worker(*sys.argv[2:])
    cli, seconds = sys.argv[1:]
    hidden = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=subprocess.SW_HIDE)
    workers = [subprocess.Popen([sys.executable, __file__, "--worker", str(n), cli, seconds], creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=hidden)
               for n in range(4)]
    for w in workers:
        w.wait()
    for n in range(4):
        print(f"=== worker {n}")
        print(Path(f"proof-console-{n}.txt").read_text(encoding="utf-8", errors="replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
