"""`python -m peripherallink` is the `pl-cli` that comes with the package: it makes recordings, among other things."""
import os
import subprocess
import sys

from .testing import _PL_CLI

command = [str(_PL_CLI), *sys.argv[1:]]
if os.name == "posix":
    os.execv(command[0], command)
process = subprocess.Popen(command)
while True:
    try:
        sys.exit(process.wait())
    except KeyboardInterrupt:
        pass  # pl-cli has got it too, and finishes the recording
