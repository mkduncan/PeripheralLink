"""The test of the recorded times alone, without giving up."""
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, "scripts")
import test_cli_recorded_times as t

for transport in ("tcp", "pty"):
    try:
        with tempfile.TemporaryDirectory() as td:
            t.test_replies_at_their_time(sys.argv[1], Path(td), transport)
    except AssertionError:
        print("TIMES_LATE", transport)
