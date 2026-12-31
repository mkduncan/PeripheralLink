"""The key test alone, at several speeds, without giving up."""
import sys
sys.path.insert(0, "scripts")
import test_cli_terminal as t

for speed in (0, 250_000, 1_000_000):
    console = t.make_console()
    try:
        t.test_a_key_is_not_held_up([sys.argv[1]], console, "tcp", speed)
    except AssertionError as e:
        print("KEYS_LATE", speed, str(e)[:300])
    finally:
        console.close()
