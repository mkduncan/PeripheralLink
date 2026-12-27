"""Runs test_terminal_client_right_after_another itself many times, several at once."""
import multiprocessing, sys, tempfile, time, traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import test_cli_serve as t


def run(n):
    began = time.monotonic()
    with tempfile.TemporaryDirectory() as d:
        try:
            t.test_terminal_client_right_after_another(sys.argv[1], Path(d))
            return "", time.monotonic() - began
        except BaseException:
            return traceback.format_exc()[-1500:], time.monotonic() - began


if __name__ == "__main__":
    with multiprocessing.Pool(int(sys.argv[3])) as pool:
        done = pool.map(run, range(int(sys.argv[2])), chunksize=1)
    failed = [text for text, _ in done if text]
    print(f"STRESS the_test_itself runs={len(done)} clients={455 * len(done)} failed={len(failed)} longest_s={max(s for _, s in done):.0f}")
    print("\n".join(failed[:3]))
    sys.exit(1 if failed else 0)
