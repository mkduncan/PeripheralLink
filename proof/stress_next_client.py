"""Clients that open the port of `serve --pty --loop` right after another one, many times over, with all processors loaded."""
import argparse, json, multiprocessing, os, signal, sys, tempfile, threading, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import test_cli_serve as t

PAIRS = [(b"ID?\r\n", b"DEVICE\r\n"), (b"BYE\r\n", b"CLOSED\r\n")]
BEFORE = [b"", b"I", b"ID?\r", b"ID?\r\n", b"WHO?\r\n", b"ID?\r\nID?\r\n", b"ID?\r\nBYE\r\n"]


def burn():
    while True:
        pass


def work(cli, clients, until, results):
    tried, wrong = 0, []
    with tempfile.TemporaryDirectory() as d:
        rec = Path(d) / "r.jsonl"
        t.write_verified_pairs_recording(rec, PAIRS)
        while tried < clients and time.monotonic() < until:
            for said in BEFORE:
                for wait_s in (0.0, 0.0005, 0.02, "stopped"):
                    with t.LoopServer(cli, rec, "pty") as server:
                        for n in range(20):
                            if wait_s == "stopped":
                                server.proc.send_signal(signal.SIGSTOP)
                            left = t.FaultClient(server.ready)
                            if said:
                                os.write(left.fd, said)
                            if wait_s != "stopped":
                                time.sleep(wait_s)
                            left.close()
                            client = t.FaultClient(server.ready)
                            t_flush(client.fd) if wait_s != "stopped" else threading.Timer(0.005, server.proc.send_signal, [signal.SIGCONT]).start()
                            got, ended = [], []
                            for request, reply in PAIRS:
                                got.append(b"".join(client.ask(request, len(reply), wait_s=2.0)))
                                ended.append(client.ended)
                            client.close()
                            tried += 1
                            if got != [reply for _, reply in PAIRS]:
                                wrong.append(repr((said, wait_s, n, got, ended)))
                    if time.monotonic() > until:
                        break
    results.put((tried, wrong))


def t_flush(fd):
    import termios
    termios.tcflush(fd, termios.TCIFLUSH)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cli"); ap.add_argument("--clients", type=int, default=8000); ap.add_argument("--minutes", type=float, default=7)
    ap.add_argument("--must-fail", action="store_true")
    a = ap.parse_args()
    cpus = os.cpu_count()
    burners = [multiprocessing.Process(target=burn, daemon=True) for _ in range(2 * cpus)]
    [b.start() for b in burners]
    results, began = multiprocessing.Queue(), time.monotonic()
    workers = [multiprocessing.Process(target=work, args=(a.cli, a.clients // cpus + 1, began + a.minutes * 60, results)) for _ in range(cpus)]
    [w.start() for w in workers]
    done = [results.get() for _ in workers]
    [w.join() for w in workers]; [b.kill() for b in burners]
    tried, wrong = sum(d[0] for d in done), [w for d in done for w in d[1]]
    print(f"STRESS clients={tried} failed={len(wrong)} cpus={cpus} busy_loops={len(burners)} seconds={time.monotonic() - began:.0f}")
    for w in wrong[:40]:
        print("  ", w)
    if a.must_fail:
        return 0 if wrong else 1
    return 1 if wrong or tried < 5000 else 0


if __name__ == "__main__":
    sys.exit(main())
