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


def t_flush(fd, thorough):
    """`tcflush` leaves out what the system is still about to deliver; a look at the port delivers it."""
    import select, termios
    termios.tcflush(fd, termios.TCIFLUSH)
    if thorough:
        select.select([fd], [], [], 0)
        termios.tcflush(fd, termios.TCIFLUSH)


def clients_of(server, said, wait_s, a, out):
    """In a thread of its own, because on Linux the priority is the thread's: the device keeps the normal one."""
    if a.nice:
        os.nice(a.nice)
    if a.client_cpus:
        os.sched_setaffinity(0, a.client_cpus)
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
        if wait_s == "stopped":
            threading.Timer(0.005, server.proc.send_signal, [signal.SIGCONT]).start()
        else:
            t_flush(client.fd, a.thorough)
        right, got, ended = t.ask_right_after_another(client, PAIRS, said)
        client.close()
        out.append((said, wait_s, n, right, got, ended))


def work(cpu, a, until, results):
    os.sched_setaffinity(0, a.device_cpus or [cpu % os.cpu_count()])
    tried, wrong = 0, []
    with tempfile.TemporaryDirectory() as d:
        rec = Path(d) / "r.jsonl"
        t.write_verified_pairs_recording(rec, PAIRS)
        while tried < a.clients // a.workers + 1 and time.monotonic() < until:
            for said in BEFORE:
                for wait_s in (0.0, 0.0005, 0.02, "stopped"):
                    if time.monotonic() > until:
                        break
                    out = []
                    with t.LoopServer(a.cli, rec, "pty") as server:
                        thread = threading.Thread(target=clients_of, args=(server, said, wait_s, a, out))
                        thread.start()
                        thread.join()
                    tried += len(out)
                    wrong += [o for o in out if o[4] != b"".join(reply for _, reply in PAIRS)]
    results.put((tried, wrong))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cli")
    ap.add_argument("--clients", type=int, default=8000)
    ap.add_argument("--minutes", type=float, default=7)
    ap.add_argument("--nice", type=int, default=0)
    ap.add_argument("--burners", type=int, default=2, help="for each processor")
    cpu_list = lambda text: [int(c) for c in text.split(",")]
    ap.add_argument("--client-cpus", type=cpu_list)
    ap.add_argument("--device-cpus", type=cpu_list)
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    ap.add_argument("--name", default="")
    ap.add_argument("--thorough", action="store_true")
    ap.add_argument("--expect", choices=("none", "any"), default="none")
    a = ap.parse_args()
    cpus = os.cpu_count()

    def pinned_burn(cpu):
        os.sched_setaffinity(0, [cpu])
        burn()

    burners = [multiprocessing.Process(target=pinned_burn, args=(n % cpus,), daemon=True) for n in range(a.burners * cpus)]
    [b.start() for b in burners]
    results, began = multiprocessing.Queue(), time.monotonic()
    workers = [multiprocessing.Process(target=work, args=(cpu, a, began + a.minutes * 60, results)) for cpu in range(a.workers)]
    [w.start() for w in workers]
    done = [results.get() for _ in workers]
    [w.join() for w in workers]
    [b.kill() for b in burners]
    tried, wrong = sum(d[0] for d in done), [w for d in done for w in d[1]]
    failed, late = [w for w in wrong if not w[3]], [w for w in wrong if w[3]]
    print(f"STRESS {a.name} clients={tried} failed={len(failed)} without_any_reply={sum(not w[4] for w in failed)} "
          f"own_replies_after_one_to_the_client_before={len(late)} seconds={time.monotonic() - began:.0f}", flush=True)
    for w in failed[:12] + late[:6]:
        print("  ", w, flush=True)
    return 0 if a.expect == "any" else 1 if failed or tried < 5000 else 0


if __name__ == "__main__":
    sys.exit(main())
