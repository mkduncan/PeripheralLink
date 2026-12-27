"""What `record` costs for each command, and how long this machine sleeps when asked for a few milliseconds."""
import select, socket, statistics as st, subprocess, sys, tempfile, threading, time
from pathlib import Path

cli = sys.argv[1]
server = socket.create_server(("127.0.0.1", 0), backlog=8)


def device():
    while True:
        c, _ = server.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with c:
            while c.recv(100):
                c.sendall(b"OK 1\r\n")


threading.Thread(target=device, daemon=True).start()
with tempfile.TemporaryDirectory() as d:
    def record(n, uri, k):
        cmds = Path(d) / "c.txt"
        cmds.write_text("".join(f"@SET media.darkness={i % 30}\n" for i in range(n)))
        began = time.monotonic()
        subprocess.run([cli, "--json", "--commands", str(cmds), "record", str(Path(d) / f"{n}-{k}.jsonl"), uri], check=True, capture_output=True, timeout=200)
        return time.monotonic() - began
    for n in (1, 6, 100):
        took = [record(n, f"tcp:127.0.0.1:{server.getsockname()[1]}", k) for k in range(5)]
        print(f"MEASURE tcp commands={n} seconds={[round(x, 3) for x in took]} per_command_ms={1000 * st.median(took) / n:.1f}")
    took = [record(600, "sim-tcp:192.0.2.10:9100", k) for k in range(3)]
    print(f"MEASURE simulated commands=600 seconds={[round(x, 2) for x in took]} per_command_ms={1000 * st.median(took) / 600:.1f}")


def timed(action, times):
    out = []
    for _ in range(times):
        began = time.monotonic(); action(); out.append(1000 * (time.monotonic() - began))
    out.sort()
    return f"median={st.median(out):.1f} p90={out[int(times * .9)]:.1f} max={out[-1]:.1f}"


a, b = socket.socketpair()
for ms in (5, 25, 50):
    print(f"MEASURE sleep {ms} ms: {timed(lambda: time.sleep(ms / 1000), 100)}; select {ms} ms: {timed(lambda: select.select([a], [], [], ms / 1000), 100)}")
