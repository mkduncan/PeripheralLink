"""Takes the given processors away from everything else for 25 ms at a time, at any point, as the host of a virtual machine does.
A normal busy loop does not do that: it never stops a program inside a system call. Needs root for the real-time priority."""
import os, random, sys, time

cpus, shortest_ms, longest_ms = [int(c) for c in sys.argv[1].split(",")], float(sys.argv[2]), float(sys.argv[3])
for cpu in cpus[1:]:
    if os.fork() == 0:
        cpus = [cpu]
        break
os.sched_setaffinity(0, [cpus[0]])
os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(50))
random.seed(cpus[0])
while True:
    time.sleep(random.uniform(shortest_ms, longest_ms) / 1000)
    until = time.monotonic() + 0.025
    while time.monotonic() < until:
        pass
