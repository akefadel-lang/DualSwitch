"""Timer control without UDP. One independent process per pinned guest CPU."""
import multiprocessing as mp
import os
import time

PERIOD_NS = 1_000_000
TICKS = 2000


def measure(cpu, gate, start, output):
    os.sched_setaffinity(0, {cpu})
    gate.wait(timeout=5)
    times = []
    deadline = start.value
    for _ in range(TICKS):
        deadline += PERIOD_NS
        remaining = deadline - time.monotonic_ns()
        if remaining > 0:
            time.sleep(remaining / 1e9)
        times.append(max(0, time.monotonic_ns() - deadline) // 1000)
    output.put((cpu, times))


def trial(cpus):
    start = mp.Value("q", 0)
    gate = mp.Barrier(len(cpus) + 1)
    output = mp.Queue()
    children = [mp.Process(target=measure, args=(cpu, gate, start, output)) for cpu in cpus]
    try:
        for p in children:
            p.start()
        start.value = time.monotonic_ns() + 200_000_000
        gate.wait(timeout=5)
        rows = dict(output.get(timeout=6) for p in children)
        for p in children:
            p.join(2)
            if p.exitcode != 0:
                raise RuntimeError("timer worker failed")
        for role, selected in [("tx", cpus[::2]), ("rx", cpus[1::2])]:
            samples = sorted(t for cpu in selected for t in rows[cpu])
            n = len(samples)
            print("timer", n//TICKS, role, n, samples[n//2-1], samples[n*99//100-1],
                  samples[-1], sum(t >= 1000 for t in samples), sep=",", flush=True)
    finally:
        for p in children:
            if p.is_alive():
                p.kill()
                p.join()
        output.close()


if __name__ == "__main__":
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 12:
        raise RuntimeError("need 12 logical CPUs")
    print("kind,pairs,role,deadlines,p50_us,p99_us,max_us,late_1ms")
    for pairs in (1, 2, 4, 6):
        trial(cpus[:pairs*2])
