"""Short paced Linux loopback comparisons. Use an isolated network namespace."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile

from udp_round61 import DEMO, HOST, key, start, finish
from udp_round64 import ports, results


def udp_counters():
    header, data = [line.split()[1:] for line in Path("/proc/net/snmp").read_text().splitlines()
                    if line.startswith("Udp:")]
    return dict(zip(header, map(int, data)))


def trial(rep, cpus, n, rate, tx_wait, rx_wait, smooth=None, duration_ms=400):
    assert rate % n == 0
    before = udp_counters()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        opts = ["--workers", str(n), "--port", str(ports(n)), "--test-keys",
                key(tmp, "once", 96*n), "--batch", "32"]
        server = start(stack, [DEMO, "server", *opts, "--stats", "1", "--latency", "1",
                               "--cpus", ",".join(map(str, cpus[1:2*n:2])),
                               "--spin-us", str(rx_wait), "--duration-ms", str(duration_ms + 250)])
        client = start(stack, [DEMO, "client", "--host", HOST, *opts, "--cpus",
                               ",".join(map(str, cpus[:2*n:2])), "--spin-us", str(tx_wait),
                               "--smooth", str(smooth or 0), "--rate-pps", str(rate // n), "--duration-ms", str(duration_ms)])
        tx, sending = results(finish(client), n, "sent")
        rx, receiving = results(finish(server), n, "accepted")
    after = udp_counters()
    sent, accepted = int(tx["sent"]), int(rx["accepted"])
    assert 0 < accepted <= sent and rx["rejected"] == rx["malformed"] == "0", rx
    assert int(rx["samples"]) == accepted and rx["missing"] == "0", rx
    assert int(rx["sockets_measured"]) == n, rx
    for src, dst in zip(sending, receiving):
        assert 0 < int(dst["packets"]) <= int(src["packets"])
    elapsed = float(tx["elapsed_s"])
    row = [rep, n, rate, tx_wait, rx_wait, sent, accepted, sent - accepted,
           rx["socket_drops"], rx["pending_bytes"], rx["rcvbuf_bytes"]]
    row.extend(after[k] - before[k] for k in ("RcvbufErrors", "InErrors", "SndbufErrors"))
    row.extend([tx["elapsed_s"], f"{accepted * 338 * 8 / elapsed / 1e6:.3f}",
                tx["data_cpu_s"], rx["data_cpu_s"]])
    row.extend(rx[k] for k in ("p50_us", "p95_us", "p99_us", "overflow"))
    if smooth is not None:
        row.append(smooth)
    print("udp", *row, sep=",", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--confirm", action="store_true", help="one-second checks near the loss boundary")
    mode.add_argument("--compare-smoothing", action="store_true", help="alternate pacing modes")
    mode.add_argument("--sweep", action="store_true", help="repeat a bounded rate ladder")
    args = parser.parse_args()
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < (2 if args.sweep or args.compare_smoothing or args.confirm else 4):
        parser.error("need two CPUs for a rate sweep or four for the spin comparison")
    print("CPUs", cpus)
    print("kind,rep,pairs,total_pps,tx_spin,rx_spin,sent,accepted,lost,socket_drops,"
          "pending_bytes,rcvbuf_bytes,rcvbuf_errors,in_errors,sndbuf_errors,elapsed_s,"
          "accepted_Mbit_s,tx_cpu_s,rx_cpu_s,p50_us,p95_us,p99_us,overflow" + (",smooth" if args.compare_smoothing else ""))
    cases = [(n, rate, tx, rx) for n in (2, 6) for rate in (120000, 600000)
             for tx, rx in ((0, 0), (60, 0), (0, 60), (60, 60))]
    if args.sweep:
        cases = [(n, rate, 0, 0) for n in (1, 2, 4)
                 for rate in (120000, 180000, 240000, 300000, 360000, 480000, 600000)]
    if args.compare_smoothing:
        cases = [(n, rate, 0, 0, smooth) for n in (1, 2, 4)
                 for rate in (240000, 300000, 360000, 600000) for smooth in (0, 1)]
    if args.confirm:
        cases = [(n, rate, 0, 0) for n in (1, 2) for rate in (120000, 180000, 200000)]
    for rep in range(3):
        for case in (reversed(cases) if rep % 2 else cases):
            if case[0]*2 <= len(cpus):
                trial(rep, cpus, *case, duration_ms=1000 if args.confirm else 400)


if __name__ == "__main__":
    main()
