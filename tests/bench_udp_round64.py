"""Short parallel UDP loopback measurements. Each pair gets independent keys."""
import argparse
from contextlib import ExitStack
import os
import tempfile

from udp_round61 import DEMO, HOST, key, start, finish
from udp_round64 import ports, results


def run(rep, cpus, n, pps, shared):
    send = cpus[:n] if shared else cpus[:2*n:2]
    receive = cpus[:n] if shared else cpus[1:2*n:2]
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        opts = ["--workers", str(n), "--port", str(ports(n)), "--test-keys",
                key(tmp, "once", 96*n), "--batch", "32"]
        server = start(stack, [DEMO, "server", *opts, "--cpus", ",".join(map(str, receive)),
                               "--latency", str(int(bool(pps))), "--duration-ms", "750"])
        client = start(stack, [DEMO, "client", "--host", HOST, *opts, "--cpus",
                               ",".join(map(str, send)), "--rate-pps", str(pps),
                               "--duration-ms", "400"])
        tx, sending = results(finish(client), n, "sent")
        rx, receiving = results(finish(server), n, "accepted")
        assert rx["rejected"] == rx["malformed"] == "0", rx
        sent, accepted = int(tx["sent"]), int(rx["accepted"])
        assert 0 < accepted <= sent, (tx, rx)
        if pps:
            assert int(rx["samples"]) == accepted and rx["missing"] == "0", rx
        if n > 1:
            assert [int(w["cpu"]) for w in sending] == send
            assert [int(w["cpu"]) for w in receiving] == receive
            for src, dst in zip(sending, receiving):
                assert 0 < int(dst["packets"]) <= int(src["packets"]), (src, dst)
        counts = [int(w["packets"]) for w in receiving] or [accepted]
        elapsed = float(tx["elapsed_s"])
        mbps = accepted * 338 * 8 / elapsed / 1e6
        row = [rep, "shared" if shared else "separate", n, pps, sent, accepted,
               sent - accepted, tx["elapsed_s"], f"{mbps:.3f}", min(counts), max(counts),
               tx["data_cpu_s"], rx["data_cpu_s"], f"{accepted / int(rx['rx_batches']):.2f}"]
        row.extend(rx.get(k, "-") for k in ("p50_us", "p95_us", "p99_us", "overflow"))
        print("udp", *row, sep=",", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixed-load", action="store_true",
                        help="compare 120k and 600k packets/s in total across worker counts")
    parser.add_argument("--shared-12", action="store_true",
                        help="also test 12 pairs sharing 12 logical CPUs")
    args = parser.parse_args()
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2 or (args.shared_12 and len(cpus) < 12):
        parser.error("need two available CPUs, or 12 for --shared-12")
    print("available CPUs", cpus)
    print("kind,rep,placement,pairs,pps_each,sent,accepted,lost,elapsed_s,accepted_Mbit_s,"
          "min_rx,max_rx,tx_cpu_s,rx_cpu_s,mean_batch,p50_us,p95_us,p99_us,overflow")
    widths = (1, 2, 3, 4, 6, 12) if args.fixed_load else (1, 2, 4, 6, 12)
    cases = [(w, False) for w in widths if w * 2 <= len(cpus)]
    if args.shared_12:
        cases.append((12, True))
    for rep in range(5):
        for n, shared in (reversed(cases) if rep % 2 else cases):
            rates = (120000 // n, 600000 // n) if args.fixed_load else (0, 40000)
            for pps in rates:
                run(rep, cpus, n, pps, shared)


if __name__ == "__main__":
    main()
