"""Short client and server loopback comparison. No external addresses."""
from contextlib import ExitStack
from pathlib import Path
import argparse
import os
import tempfile

from udp_round61 import DEMO, HOST, finish, key, port, start
from udp_round63 import fields


def run(rep, cpus, exe, tx_limit, rx_limit, pps):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        opts = ["--test-keys", key(tmp, "once", 96), "--port", port()]
        # A zero limit denotes the historical Round 61 binary only.
        server_args = ["--batch", str(rx_limit), "--latency", str(int(bool(pps)))] if rx_limit else []
        client_args = ["--batch", str(tx_limit)] if tx_limit else []
        server = start(stack, [exe, "server", *opts, *server_args, "--duration-ms", "650"])
        os.sched_setaffinity(server.pid, {cpus[1]})
        client = start(stack, [exe, "client", "--host", HOST, *opts, *client_args,
                               "--rate-pps", str(pps), "--duration-ms", "350"])
        tx = fields(finish(client))
        rx = fields(finish(server))
        sent, accepted = int(tx["sent"]), int(rx["accepted"])
        assert 0 < accepted <= sent and rx["rejected"] == rx["malformed"] == "0", rx
        if pps:
            assert int(rx["samples"]) == accepted and rx["missing"] == "0", rx
        mbps = accepted * 338 * 8 / float(tx["elapsed_s"]) / 1e6
        batches = int(rx.get("rx_batches", accepted))
        values = [rep, tx_limit, rx_limit, pps, sent, accepted, sent - accepted,
                  tx["elapsed_s"], f"{mbps:.3f}", f"{accepted / batches:.2f}"]
        values.extend(rx.get(k, "-") for k in ("p50_us", "p95_us", "p99_us", "overflow"))
        print("udp", *values, sep=",", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    parser = argparse.ArgumentParser()
    parser.add_argument("--round61", type=Path, help="optional original loopback-only Round 61 binary")
    args = parser.parse_args()
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2:
        raise RuntimeError("need two available CPUs")
    # Child processes inherit the sender CPU. Move the listening server before TX.
    os.sched_setaffinity(0, {cpus[0]})
    print(f"sender={cpus[0]} receiver={cpus[1]}")
    print("kind,rep,tx,rx,pps,sent,accepted,lost,elapsed_s,accepted_Mbit_s,mean_rx,p50_us,p95_us,p99_us,overflow")
    cases = [(DEMO, 1, 1, 0), (DEMO, 1, 32, 0), (DEMO, 32, 16, 0),
             (DEMO, 32, 32, 0), (DEMO, 1, 1, 40000), (DEMO, 32, 32, 40000)]
    if args.round61:
        cases.insert(0, (args.round61.resolve(), 0, 0, 0))
    for rep in range(5):
        for case in (reversed(cases) if rep % 2 else cases):
            run(rep, cpus, *case)


if __name__ == "__main__":
    main()
