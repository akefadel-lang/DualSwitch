"""Linux loopback only. Equal packet counts, measured time and socket losses."""
import argparse
from contextlib import ExitStack
import os
import tempfile

from udp_round61 import DEMO, HOST, key, start, finish
from udp_round64 import ports, results
from bench_udp_round65 import udp_counters


def trial(rep, cpus, n, rate, seconds, fixed, spin):
    assert rate % n == 0
    count = rate * seconds // n
    before = udp_counters()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        opts = ["--workers", str(n), "--port", str(ports(n)), "--test-keys",
                key(tmp, "once", 96*n), "--batch", "32", "--fixed", str(fixed),
                "--spin-us", str(spin)]
        server = start(stack, [DEMO, "server", *opts, "--stats", "1", "--latency", "1",
                               "--cpus", ",".join(map(str, cpus[1:2*n:2])),
                               "--duration-ms", str(seconds*1000 + 600)])
        client = start(stack, [DEMO, "client", "--host", HOST, *opts, "--cpus",
                               ",".join(map(str, cpus[:2*n:2])), "--packets", str(count),
                               "--rate-pps", str(rate // n), "--duration-ms", str(seconds*1000 + 400)])
        tx, sending = results(finish(client), n, "sent")
        rx, receiving = results(finish(server), n, "accepted")
    after = udp_counters()
    sent, accepted = int(tx["sent"]), int(rx["accepted"])
    assert sent == count*n and 0 < accepted <= sent, (tx, rx)
    assert rx["rejected"] == rx["malformed"] == rx["missing"] == "0", rx
    assert int(rx["samples"]) == accepted and int(rx["sockets_measured"]) == n, rx
    assert rx["pending_bytes"] == "0" and int(rx["socket_drops"]) == sent-accepted, rx
    for src, dst in zip(sending, receiving):
        assert 0 < int(dst["packets"]) <= int(src["packets"]) == count
    elapsed = float(tx["elapsed_s"])
    assert 0 < elapsed and int(rx["late_at_read"]) <= int(rx["late_1ms"]) <= accepted
    row = [rep, n, rate, seconds, fixed, spin, sent, accepted, sent - accepted,
           rx["socket_drops"], rx["pending_bytes"], rx["rcvbuf_bytes"]]
    row.extend(after[k] - before[k] for k in ("RcvbufErrors", "InErrors", "SndbufErrors"))
    row.extend([tx["elapsed_s"], round(sent/elapsed), round(accepted/elapsed),
                tx["data_cpu_s"], rx["data_cpu_s"]])
    row.extend(rx[k] for k in ("p50_us", "p95_us", "p99_us", "overflow",
                               "late_1ms", "late_at_read", "late_processing"))
    print("udp", *row, sep=",", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirm", action="store_true", help="two seconds per point")
    parser.add_argument("--spin-us", type=int, choices=[0, 60], default=0)
    args = parser.parse_args()
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 12:
        parser.error("need 12 logical CPUs")
    print("CPUs", cpus)
    print("kind,rep,pairs,total_pps,seconds,fixed,spin_us,sent,accepted,lost,socket_drops,"
          "pending_bytes,rcvbuf_bytes,rcvbuf_errors,in_errors,sndbuf_errors,elapsed_s,"
          "sent_pps,accepted_pps,tx_cpu_s,rx_cpu_s,p50_us,p95_us,p99_us,overflow,"
          "late_1ms,late_at_read,late_processing")
    rates = (180000, 200000, 240000, 300000, 360000)
    cases = [(n, rate) for n in (1, 2) for rate in rates]
    cases += [(n, rate) for n in (4, 6) for rate in (120000, 240000, 360000)]
    if args.confirm:
        cases = [(n, rate) for n in (1, 2) for rate in (180000, 200000, 240000, 300000)]
        cases += [(4, 240000), (6, 240000)]
    for rep in range(1, 4):
        for i, (n, rate) in enumerate(cases):
            for fixed in ((0, 1) if (rep+i) % 2 else (1, 0)):
                trial(rep, cpus, n, rate, 2 if args.confirm else 1, fixed, args.spin_us)


if __name__ == "__main__":
    main()
