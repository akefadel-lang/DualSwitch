"""Synthetic Linux loopback checks for loss accounting and load changes."""
from contextlib import ExitStack
import os
import signal
import subprocess as sp
import tempfile

from udp_round61 import AUTH, DEMO, HOST, key, start, finish
from udp_round63 import fields
from udp_round64 import ports, results
from bench_udp_round65 import udp_counters


def limits(tmp):
    opts = ["--workers", "2", "--test-keys", key(tmp, "bad", 192), "--duration-ms", "50"]
    for args in (["--worker-pps", "1"], ["--load-pps", "100"],
                 ["--spin-us", "1001"], ["--smooth", "1"], ["--rcvbuf", "1024"]):
        r = sp.run([DEMO, "client", "--host", HOST, *opts, *args], capture_output=True, timeout=3)
        assert r.returncode == 2, r
    for value in ("0", "9999999999999999999", ",200", "100,", "100,,100", "-50",
                  "201", "100", "1,1", ",".join(["100"]*33)):
        r = sp.run([DEMO, "client", "--host", HOST, *opts, "--worker-pps", "100",
                    "--load-pps", value], capture_output=True, timeout=3)
        assert r.returncode == 2, r
    for args in (["--stats", "2"], ["--rcvbuf", "1023"], ["--load-pps", "1"]):
        r = sp.run([DEMO, "server", *opts, *args], capture_output=True, timeout=3)
        assert r.returncode == 2, r
    print("PASS profile syntax, limits, inactive plans and invalid options")


def profile(tmp, exe, *, fixed=False):
    # 200 ms phases, 1 -> 3 -> 1 -> 2 workers. Every active stream
    # resumes its own sequence. A reset would fail the replay check.
    with ExitStack() as stack:
        auth = exe == AUTH
        settings = ["--workers", "3", "--port", str(ports(3)), "--batch", "32",
                    "--psk-file" if auth else "--test-keys",
                    key(tmp, exe.name, (32 if auth else 96)*3)]
        if fixed:
            settings += ["--fixed", "1"]
        if auth:
            settings += ["--handshake-ms", "1400"]
        server = start(stack, [exe, "server", *settings, "--duration-ms", "1250",
                               "--stats", "1", "--spin-us", "25", "--latency", "1"])
        client = start(stack, [exe, "client", "--host", HOST, *settings,
                               "--load-pps", "50,140,50,95", "--worker-pps", "50",
                               "--spin-us", "25", "--smooth", str(int(not fixed)),
                               "--duration-ms", "800"])
        output = finish(client)
        tx, sending = results(output, 3, "sent")
        rx, receiving = results(finish(server), 3, "accepted")
        phases = [fields(line) for line in output.splitlines() if line.startswith("phase=")]
        assert [int(p["active"]) for p in phases] == [1, 3, 1, 2], phases
        assert [int(p["issued"]) for p in phases] == [10, 28, 10, 19], phases
        assert all(p["unissued"] == "0" for p in phases)
        assert tx["sent"] == rx["accepted"] == rx["samples"] == "67", (tx, rx)
        assert rx["rejected"] == rx["malformed"] == rx["socket_drops"] == "0", rx
        assert rx["sockets_measured"] == "3" and rx["pending_bytes"] == "0"
        counts = [int(w["packets"]) for w in sending]
        assert counts == [28, 20, 19] and counts == [int(w["packets"]) for w in receiving], counts
        print("PASS", exe.name, "1/3/1/2 active, continuous sequences, counts", counts)


def queue(tmp, size):
    with ExitStack() as stack:
        opts = ["--test-keys", key(tmp, f"buf{size}", 96), "--port", str(ports(1))]
        server = start(stack, [DEMO, "server", *opts, "--duration-ms", "800",
                               "--stats", "1", "--rcvbuf", str(size)])
        before = udp_counters()
        server.send_signal(signal.SIGSTOP)
        assert os.WIFSTOPPED(os.waitpid(server.pid, os.WUNTRACED)[1])
        try:
            client = start(stack, [DEMO, "client", "--host", HOST, *opts,
                                   "--batch", "32", "--packets", "128"])
            assert fields(finish(client))["sent"] == "128"
        finally:
            server.send_signal(signal.SIGCONT)
        rx = fields(finish(server))
        after = udp_counters()
        lost = 128 - int(rx["accepted"])
        delta = after["RcvbufErrors"] - before["RcvbufErrors"]
        assert rx["rejected"] == rx["malformed"] == rx["pending_bytes"] == "0", rx
        assert lost == int(rx["socket_drops"]) and delta >= lost, (rx, delta)
        if size == 1024:
            assert 0 < lost < 128, rx
        print("PASS requested", size, "actual", rx["rcvbuf_bytes"], "accepted", rx["accepted"],
              "socket drops", lost, "UDP RcvbufErrors delta", delta)
        return lost


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    with tempfile.TemporaryDirectory() as tmp:
        limits(tmp)
        profile(tmp, DEMO)
        profile(tmp, AUTH)
        assert queue(tmp, 1024) > queue(tmp, 8388608)
