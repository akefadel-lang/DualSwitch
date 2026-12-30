"""Bounded IPv4 loopback checks for per-session parallel UDP."""
from contextlib import ExitStack
from pathlib import Path
import os
import socket
import subprocess as sp
import tempfile

from udp_round61 import AUTH, DEMO, HOST, endpoint, finish, key, start
from udp_round63 import fields


def bind(stack, port):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((HOST, port))
    sock.settimeout(2)
    return sock


def ports(count):
    for _ in range(32):
        with ExitStack() as stack:
            first = stack.enter_context(endpoint()).getsockname()[1]
            if first + count > 65536:
                continue
            try:
                for i in range(1, count):
                    bind(stack, first + i)
            except OSError:
                continue
            return first
    raise RuntimeError("no consecutive loopback ports available")


def results(out, count, role):
    totals = fields(out)
    assert int(totals["workers"]) == count, out
    parts = [fields(line) for line in out.splitlines() if line.startswith("worker=")]
    if count > 1:
        assert [int(w["worker"]) for w in parts] == list(range(count)), out
        assert sum(int(w["packets"]) for w in parts) == int(totals[role]), out
        assert sum(int(w["failed"]) for w in parts) == int(totals["failed_workers"]), out
        if role == "accepted":
            assert sum(int(w["rejects"]) for w in parts) == int(totals["rejected"]), out
            assert sum(int(w["bad_lengths"]) for w in parts) == int(totals["malformed"]), out
    return totals, parts


def boundaries(tmp):
    cpu = str(min(os.sched_getaffinity(0)))
    private = key(tmp, "limits", 192)
    base = [DEMO, "server", "--test-keys", private, "--workers", "2"]
    for args in (["--workers", "0"], ["--workers", "65"], ["--port", "65535"],
                 ["--cpus", cpu], ["--cpus", cpu + "," + cpu], ["--cpus", "-1,1"],
                 ["--cpus", cpu + ",999999"], ["--cpus", "0,1,"]):
        r = sp.run(base + args, capture_output=True, timeout=3)
        assert r.returncode == 2 and not r.stdout, r
    with ExitStack() as stack:
        first = ports(2)
        bind(stack, first + 1)
        r = sp.run(base + ["--port", str(first)], capture_output=True, timeout=3)
        assert r.returncode == 1 and not r.stdout and b"UDP socket setup" in r.stderr, r
        bind(stack, first)
    for exe, stride in ((DEMO, 96), (AUTH, 32)):
        arg = "--test-keys" if exe == DEMO else "--psk-file"
        for kind in ("short", "duplicate", "zero"):
            path = Path(key(tmp, f"bad{stride}{kind}", stride * 2))
            raw = path.read_bytes()
            if kind == "short":
                path.write_bytes(raw[:-1])
            else:
                second = raw[:32] if kind == "duplicate" else bytes(32)
                path.write_bytes(raw[:stride] + second + raw[stride + 32:])
            r = sp.run([exe, "server", arg, path, "--workers", "2"],
                       capture_output=True, timeout=3)
            assert r.returncode == 1 and b"session setup failed" in r.stderr and not r.stdout, r
    print("PASS CPU lists, port rollback, worker limits, short/zero/duplicate private keys")


def direct(tmp, exe, count, wrong=False):
    auth = exe == AUTH
    size = 32 if auth else 96
    name = f"direct{count}{size}{wrong}"
    private = key(tmp, name, size * count)
    opts = ["--workers", str(count), "--port", str(ports(count)), "--batch", "32"]
    if auth:
        opts += ["--handshake-ms", "1200", "--psk-file", private]
    else:
        opts += ["--test-keys", private]
    cpus = sorted(os.sched_getaffinity(0))[:count]
    pin = ["--cpus", ",".join(map(str, cpus))] if len(cpus) == count else []
    with ExitStack() as stack:
        server = start(stack, [exe, "server", *opts, *pin, "--latency", "1",
                               "--duration-ms", "600"])
        if wrong:
            other = Path(key(tmp, name + "wrong", size * count))
            other.write_bytes(Path(private).read_bytes()[:-size] + os.urandom(size))
            opts[-1] = str(other)
        client = start(stack, [exe, "client", "--host", HOST, *opts,
                               "--duration-ms", "400", "--packets", "65"])
        tx, senders = results(finish(client, int(wrong)), count, "sent")
        rx, receivers = results(finish(server, int(wrong)), count, "accepted")
        if wrong:
            assert tx["sent"] == rx["accepted"] == "0", (tx, rx)
            assert int(tx["failed_workers"]) == int(rx["failed_workers"]) == count
            print("PASS one failed DTLS exchange cancels the local start gate")
            return
        assert int(tx["sent"]) == int(rx["accepted"]) == 65 * count
        assert rx["rejected"] == rx["malformed"] == rx["missing"] == "0"
        assert rx["samples"] == rx["accepted"]
        assert all(w["packets"] == "65" for w in senders + receivers)
        if pin:
            assert [int(w["cpu"]) for w in receivers] == cpus
        print("PASS parallel", exe.name, "workers", count, "accepted", rx["accepted"])


def isolate(tmp, empty):
    with ExitStack() as stack:
        n = 3
        private = key(tmp, f"relay{empty}", n * 96)
        opts = ["--workers", str(n), "--test-keys", private]
        base = ports(n)
        relays = [bind(stack, base + i) for i in range(n)]
        client = start(stack, [DEMO, "client", "--host", HOST, *opts,
                               "--port", str(base), "--packets", "1"])
        assert fields(finish(client))["sent"] == str(n)
        records = [s.recv(65535) for s in relays]
        assert all(len(r) == 338 and int.from_bytes(r[:8], "little") == 1 for r in records)
        target = ports(n)
        server = start(stack, [DEMO, "server", *opts, "--port", str(target),
                               "--duration-ms", "400", "--latency", "1"])
        for i, sock in enumerate(relays):
            dst = (HOST, target + i)
            for j, data in enumerate(records):
                if i != j:
                    sock.sendto(data, dst)
            sock.sendto(records[i] + b"x", dst)
            if not (empty and i == n - 1):
                sock.sendto(records[i], dst)
                sock.sendto(records[i], dst)
        rx, parts = results(finish(server, int(empty)), n, "accepted")
        assert int(rx["failed_workers"]) == int(empty)
        assert int(rx["samples"]) == n - int(empty)
        for i, w in enumerate(parts):
            ok = int(not (empty and i == n - 1))
            assert int(w["packets"]) == ok and int(w["rejects"]) == n - 1 + ok, w
            assert w["bad_lengths"] == "1"
        print("PASS same sequence on three isolated sessions, wrong ports, replay, empty", empty)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    with tempfile.TemporaryDirectory() as tmp:
        boundaries(tmp)
        for workers in (2, 4, 6, 12):
            direct(tmp, DEMO, workers)
        direct(tmp, AUTH, 3)
        direct(tmp, AUTH, 2, wrong=True)
        isolate(tmp, False)
        isolate(tmp, True)
