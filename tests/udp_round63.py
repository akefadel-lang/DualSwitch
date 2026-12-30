"""Linux loopback only. Generate a new test secret for every client."""
from contextlib import ExitStack
import os
import signal
import subprocess as sp
import tempfile

from udp_round61 import AUTH, C, DEMO, HOST, endpoint, finish, key, port, start

SHORT = C / "test_udp_send_round63"


def fields(output):
    return dict(word.split("=", 1) for word in output.split() if "=" in word)


def capture(sock, secret, *, fail=False):
    env = os.environ.copy()
    env.pop("DP_TEST_SEND_ERROR", None)
    if fail:
        env["DP_TEST_SEND_ERROR"] = "1"
    result = sp.run([SHORT, "client", "--host", HOST, "--port", str(sock.getsockname()[1]),
                     "--test-keys", secret, "--batch", "32", "--packets", "83"],
                    env=env, text=True, capture_output=True, timeout=4)
    assert result.returncode == int(fail) and not result.stderr, result
    tx = fields(result.stdout)
    count = 5 if fail else 83
    assert int(tx["sent"]) == count and int(tx["error"]) == int(fail), tx
    assert int(tx["tx_batches"]) == (1 if fail else 18), tx
    sock.settimeout(1)
    data = [sock.recv(65535) for _ in range(count)]
    for i, record in enumerate(data):
        assert len(record) == 338 and int.from_bytes(record[:8], "little") == i + 1
    return data


def mixed(secret, batch):
    with ExitStack() as stack:
        sock = stack.enter_context(endpoint())
        records = capture(sock, secret)
        dest = (HOST, int(port()))
        server = start(stack, [DEMO, "server", "--port", str(dest[1]), "--test-keys",
                               secret, "--duration-ms", "450", "--batch", str(batch),
                               "--latency", "1"])
        # Preload the socket to make the exact batch boundaries deterministic.
        server.send_signal(signal.SIGSTOP)
        assert os.WIFSTOPPED(os.waitpid(server.pid, os.WUNTRACED)[1])
        try:
            bad = records[1][:-1] + bytes([records[1][-1] ^ 1])
            stream = [records[0], bad, records[0], *records[3:80],
                      b"", records[80] + b"x", records[81], records[80][:-1],
                      records[80], records[82], records[1], records[2], records[2]]
            for data in stream:
                sock.sendto(data, dest)
        finally:
            server.send_signal(signal.SIGCONT)
        rx = fields(finish(server))
        assert [int(rx[k]) for k in ("accepted", "rejected", "malformed",
                                    "samples", "missing")] == [83, 3, 3, 83, 0], rx
        assert int(rx["p50_us"]) <= int(rx["p95_us"]) <= int(rx["p99_us"]), rx
        hist = {int(k[5:]): int(v) for k, v in rx.items() if k.startswith("width")}
        assert max(hist) <= batch and sum(hist.values()) == int(rx["rx_batches"]), rx
        assert sum(k * v for k, v in hist.items()) == 86, rx
        if batch == 32 and rx["prefilter"] == "batch32" and rx["gcm"] == "vaes-vpclmul-mb16":
            assert hist == {32: 2, 16: 1, 6: 1} and rx["reduced"] == "1", rx
        print("PASS mixed batch", batch, hist, "reduced", rx["reduced"])


def direct(secret, exe, batch, rx_batch=32):
    with ExitStack() as stack:
        opts = ["--port", port(), "--psk-file" if exe == AUTH else "--test-keys", secret]
        server = start(stack, [exe, "server", *opts, "--batch", str(rx_batch),
                               "--duration-ms", "450"])
        client = start(stack, [exe, "client", "--host", HOST, *opts, "--batch",
                               str(batch), "--packets", "65", "--duration-ms", "300"])
        tx = fields(finish(client))
        rx = fields(finish(server))
        assert tx["sent"] == "65" and int(tx["tx_batches"]) == (65 + batch - 1) // batch, tx
        assert rx["accepted"] == "65" and rx["rejected"] == rx["malformed"] == "0", rx
        assert "samples" not in rx
        print("PASS direct", exe.name, "tx batch", batch, "packets", rx["accepted"])


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    for args in (["server", "--batch", "0"], ["server", "--batch", "33"],
                 ["server", "--packets", "2"], ["client", "--latency", "1"],
                 ["client", "--packets", "0"], ["server", "--latency", "2"]):
        host = ["--host", HOST] if args[0] == "client" else []
        r = sp.run([DEMO, *args, *host, "--test-keys", "/nonexistent"],
                   timeout=3, capture_output=True)
        assert r.returncode == 2, r
    with tempfile.TemporaryDirectory() as tmp:
        with endpoint() as sock:
            capture(sock, key(tmp, "err", 96), fail=True)
        print("PASS bounds, short send and error after prefix")
        for batch in (1, 8, 9, 16, 17, 31, 32):
            mixed(key(tmp, f"mixed{batch}", 96), batch)
        for batch in (1, 17, 32):
            direct(key(tmp, f"direct{batch}", 96), DEMO, batch)
        direct(key(tmp, "auth", 32), AUTH, 32)
        direct(key(tmp, "single", 96), DEMO, 32, 1)
        with endpoint() as sock:
            r = sp.run([DEMO, "client", "--host", HOST, "--port", str(sock.getsockname()[1]),
                        "--test-keys", key(tmp, "paced", 96), "--duration-ms", "100",
                        "--batch", "32", "--rate-pps", "1", "--packets", "2"],
                       capture_output=True, timeout=3, text=True)
            assert r.returncode == 1 and "sent=1 error=1" in r.stdout and not r.stderr, r
            print("PASS pacing never sends a future packet to fill a batch")


if __name__ == "__main__":
    main()
