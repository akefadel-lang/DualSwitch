"""Verify fixed pacing, queue timestamps and unchanged record checks locally."""
from contextlib import ExitStack
import os
import signal
import subprocess as sp
import tempfile
import time

from udp_round61 import AUTH, DEMO, HOST, endpoint, finish, key, port, start
from udp_round63 import fields
from udp_round65 import profile


def options(tmp):
    secret = key(tmp, "options", 96)
    for role, extra in [
        ("client", []),
        ("client", ["--rate-pps", "0"]),
        ("client", ["--rate-pps", "20", "--smooth", "1"]),
        ("server", ["--fixed", "2"]),
    ]:
        args = ["--host", HOST] if role == "client" else []
        r = sp.run([DEMO, role, *args, "--test-keys", secret, "--duration-ms", "80",
                    "--fixed", "1", *extra], capture_output=True, timeout=3)
        assert r.returncode == 2, r
    print("PASS fixed mode rejects invalid settings")


def queued(tmp):
    with ExitStack() as stack:
        relay = stack.enter_context(endpoint())
        relay.settimeout(2)
        target = (HOST, int(port()))
        opts = ["--fixed", "1", "--batch", "32", "--test-keys", key(tmp, "queued", 96)]
        client = start(stack, [DEMO, "client", "--host", HOST, *opts, "--packets", "2",
                               "--port", str(relay.getsockname()[1]), "--rate-pps", "100"])
        assert fields(finish(client))["sent"] == "2"
        one, two = (relay.recv(1024) for _ in range(2))
        assert len(one) == len(two) == 338
        server = start(stack, [DEMO, "server", *opts, "--duration-ms", "550",
                               "--port", str(target[1]), "--latency", "1", "--stats", "1"])
        server.send_signal(signal.SIGSTOP)
        assert os.WIFSTOPPED(os.waitpid(server.pid, os.WUNTRACED)[1])
        try:
            # One valid record past the first full read, after rejected duplicates.
            changed = one[:-1] + bytes([one[-1] ^ 1])
            for record in [one[:-1], changed, one] + [one] * 29 + [two]:
                relay.sendto(record, target)
            time.sleep(0.012)
        finally:
            server.send_signal(signal.SIGCONT)
        rx = fields(finish(server))
        assert rx["accepted"] == rx["samples"] == rx["late_at_read"] == rx["late_1ms"] == "2", rx
        assert rx["malformed"] == "1" and rx["rejected"] == "30", rx
        assert rx["missing"] == rx["reduced"] == rx["socket_drops"] == "0", rx
        print("PASS fixed receive width, replay, invalid record, length and delayed read")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    with tempfile.TemporaryDirectory() as tmp:
        options(tmp)
        queued(tmp)
        for exe in (DEMO, AUTH):
            profile(tmp, exe, fixed=True)
