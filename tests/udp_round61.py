"""Bounded local tests for the two C UDP lab programs. No external traffic."""
from contextlib import ExitStack
from pathlib import Path
import os
import select
import socket
import subprocess as sp
import tempfile
import time

HOST = "127.0.0.1"
C = Path(__file__).resolve().parents[1] / "c"
DEMO = C / "udp_bridge_round55"
AUTH = C / "udp_bridge_handshake_round56"


def endpoint():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, 0))
    return sock


def port():
    with endpoint() as sock:
        return str(sock.getsockname()[1])


def key(directory, name, size):
    path = Path(directory) / name
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(os.urandom(size))
    return str(path)


def stop(p):
    if p.poll() is None:
        p.kill()
    p.wait()


def start(stack, args):
    p = sp.Popen(args, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
    stack.callback(stop, p)
    if args[1] == "server":
        assert select.select([p.stdout], [], [], 3)[0]
        assert p.stdout.readline().startswith("bound=127.0.0.1:")
    return p


def finish(p, expected=0):
    out, err = p.communicate(timeout=4)
    assert p.returncode == expected, (out, err, p.returncode)
    assert "Sanitizer" not in err and "runtime error:" not in err, err
    return out


def session(exe, secret, *, old=None, wrong=None, drop=False):
    """Relay one session and exercise framing, replay and restart handling."""
    with ExitStack() as stack:
        relay = stack.enter_context(endpoint())
        relay.settimeout(0.05)
        target = (HOST, int(port()))
        opts = ["--psk-file", secret, "--handshake-ms", "1200"] if exe == AUTH else [
            "--test-keys", secret]
        server = start(stack, [exe, "server", "--port", str(target[1]),
                               "--duration-ms", "500", *opts])
        if wrong:
            opts[1] = wrong
        client = start(stack, [exe, "client", "--host", HOST, "--port",
                               str(relay.getsockname()[1]), "--duration-ms", "100",
                               "--rate-pps", "10", *opts])
        remote = None
        captured = None
        limit = time.monotonic() + 3
        while server.poll() is None and time.monotonic() < limit:
            try:
                data, peer = relay.recvfrom(65535)
            except socket.timeout:
                continue
            if peer == target:
                assert remote is not None
                relay.sendto(data, remote)
            else:
                remote = peer
                if len(data) != 338 or data[:8] != (1).to_bytes(8, "little"):
                    relay.sendto(data, target)
                    continue
                captured = data
                if drop:
                    continue
                if old is not None:
                    assert old != data
                    relay.sendto(old, target)
                # Send oversize before the real record. Truncation would consume it.
                for raw in (data + b"x", data[:-1], data, data):
                    relay.sendto(raw, target)
        client_out = finish(client, int(bool(wrong)))
        out = finish(server, int(bool(wrong or drop)))
        if wrong:
            assert captured is None and "authenticated=" not in out + client_out
        elif drop:
            assert captured is not None and "accepted=0 " in out
        else:
            assert captured is not None
            assert f"accepted=1 rejected={1 + int(old is not None)} malformed=2 " in out, out
            if exe == AUTH:
                assert "authenticated=DTLSv1.2" in out and "authenticated=DTLSv1.2" in client_out
        return captured


def main():
    if not __debug__:
        raise RuntimeError("run without -O to enable test assertions")
    with tempfile.TemporaryDirectory() as temp:
        secret = key(temp, "primary", 32)
        other = key(temp, "other", 32)
        test_keys = key(temp, "temporary", 96)
        for args in ([AUTH, "server"], [AUTH, "server", "--psk-file", secret, "--bind", "0.0.0.0"],
                     [DEMO, "server", "--test-keys", test_keys, "--bind", "0.0.0.0"],
                     [AUTH, "server", "--psk-file", secret, "--port", "65536"]):
            assert sp.run(args, capture_output=True, timeout=3).returncode == 2
        for bad in (key(temp, "short", 31), key(temp, "long", 33), key(temp, "public", 32)):
            if bad.endswith("public"):
                os.chmod(bad, 0o644)
            r = sp.run([AUTH, "server", "--port", port(), "--psk-file", bad],
                       capture_output=True, timeout=3)
            assert r.returncode == 1 and b"session setup failed" in r.stderr
        print("PASS configuration and private key file checks")
        begin = time.monotonic()
        r = sp.run([AUTH, "server", "--port", port(), "--psk-file", secret,
                    "--handshake-ms", "200"], capture_output=True, timeout=3)
        assert r.returncode == 1 and 0.15 < time.monotonic() - begin < 2
        print("PASS bounded initial wait")
        session(DEMO, test_keys)
        print("PASS loopback framing and duplicate")
        first = session(AUTH, secret)
        session(AUTH, secret, old=first)
        print("PASS authenticated exchange, framing, duplicate and previous session rejection")
        session(AUTH, secret, drop=True)
        print("PASS zero data is a server failure")
        session(AUTH, secret, wrong=other)
        print("PASS mismatched credentials cannot open the data phase")


if __name__ == "__main__":
    main()
