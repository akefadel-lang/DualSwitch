
"""Benchmark: DualSwitch Python port.
Measures handshake, PBKDF2 key derivation, packet build, fast verify,
and full AES-GCM verify throughput/latency.
"""
import time
import statistics

from dp_handshake import perform_handshake
from dp_engine import DpEngine, derive_encryption_key, random_salt
from dp_fast_verify import DpFastVerifier


def bench(name, fn, iterations, warmup=100):
    for _ in range(warmup):
        fn()
    t0 = time.perf_counter()
    for _ in range(iterations):
        fn()
    t1 = time.perf_counter()
    total = t1 - t0
    ops_per_sec = iterations / total
    avg_us = (total / iterations) * 1e6
    print(f"{name:32s} {ops_per_sec:12,.0f} ops/s   {avg_us:8.2f} us/op   ({iterations} iters, {total:.3f}s)")
    return ops_per_sec, avg_us


def main():
    print("=== DualSwitch Python benchmark ===\n")

    # 1. Handshake (X25519 keygen x2 + ECDH x2 + HKDF x2)
    bench("Handshake (full, both sides)", perform_handshake, iterations=2000)

    # 2. PBKDF2 key derivation (480,000 iterations - intentionally slow, security parameter)
    salt = random_salt()
    bench("PBKDF2 key derivation (480k iter)", lambda: derive_encryption_key("CorrectHorseBatteryStaple", salt), iterations=20)

    # Set up a session for build/verify benchmarks
    client_keys, server_keys = perform_handshake()
    engine = DpEngine()
    server_fast = DpFastVerifier(server_keys.hmac_key_a, server_keys.hmac_key_b)
    password = b"CorrectHorseBatteryStaple"
    aad = b"adel"

    # 3. Packet build (AES-256-GCM encrypt + HMAC-A + HMAC-B + pack)
    def do_build():
        nonce = engine.challenge()
        return engine.build(nonce, password, aad, client_keys.enc_key,
                             client_keys.hmac_key_a, client_keys.hmac_key_b)

    bench("Build packet (encrypt+2xHMAC)", do_build, iterations=20000)

    # Pre-generate packets for verify benchmarks (avoid replay-rejection skew)
    N = 20000
    packets = []
    engine2 = DpEngine()
    for _ in range(N):
        nonce = engine2.challenge()
        ct, pkt = engine2.build(nonce, password, aad, client_keys.enc_key,
                                 client_keys.hmac_key_a, client_keys.hmac_key_b)
        packets.append((nonce, ct, pkt))

    # 4. Fast verify (HMAC-only path, no decryption)
    fast_verifier = DpFastVerifier(client_keys.hmac_key_a, client_keys.hmac_key_b)
    idx = [0]

    def do_fast_verify():
        _, ct, pkt = packets[idx[0] % N]
        idx[0] += 1
        return fast_verifier.verify_packet(pkt)

    bench("Fast verify (HMAC only)", do_fast_verify, iterations=N, warmup=0)

    # 5. Full verify (AES-GCM decrypt + replay tracking)
    full_engine = DpEngine()
    idx2 = [0]

    def do_full_verify():
        nonce, ct, pkt = packets[idx2[0] % N]
        idx2[0] += 1
        return full_engine.verify(nonce, nonce, ct, aad, client_keys.enc_key)

    bench("Full verify (AES-GCM decrypt)", do_full_verify, iterations=N, warmup=0)

    print("\nNote: PBKDF2 (480k iterations) is intentionally slow -- it's a")
    print("security parameter (password stretching), not a perf bug.")


if __name__ == "__main__":
    main()

