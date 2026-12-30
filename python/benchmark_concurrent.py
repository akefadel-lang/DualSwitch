#!/usr/bin/env python3
"""
Multithreaded throughput benchmark (Python port).

Honesty up front, before any numbers: this measures *threading*
throughput specifically, and CPython threads share one GIL. For
CPU-bound work like HMAC-SHA256 and AES-GCM on small buffers, that
means this benchmark is expected to show flat-to-worse throughput as
thread count increases, NOT the near-linear scaling you'd see in
C/Go/Rust with real OS-level parallel execution. That's not a bug in
this benchmark or in DpFastVerifier -- it's what CPython threading
does for CPU-bound work, GIL or no GIL. The multiprocessing comparison
at the bottom exists specifically to show what *is* possible in Python
when you sidestep the GIL by using separate processes instead.

Separately: this sandbox reports a single vCPU (see cpu_count() printed
below). Even a language with true OS-thread parallelism (C/Go/Rust)
would show no scaling on this specific machine -- there's only one
core to schedule onto. Re-run on real multi-core hardware to see actual
scaling behavior; what this benchmark *can* still show even on one
core is whether adding threads helps, hurts, or is a wash, which is
informative on its own.
"""
import os
import time
import threading
import multiprocessing
from concurrent.futures import ThreadPoolExecutor

from dp_handshake import perform_handshake
from dp_engine import DpEngine
from dp_fast_verify import DpFastVerifier

THREAD_COUNTS = [1, 2, 4, 8, 16]
N_PACKETS = 20_000


def _prep():
    client_keys, server_keys = perform_handshake()
    engine = DpEngine()
    password = b"CorrectHorseBatteryStaple"
    aad = b"adel"

    packets = []
    for _ in range(N_PACKETS):
        nonce = engine.challenge()
        ct, pkt = engine.build(nonce, password, aad, client_keys.enc_key,
                                client_keys.hmac_key_a, client_keys.hmac_key_b)
        packets.append((nonce, ct, pkt))
    return client_keys, server_keys, packets


def bench_fast_verify_threaded(n_threads, packets, server_keys):
    """Each thread gets its own DpFastVerifier (own nonce set) so we're
    purely measuring HMAC compute throughput under thread contention,
    not lock contention on a shared nonce set -- that's a separate,
    deliberate test (see race_test.py) since mixing the two questions
    would make this number hard to interpret."""
    chunk = len(packets) // n_threads
    chunks = [packets[i * chunk:(i + 1) * chunk] for i in range(n_threads)]

    def worker(chunk_packets):
        verifier = DpFastVerifier(server_keys.hmac_key_a, server_keys.hmac_key_b)
        for _nonce, _ct, pkt in chunk_packets:
            verifier.verify_packet(pkt)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n_threads) as pool:
        list(pool.map(worker, chunks))
    t1 = time.perf_counter()

    total = sum(len(c) for c in chunks)
    elapsed = t1 - t0
    return total / elapsed, elapsed


def bench_fast_verify_shared_nonceset(n_threads, packets, server_keys):
    """Same, but all threads share ONE DpFastVerifier -- this exercises
    the mutex around the nonce set under real contention, showing the
    throughput cost of the one remaining lock."""
    verifier = DpFastVerifier(server_keys.hmac_key_a, server_keys.hmac_key_b)
    chunk = len(packets) // n_threads
    chunks = [packets[i * chunk:(i + 1) * chunk] for i in range(n_threads)]

    def worker(chunk_packets):
        for _nonce, _ct, pkt in chunk_packets:
            verifier.verify_packet(pkt)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n_threads) as pool:
        list(pool.map(worker, chunks))
    t1 = time.perf_counter()

    total = sum(len(c) for c in chunks)
    elapsed = t1 - t0
    return total / elapsed, elapsed


def _mp_worker(args):
    hmac_key_a, hmac_key_b, chunk_packets = args
    verifier = DpFastVerifier(hmac_key_a, hmac_key_b)
    for _nonce, _ct, pkt in chunk_packets:
        verifier.verify_packet(pkt)
    return len(chunk_packets)


def bench_fast_verify_multiprocessing(n_procs, packets, server_keys):
    chunk = len(packets) // n_procs
    chunks = [packets[i * chunk:(i + 1) * chunk] for i in range(n_procs)]
    args = [(server_keys.hmac_key_a, server_keys.hmac_key_b, c) for c in chunks]

    t0 = time.perf_counter()
    with multiprocessing.Pool(processes=n_procs) as pool:
        counts = pool.map(_mp_worker, args)
    t1 = time.perf_counter()

    total = sum(counts)
    elapsed = t1 - t0
    return total / elapsed, elapsed


def main():
    print("=== DualSwitch Python concurrent throughput benchmark ===")
    print(f"os.cpu_count() = {os.cpu_count()}")
    print(f"packets per run = {N_PACKETS}\n")

    client_keys, server_keys, packets = _prep()

    print("-- ThreadPoolExecutor, one DpFastVerifier per thread (pure compute) --")
    baseline = None
    for n in THREAD_COUNTS:
        ops, elapsed = bench_fast_verify_threaded(n, packets, server_keys)
        if baseline is None:
            baseline = ops
        speedup = ops / baseline
        print(f"  threads={n:3d}  {ops:12,.0f} ops/s   {elapsed*1000:8.1f} ms   "
              f"speedup vs 1 thread: {speedup:.2f}x")

    print("\n-- ThreadPoolExecutor, ONE shared DpFastVerifier (contends on nonce-set lock) --")
    baseline = None
    for n in THREAD_COUNTS:
        ops, elapsed = bench_fast_verify_shared_nonceset(n, packets, server_keys)
        if baseline is None:
            baseline = ops
        speedup = ops / baseline
        print(f"  threads={n:3d}  {ops:12,.0f} ops/s   {elapsed*1000:8.1f} ms   "
              f"speedup vs 1 thread: {speedup:.2f}x")

    print("\n-- multiprocessing.Pool, one DpFastVerifier per process (bypasses the GIL) --")
    proc_counts = [n for n in THREAD_COUNTS if n <= (os.cpu_count() or 1) * 4]
    baseline = None
    for n in proc_counts:
        ops, elapsed = bench_fast_verify_multiprocessing(n, packets, server_keys)
        if baseline is None:
            baseline = ops
        speedup = ops / baseline
        print(f"  procs={n:3d}   {ops:12,.0f} ops/s   {elapsed*1000:8.1f} ms   "
              f"speedup vs 1 proc: {speedup:.2f}x")

    print("\nReading these numbers:")
    print("- 'per thread' vs 'shared verifier' rows close to each other means the")
    print("  nonce-set lock isn't the bottleneck at this packet count/thread count.")
    print("- Thread rows are expected to plateau or worsen with more threads on")
    print("  CPython (GIL) -- that's expected, not a regression.")
    print("- multiprocessing numbers are the honest answer to 'how do I actually")
    print("  get parallel throughput out of this in Python' -- compare its scaling")
    print("  to the threaded rows above.")
    print(f"- This box has os.cpu_count()={os.cpu_count()}: with 1 core, do not read")
    print("  flat multiprocessing numbers as 'multiprocessing doesn't help either' --")
    print("  there's no second core here for it to use. Re-run on multi-core hardware")
    print("  for a real scaling picture.")


if __name__ == "__main__":
    main()
