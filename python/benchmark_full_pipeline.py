#!/usr/bin/env python3
"""
Full receive / full transaction throughput (Python port), sweeping
worker count under threading AND multiprocessing.

This benchmark did not exist in the original standalone package -- the
"full receive"/"full transaction" rows in the multicore report came from
an external driver not included in this tree. This reconstructs the same
two measurements for Python's Block240 path so the honest scaling
picture -- threads don't scale CPU-bound work under the GIL, processes
do -- can be seen for the *full* pipeline (prefilter + AES-GCM + replay
commit), not just the HMAC-only prefilter benchmark_concurrent.py already
covers.

Two worker architectures, same as the C/Go/Rust full-pipeline benchmarks:

  SHARED  -- every thread calls receive() on the SAME Block240Receiver,
             i.e. one session, one replay-state lock every accepted
             packet must cross. Threads only (not processes: sharing one
             live Python object with a lock across process boundaries
             needs a multiprocessing.Manager proxy, which would measure
             IPC/proxy overhead, not the thing this benchmark is trying
             to isolate).
  SHARDED -- each worker (thread OR process) owns its own
             Block240Receiver -- own replay state, own cached AES-GCM
             cipher, no shared mutable state at all. This is the
             topology OVERFLOW_LANE.md documents: one session shard per
             worker.

Reading the results: SHARED vs SHARDED under *threading* should look
similar to each other (both capped by the GIL, not by the lock -- the
lock's critical section is tiny compared to the GIL serializing
everything anyway). SHARDED under *multiprocessing* is the one row that
can actually scale with core count, because each process has its own
GIL. That is the real, honest answer to "how does Python scale this" --
not a threading fix, a process-based one.
"""
import os
import time
import multiprocessing
from concurrent.futures import ThreadPoolExecutor

from dp_block240 import Block240SessionConfig, Block240Sender, Block240Receiver, ReceiveStatus

WORKER_COUNTS = [1, 2, 4, 8, 16]
RECEIVE_TOTAL = 40_000
TRANSACTION_TOTAL = 20_000


def _make_config(shard: int) -> Block240SessionConfig:
    return Block240SessionConfig(
        sender_id=0x0102030405060708 + shard,
        receiver_id=0x1112131415161718,
        session_id=0x2122232425262728 + shard,
        aad_flags=0x3344,
        nonce_prefix=bytes([(0xA1 + shard) & 0xFF, 0xB2, 0xC3, 0xD4]),
        encryption_key=bytes((i + shard * 7) & 0xFF for i in range(32)),
        hmac_key_a=bytes((0x20 + i + shard * 11) & 0xFF for i in range(32)),
        hmac_key_b=bytes((0x40 + i + shard * 13) & 0xFF for i in range(32)),
    )


def _make_payload(salt: int) -> bytes:
    return bytes((i * 17 + 3 + salt) & 0xFF for i in range(240))


def _build_packets(sender: Block240Sender, n: int, seq_base: int, salt_base: int):
    return [
        sender.build(seq_base + i + 1, 1000 + seq_base + i, _make_payload(salt_base + seq_base + i))
        for i in range(n)
    ]


def _receive_all(receiver: Block240Receiver, packets):
    for pkt in packets:
        r = receiver.receive(pkt)
        if r.status is not ReceiveStatus.ACCEPTED:
            raise AssertionError(f"unexpected rejection: {r.reason}")
    return len(packets)


# ---- full receive: SHARED (threads only) ----

def full_receive_shared_threads(n_workers, total_ops):
    cfg = _make_config(0)
    sender = Block240Sender(cfg)
    receiver = Block240Receiver(cfg)
    per_worker = total_ops // n_workers
    slices = [
        _build_packets(sender, per_worker, w * per_worker, w * 1_000_003)
        for w in range(n_workers)
    ]

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        counts = list(pool.map(lambda pkts: _receive_all(receiver, pkts), slices))
    elapsed = time.perf_counter() - t0
    return sum(counts) / elapsed, elapsed


# ---- full receive: SHARDED (threads and processes) ----
#
# Packets are pre-built per shard before the timed region starts, exactly
# like full_receive_shared_threads() above and like the C/Go/Rust
# full-pipeline benchmarks -- otherwise this would silently measure
# build+receive together (a transaction) while the "shared" comparison
# above measures receive alone, making the two rows not comparable.

def _sharded_receive_only_worker(args):
    shard, packets = args
    cfg = _make_config(shard)
    receiver = Block240Receiver(cfg)
    return _receive_all(receiver, packets)


def _build_sharded_receive_args(n_workers, total_ops):
    per_worker = total_ops // n_workers
    args = []
    for w in range(n_workers):
        cfg = _make_config(w)
        sender = Block240Sender(cfg)
        packets = _build_packets(sender, per_worker, 0, w * 1_000_003)
        args.append((w, packets))
    return args


def full_receive_sharded_threads(n_workers, total_ops):
    args = _build_sharded_receive_args(n_workers, total_ops)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        counts = list(pool.map(_sharded_receive_only_worker, args))
    elapsed = time.perf_counter() - t0
    return sum(counts) / elapsed, elapsed


def full_receive_sharded_processes(n_workers, total_ops):
    # Unlike the thread version, args (including the packet lists) must be
    # pickled across the process boundary -- that serialization cost is a
    # real, honest part of "what multiprocessing costs" and is
    # deliberately left inside the timed region rather than hidden, since
    # a caller choosing multiprocessing over threading needs to see it.
    args = _build_sharded_receive_args(n_workers, total_ops)
    t0 = time.perf_counter()
    with multiprocessing.Pool(processes=n_workers) as pool:
        counts = pool.map(_sharded_receive_only_worker, args)
    elapsed = time.perf_counter() - t0
    return sum(counts) / elapsed, elapsed


# ---- full transaction (build + receive): SHARDED ----

def _sharded_transaction_worker(args):
    shard, n = args
    cfg = _make_config(shard)
    sender = Block240Sender(cfg)
    receiver = Block240Receiver(cfg)
    done = 0
    for i in range(n):
        seq = i + 1
        pkt = sender.build(seq, 1000 + seq, _make_payload(shard * 1_000_003 + seq))
        r = receiver.receive(pkt)
        if r.status is not ReceiveStatus.ACCEPTED:
            raise AssertionError(f"unexpected rejection: {r.reason}")
        done += 1
    return done


def full_transaction_sharded_threads(n_workers, total_ops):
    per_worker = total_ops // n_workers
    args = [(w, per_worker) for w in range(n_workers)]
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        counts = list(pool.map(_sharded_transaction_worker, args))
    elapsed = time.perf_counter() - t0
    return sum(counts) / elapsed, elapsed


def full_transaction_sharded_processes(n_workers, total_ops):
    per_worker = total_ops // n_workers
    args = [(w, per_worker) for w in range(n_workers)]
    t0 = time.perf_counter()
    with multiprocessing.Pool(processes=n_workers) as pool:
        counts = pool.map(_sharded_transaction_worker, args)
    elapsed = time.perf_counter() - t0
    return sum(counts) / elapsed, elapsed


def _report(label, rows):
    baseline = None
    for n, ops, elapsed in rows:
        if baseline is None:
            baseline = ops
        print(f"  [{label}] workers={n:<3d} {ops:14,.0f} ops/s   {elapsed*1000:9.1f} ms   "
              f"speedup vs 1: {ops/baseline:.2f}x")


def main():
    print("=== DualSwitch Python full receive / full transaction (Block240) ===")
    print(f"os.cpu_count() = {os.cpu_count()}\n")

    print("-- full receive (prefilter + AES-GCM decrypt + replay commit) --")
    rows = [(n, *full_receive_shared_threads(n, RECEIVE_TOTAL)) for n in WORKER_COUNTS]
    _report("threads, shared ", rows)
    print()
    rows = [(n, *full_receive_sharded_threads(n, RECEIVE_TOTAL)) for n in WORKER_COUNTS]
    _report("threads, sharded", rows)
    print()
    proc_counts = [n for n in WORKER_COUNTS if n <= (os.cpu_count() or 1) * 4]
    rows = [(n, *full_receive_sharded_processes(n, RECEIVE_TOTAL)) for n in proc_counts]
    _report("procs,   sharded", rows)

    print("\n-- full transaction (build + full receive) --")
    rows = [(n, *full_transaction_sharded_threads(n, TRANSACTION_TOTAL)) for n in WORKER_COUNTS]
    _report("threads, sharded", rows)
    print()
    rows = [(n, *full_transaction_sharded_processes(n, TRANSACTION_TOTAL)) for n in proc_counts]
    _report("procs,   sharded", rows)

    print("\nReading these numbers:")
    print("- Every 'threads' row is expected to plateau or worsen with more workers --")
    print("  that's the GIL, not a bug, and matches benchmark_concurrent.py's finding for")
    print("  the HMAC-only prefilter. shared vs sharded look similar under threads because")
    print("  the GIL dominates either way; the replay-lock cost is comparatively tiny.")
    print("- 'procs, sharded' is the row that can actually use more cores -- it is the")
    print("  direct Python analogue of the C/Go/Rust sharded-worker fix in")
    print("  bench_full_pipeline: N independent sessions, one per worker, no cross-worker")
    print("  synchronization on the hot path (separate processes here instead of TLS).")
    print(f"- os.cpu_count()={os.cpu_count()}: with 1 core there is no second core for")
    print("  multiprocessing to use either, so flat 'procs' numbers on this box are")
    print("  expected, not a sign that multiprocessing doesn't help. Re-run on multi-core")
    print("  hardware for a real scaling picture, same caveat as benchmark_concurrent.py.")


if __name__ == "__main__":
    main()
