# DualSwitch bounded overflow lane

## Purpose

This addition protects the DualSwitch processing pipeline when a fast SHA-NI,
AVX2 or AVX-512 prefilter temporarily produces accepted descriptors faster than
the AES-GCM, replay-commit or output stage can drain them.

It is intentionally **not** a CPU cache replacement and does not alter the wire
protocol.  It is a bounded pipeline pressure lane:

```
ingress -> structural checks -> SHA/HMAC prefilter
        -> bounded overflow lane -> AES-GCM -> replay commit -> output
```

The lane absorbs finite bursts.  It cannot solve a permanent downstream
capacity deficit; sustained overload must reduce ingress credits, add workers,
increase a safe batch width or shed new work explicitly.

## Implementations

### Python reference/control implementation

Files:

- `python/dp_overflow_lane.py`
- `python/dp_pipeline_pressure.py`
- `python/test_overflow_lane.py`
- `python/benchmark_overflow_lane.py`

Properties:

- bounded by both item count and referenced byte count;
- 338-byte default maximum item size;
- descriptor-only movement, not packet copies;
- global FIFO inside one reference lane;
- `NORMAL`, `BUFFERING`, `THROTTLED`, `SHEDDING`, `STOPPED`, `FAILED` states;
- high/low watermark hysteresis;
- visible drop reasons and callback failures;
- deadline/expiry handling;
- event-driven empty-lane wakeup and bounded pressure waiting;
- clean `start`, `flush`, `stop(drain=...)` lifecycle;
- immutable stats snapshots;
- adaptive control recommendations for batch size, ingress credits and worker
  count;
- deterministic session-to-NUMA/lane routing helper.

Python is a reference and control-plane implementation.  It is not intended for
the nanosecond packet hot path.

### C production ring

Files:

- `c/dp_overflow_lane.h`
- `c/dp_overflow_lane.c`
- `c/test_overflow_lane.c`
- `c/bench_overflow_lane.c`

Properties:

- one producer and one consumer per lane (SPSC);
- fixed power-of-two capacity;
- 64-byte aligned, exactly 64-byte descriptor;
- external packet buffer ownership;
- no allocation after initialization;
- no mutex or sleep in `try_push`/`try_pop`;
- acquire/release publication of descriptors;
- item and byte limits;
- expiry and fail-closed close state;
- hysteretic pressure state;
- control-plane backoff hint without sleeping in the ring;
- atomic statistics and maximum occupancy counters.

Use one lane per worker or session shard.  Do not place several producers on one
native lane.

### Go production ring and controller

Files:

- `go/overflow_lane.go`
- `go/pipeline_pressure.go`
- `go/overflow_lane_test.go`
- `go/bench_overflow_lane/main.go`

Properties:

- the same fixed-capacity SPSC and 64-byte descriptor contract as C/Rust;
- manually cache-line-aligned ring storage;
- no allocation, mutex, channel operation or sleep in `TryPush`/`TryPop`;
- item/byte limits, expiry, close, FIFO and hysteretic pressure state;
- race-detector-covered 500,000-descriptor concurrency test;
- adaptive batch, ingress-credit and worker recommendations;
- deterministic session-to-NUMA/lane routing;
- standalone multi-lane descriptor benchmark.

### Rust production ring

Files:

- `rust/src/overflow_lane.rs`
- `rust/src/bin/bench_overflow_lane.rs`

The Rust implementation has the same SPSC and descriptor contracts as the C
ring. The slot storage uses a fixed `MaybeUninit` ring with atomic head/tail
publication. The one-producer/one-consumer requirement is part of the safety
contract.

## Descriptor layout

The native descriptor is one cache line:

```
buffer_id       external buffer-pool identifier
sequence        monotonic order inside a session/shard
arrival_ns      monotonic ingress timestamp
deadline_ns     zero or expiry deadline
offset/length   packet location in the external buffer
session_shard   stable routing and replay shard
stage           current pipeline stage
reserved        future metadata without changing the cache-line size
```

The 338-byte packet remains in a preallocated, aligned packet pool.  Moving a
descriptor does not copy packet data.

## Recommended topology

```
NUMA node 0
  worker 0 -> SPSC lane 0 -> AES/replay worker 0
  worker 1 -> SPSC lane 1 -> AES/replay worker 1

NUMA node 1
  worker 2 -> SPSC lane 2 -> AES/replay worker 2
  worker 3 -> SPSC lane 3 -> AES/replay worker 3
```

Allocate each ring and its packet pool from the same NUMA node as the producer
and consumer.  Route a session consistently so per-session ordering and replay
state stay local.

## Pressure policy

The reference controller supports real backend widths:

- `1`: SHA-NI/single-packet latency path;
- `4`: small batch / AVX2-friendly path;
- `16`: AVX-512 batch16;
- `32`: two software-pipelined AVX-512 batch16 groups.

The controller changes at most one batch step and one worker per update.
Typical actions:

| State | Ingress credit | Batch/worker action | Drop policy |
|---|---:|---|---|
| NORMAL | 100% | reduce idle workers; narrow batch if latency is high | none |
| BUFFERING | 70% | widen batch if deadline permits | none |
| THROTTLED | 35% | add one worker; widen batch if latency permits | none |
| SHEDDING | 10% | maximum bounded capacity | reject newest visibly |

`DROP_NEWEST` is the default fail-closed overload policy.  Already accepted
older work is not silently removed to admit a new descriptor.

## Correctness invariants

1. The lane never exceeds `max_items` or `max_bytes`.
2. A rejected descriptor always returns a failure result even when no drop
   callback is installed.
3. New descriptors cannot bypass older queued descriptors in the Python
   reference lane.
4. Native lanes preserve FIFO under their SPSC contract.
5. A descriptor is not accepted after close or after its deadline.
6. Overflow state uses hysteresis and does not chatter at one threshold.
7. Packet bytes, commitment, Pulse HMACs, AES-GCM AAD and replay formulas are
   untouched.

## Build and test

C:

```bash
cd c
make test_overflow_lane bench_overflow_lane
./test_overflow_lane
./bench_overflow_lane
```

Python:

```bash
cd python
PYTHONPATH=. python -m pytest -q test_overflow_lane.py
PYTHONPATH=. python benchmark_overflow_lane.py
```

Go:

```bash
cd go
go test ./...
go test -race ./...
go run ./bench_overflow_lane
```

Rust:

```bash
cd rust
cargo test --offline --release --lib overflow_lane
cargo run --offline --release --bin bench_overflow_lane
```

Full wire regression:

```bash
python3 interop/run_4x4.py
```

## Non-goals

- It does not make SHA-256 or AES-GCM intrinsically faster.
- It does not replace L1/L2/L3 cache optimization.
- It does not hide persistent overload.
- It does not cross VTL, ring or VM boundaries per packet.
- It does not change DualSwitch v6 packet bytes.
