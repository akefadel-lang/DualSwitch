"""Reference-layer overhead benchmark.

The Python implementation is not the packet hot path; use the C/Rust
bench_overflow_lane binaries for production throughput numbers.
"""

import threading
import time

from dp_overflow_lane import DualSwitchOverflowLane, PipelineDescriptor


def descriptor(sequence: int) -> PipelineDescriptor:
    return PipelineDescriptor(sequence, 0, 338, 0, sequence, 2, 0)


def run(producers: int, operations_per_producer: int = 25_000) -> None:
    lane = DualSwitchOverflowLane(
        lambda _: True,
        max_items=1024,
        max_bytes=1024 * 338,
        max_backpressure_seconds=0.0,
    )
    barrier = threading.Barrier(producers + 1)

    def produce(pid: int):
        barrier.wait()
        base = pid * operations_per_producer
        for i in range(operations_per_producer):
            assert lane.put(descriptor(base + i), block=False).accepted

    threads = [threading.Thread(target=produce, args=(pid,)) for pid in range(producers)]
    for thread in threads:
        thread.start()
    barrier.wait()
    start = time.perf_counter_ns()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter_ns() - start
    total = producers * operations_per_producer
    print(
        f"producers={producers} direct-control ops/s={total * 1e9 / elapsed:.0f} "
        f"ns/op={elapsed / total:.2f}"
    )


if __name__ == "__main__":
    for count in (1, 2, 4, 8):
        run(count)
