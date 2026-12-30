import threading
import time

from dp_overflow_lane import (
    DualSwitchOverflowLane,
    DropReason,
    OverflowState,
    PipelineDescriptor,
)
from dp_pipeline_pressure import (
    LanePressureSample,
    PipelinePressureController,
    RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN,
    numa_lane_index,
)


def item(sequence: int, length: int = 338, deadline_ns: int = 0) -> PipelineDescriptor:
    return PipelineDescriptor(
        buffer_id=sequence // 64,
        offset=(sequence % 64) * 338,
        length=length,
        session_shard=3,
        sequence=sequence,
        stage=2,
        arrival_ns=time.monotonic_ns(),
        deadline_ns=deadline_ns,
    )


def test_full_without_callback_returns_false():
    lane = DualSwitchOverflowLane(lambda _: False, max_items=1, max_bytes=338)
    assert lane.put(item(1), block=False).accepted
    result = lane.put(item(2), block=False)
    assert not result.accepted
    assert result.drop_reason is DropReason.FULL_ITEMS
    assert lane.stats_snapshot().dropped == 1


def test_older_overflow_item_cannot_be_bypassed():
    downstream = []
    allow = False

    def put_fn(desc):
        if allow:
            downstream.append(desc.sequence)
            return True
        return False

    lane = DualSwitchOverflowLane(put_fn, max_items=8, max_bytes=8 * 338)
    assert lane.put(item(1), block=False).queued
    allow = True
    # The new item must join behind sequence 1 rather than direct-write first.
    assert lane.put(item(2), block=False).queued
    lane.start()
    assert lane.flush(1.0)
    assert downstream == [1, 2]
    assert lane.stop()


def test_item_and_byte_limits_and_expiry():
    dropped = []
    lane = DualSwitchOverflowLane(
        lambda _: False,
        max_items=4,
        max_bytes=700,
        max_item_bytes=338,
        on_drop=lambda desc, reason: dropped.append((desc.sequence, reason)),
    )
    assert lane.put(item(1), block=False).accepted
    assert lane.put(item(2), block=False).accepted
    assert lane.put(item(3), block=False).drop_reason is DropReason.FULL_BYTES
    assert lane.put(item(4, length=339), block=False).drop_reason is DropReason.ITEM_TOO_LARGE
    assert lane.put(item(5, deadline_ns=time.monotonic_ns() - 1), block=False).drop_reason is DropReason.EXPIRED
    assert [reason for _, reason in dropped] == [
        DropReason.FULL_BYTES,
        DropReason.ITEM_TOO_LARGE,
        DropReason.EXPIRED,
    ]


def test_state_hysteresis_and_backpressure_wakeup():
    downstream = []
    gate = threading.Event()

    def put_fn(desc):
        if not gate.is_set():
            return False
        downstream.append(desc.sequence)
        return True

    lane = DualSwitchOverflowLane(
        put_fn,
        max_items=8,
        max_bytes=8 * 338,
        buffering_watermark=0.25,
        low_watermark=0.40,
        high_watermark=0.60,
        shedding_watermark=0.90,
        max_backpressure_seconds=0.2,
    )
    lane.start()
    for sequence in range(6):
        lane.put(item(sequence), block=False)
    assert lane.state() is OverflowState.THROTTLED
    gate.set()
    # Wake the recycler immediately instead of waiting for a fixed sleep loop.
    lane.put(item(6), block=False)
    assert lane.flush(1.0)
    assert downstream == list(range(7))
    assert lane.state() is OverflowState.NORMAL
    assert lane.stop()


def test_concurrent_producers_are_serialized_by_reference_lane():
    # The Python reference accepts MPSC producers through its condition lock;
    # production native lanes deliberately use one SPSC lane per worker.
    accepted = []
    accepted_lock = threading.Lock()

    def put_fn(desc):
        with accepted_lock:
            accepted.append(desc.sequence)
        return True

    lane = DualSwitchOverflowLane(put_fn, max_items=2048, max_bytes=2048 * 338)
    lane.start()
    threads = []
    for producer_id in range(4):
        def run(pid=producer_id):
            for local in range(500):
                assert lane.put(item(pid * 1000 + local), block=False).accepted
        threads.append(threading.Thread(target=run))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert lane.flush(1.0)
    assert len(accepted) == 2000
    assert lane.stop()


def test_pressure_controller_is_bounded_and_numa_routing_stable():
    controller = PipelinePressureController(initial_batch=16, initial_workers=4, max_workers=8)
    normal = controller.update(
        [LanePressureSample(0.0, OverflowState.NORMAL)],
        downstream_latency_us=2.0,
    )
    pressured = controller.update(
        [LanePressureSample(0.9, OverflowState.THROTTLED)],
        downstream_latency_us=5.0,
    )
    shedding = controller.update(
        [LanePressureSample(1.0, OverflowState.SHEDDING, drop_delta=1)],
        downstream_latency_us=30.0,
    )
    assert normal.ingress_credit_percent == 100
    assert pressured.target_workers <= 5
    assert pressured.batch_size in (16, 32)
    assert shedding.shed_newest
    assert shedding.ingress_credit_percent == 10
    assert numa_lane_index(b"session-a", numa_nodes=2, lanes_per_node=4) == numa_lane_index(
        b"session-a", numa_nodes=2, lanes_per_node=4
    )


def test_default_worker_cap_matches_measured_memory_domain_limit():
    """Round 22/23 sustained retests found no gain past 6 workers sharing
    one memory domain (Gbps/effective-core: ~86% at 6, ~53-61% at 8, no
    recovery at 12/16 -- see ROUND23_TOPOLOGY_BANDWIDTH_FI.md). The default
    cap must stay in sync with RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN so
    a future edit to one doesn't silently drift from the other or from the
    measured data without a conscious, documented decision.
    """
    default_controller = PipelinePressureController()
    assert default_controller._max_workers == RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN
    assert RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN == 6
    # numa_lane_index's default lanes_per_node must stay consistent with the
    # same constant so the two knobs can't silently disagree.
    node_a, lane_a = numa_lane_index(b"session-consistency-check", numa_nodes=1)
    assert node_a == 0
    assert 0 <= lane_a < RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN
