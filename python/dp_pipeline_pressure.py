"""Adaptive control-plane policy for DualSwitch overflow lanes.

The controller consumes queue depth and downstream latency metrics and returns
bounded tuning recommendations.  It never changes packet bytes or crypto.
Actual worker creation, CPU affinity and NUMA allocation remain the host
application's responsibility.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable, Sequence

from dp_overflow_lane import OverflowState

# Round 22/23 sustained-throughput retests (long RX scaling, 7-10 runs per
# worker count, batch32, direct-owned ingress) measured Gbps/effective-core
# collapsing sharply between 6 and 8 concurrent workers sharing one memory
# domain -- not a gradual decline:
#
#   workers  Gbps/effective-core   % of 1-worker rate
#   1        ~10.0                 100%
#   6        ~8.1-8.6               81-86%
#   8        ~5.3-6.1               53-61%   <- step down, not a slope
#   12       ~4.8-6.0               48-60%
#   16       ~3.4-4.7               34-47%
#
# A corrected STREAM-style Triad confirmed a matching drop in per-thread
# memory bandwidth over the same 6->8 boundary (-32.6%), while aggregate
# bandwidth only fell -10.2% -- consistent with a shared-resource ceiling
# (memory bandwidth and/or a hidden NUMA/package boundary a hypervisor does
# not expose to the guest) rather than a smooth per-core effect. No run
# above 6 workers-per-domain beat the 6-worker sustained median in any of
# these retests. See ROUND23_TOPOLOGY_BANDWIDTH_FI.md for the full data and
# the diagnostic tools (bench_topology_bandwidth_round23.c) that produced
# it. Treat this as a starting default, not a hard architectural limit --
# re-measure it on each real target host, since the true bottleneck
# (memory bandwidth vs. a hidden topology boundary) was not fully isolated.
RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN = 6


@dataclass(frozen=True, slots=True)
class LanePressureSample:
    fill_ratio: float
    state: OverflowState
    oldest_age_us: float = 0.0
    drop_delta: int = 0


@dataclass(frozen=True, slots=True)
class PipelineTuning:
    batch_size: int
    ingress_credit_percent: int
    target_workers: int
    shed_newest: bool
    reason: str


class PipelinePressureController:
    """Conservative feedback controller with bounded changes.

    Supported batch sizes should correspond to real backends, e.g.
    ``(1, 4, 16, 32)`` for SHA-NI single, AVX2, AVX-512 batch16 and two
    software-pipelined batch16 groups.  The controller changes at most one
    batch step and one worker per update to avoid oscillation.
    """

    def __init__(
        self,
        *,
        supported_batches: Sequence[int] = (1, 4, 16, 32),
        initial_batch: int = 16,
        min_workers: int = 1,
        max_workers: int = RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN,
        initial_workers: int = 4,
        latency_deadline_us: float = 20.0,
        ewma_alpha: float = 0.25,
    ) -> None:
        batches = tuple(sorted(set(int(x) for x in supported_batches)))
        if not batches or any(x <= 0 for x in batches):
            raise ValueError("supported_batches must contain positive values")
        if initial_batch not in batches:
            raise ValueError("initial_batch must be in supported_batches")
        if not (1 <= min_workers <= initial_workers <= max_workers):
            raise ValueError("worker bounds are invalid")
        if latency_deadline_us <= 0:
            raise ValueError("latency_deadline_us must be > 0")
        if not (0 < ewma_alpha <= 1):
            raise ValueError("ewma_alpha must be in (0, 1]")

        self._batches = batches
        self._batch_index = batches.index(initial_batch)
        self._min_workers = min_workers
        self._max_workers = max_workers
        self._workers = initial_workers
        self._latency_deadline_us = latency_deadline_us
        self._alpha = ewma_alpha
        self._fill_ewma = 0.0
        self._latency_ewma = 0.0

    def update(
        self,
        samples: Iterable[LanePressureSample],
        *,
        downstream_latency_us: float,
    ) -> PipelineTuning:
        values = tuple(samples)
        max_fill = max((max(0.0, min(1.0, s.fill_ratio)) for s in values), default=0.0)
        max_age = max((max(0.0, s.oldest_age_us) for s in values), default=0.0)
        drops = sum(max(0, s.drop_delta) for s in values)
        states = {s.state for s in values}

        self._fill_ewma = self._alpha * max_fill + (1.0 - self._alpha) * self._fill_ewma
        self._latency_ewma = (
            self._alpha * max(0.0, downstream_latency_us)
            + (1.0 - self._alpha) * self._latency_ewma
        )

        shed = OverflowState.SHEDDING in states or drops > 0
        overloaded = (
            shed
            or OverflowState.THROTTLED in states
            or self._fill_ewma >= 0.75
        )
        latency_pressure = max_age >= self._latency_deadline_us or self._latency_ewma >= self._latency_deadline_us

        if overloaded:
            # Increase parallel capacity first, then batch width if latency still
            # permits waiting for a wider batch.
            if self._workers < self._max_workers:
                self._workers += 1
            if not latency_pressure and self._batch_index < len(self._batches) - 1:
                self._batch_index += 1
            credit = 10 if shed else 35
            reason = "shedding" if shed else "overflow pressure"
        elif self._fill_ewma >= 0.45 or OverflowState.BUFFERING in states:
            if not latency_pressure and self._batch_index < len(self._batches) - 1:
                self._batch_index += 1
            credit = 70
            reason = "absorbing burst"
        else:
            # When the queue is empty but latency is high, narrow the batch so
            # stragglers use SHA-NI/smaller-vector paths without waiting.
            if latency_pressure and self._batch_index > 0:
                self._batch_index -= 1
            elif self._fill_ewma < 0.15 and self._workers > self._min_workers:
                self._workers -= 1
            credit = 100
            reason = "normal"

        return PipelineTuning(
            batch_size=self._batches[self._batch_index],
            ingress_credit_percent=credit,
            target_workers=self._workers,
            shed_newest=shed,
            reason=reason,
        )


def numa_lane_index(session_key: bytes, *, numa_nodes: int,
                     lanes_per_node: int = RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN
                     ) -> tuple[int, int]:
    """Stable session routing to a NUMA node and a lane inside that node.

    The function is deterministic and uses only a session identifier; no packet
    content or secret material is exposed.  Applications should allocate each
    node's rings and packet pool from that NUMA node before routing traffic.

    ``lanes_per_node`` defaults to
    ``RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN`` (see module docstring
    constant above) rather than an arbitrary number, so a caller who wires
    this together with ``PipelinePressureController(max_workers=...)``
    without overriding either gets a consistent, empirically-grounded worker
    count per memory domain instead of two independently-guessed defaults
    that could silently disagree. Override both together if re-measurement
    on the target host justifies a different number.
    """

    if numa_nodes <= 0 or lanes_per_node <= 0:
        raise ValueError("numa_nodes and lanes_per_node must be > 0")
    digest = hashlib.blake2s(session_key, digest_size=8, person=b"DPv6lane").digest()
    value = int.from_bytes(digest, "little")
    total = numa_nodes * lanes_per_node
    slot = value % total
    return slot // lanes_per_node, slot % lanes_per_node
