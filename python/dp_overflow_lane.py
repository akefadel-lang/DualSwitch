"""DualSwitch bounded overflow lane reference implementation.

This module is a correctness/reference implementation for pipeline pressure
control.  It deliberately does not alter the DualSwitch wire format or any
cryptographic operation.  Production packet-by-packet paths should use the
native C/Rust fixed-ring implementations included in this package.
"""

from __future__ import annotations

import collections
import enum
import logging
import threading
import time
from dataclasses import dataclass, replace
from typing import Callable, Deque, Optional

logger = logging.getLogger("doublepulse.overflow_lane")


class OverflowState(enum.Enum):
    NORMAL = "normal"
    BUFFERING = "buffering"
    THROTTLED = "throttled"
    SHEDDING = "shedding"
    STOPPED = "stopped"
    FAILED = "failed"


class DropReason(enum.Enum):
    FULL_ITEMS = "full_items"
    FULL_BYTES = "full_bytes"
    ITEM_TOO_LARGE = "item_too_large"
    EXPIRED = "expired"
    STOPPED = "stopped"
    CALLBACK_ERROR = "callback_error"


@dataclass(frozen=True, slots=True)
class PipelineDescriptor:
    """Small reference to packet data stored in an external buffer pool.

    ``buffer_id`` and ``offset`` identify the immutable packet bytes.  The
    overflow lane moves only this descriptor, never the 338-byte packet.
    ``sequence`` is monotonically increasing inside a session/shard and allows
    downstream code to assert ordering.  ``deadline_ns == 0`` disables expiry.
    """

    buffer_id: int
    offset: int
    length: int
    session_shard: int
    sequence: int
    stage: int
    arrival_ns: int
    deadline_ns: int = 0

    def expired(self, now_ns: Optional[int] = None) -> bool:
        return self.deadline_ns != 0 and (time.monotonic_ns() if now_ns is None else now_ns) >= self.deadline_ns


@dataclass(frozen=True, slots=True)
class OverflowStats:
    written_direct: int = 0
    written_overflow: int = 0
    recycled: int = 0
    dropped: int = 0
    dropped_expired: int = 0
    throttle_events: int = 0
    callback_errors: int = 0
    recycler_errors: int = 0
    max_items_seen: int = 0
    max_bytes_seen: int = 0


@dataclass(frozen=True, slots=True)
class PutResult:
    accepted: bool
    queued: bool
    state: OverflowState
    drop_reason: Optional[DropReason] = None


DropCallback = Callable[[PipelineDescriptor, DropReason], None]
PutCallback = Callable[[PipelineDescriptor], bool]
RoomCallback = Callable[[], int]
StateCallback = Callable[[OverflowState, OverflowState], None]


class DualSwitchOverflowLane:
    """Bounded FIFO overflow lane with hysteretic backpressure.

    Ordering contract
    -----------------
    Once one descriptor is queued, later descriptors are queued behind it
    instead of bypassing it through ``put_fn``.  This preserves global FIFO for
    one lane.  Production deployments should create one lane per worker or
    session shard so unrelated sessions still progress independently.

    Capacity contract
    -----------------
    Both item count and referenced packet bytes are bounded.  ``put`` returns
    ``accepted=False`` whenever a descriptor is not retained, regardless of
    whether an ``on_drop`` callback is installed.
    """

    def __init__(
        self,
        put_fn: PutCallback,
        *,
        max_items: int,
        max_bytes: int,
        max_item_bytes: int = 338,
        get_room_fn: Optional[RoomCallback] = None,
        buffering_watermark: float = 0.50,
        high_watermark: float = 0.80,
        low_watermark: float = 0.55,
        shedding_watermark: float = 0.95,
        max_backpressure_seconds: float = 0.005,
        recycle_batch: int = 64,
        on_drop: Optional[DropCallback] = None,
        on_state_change: Optional[StateCallback] = None,
    ) -> None:
        if max_items <= 0:
            raise ValueError("max_items must be > 0")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be > 0")
        if max_item_bytes <= 0 or max_item_bytes > max_bytes:
            raise ValueError("max_item_bytes must be in (0, max_bytes]")
        if not (0.0 < buffering_watermark < low_watermark < high_watermark < shedding_watermark <= 1.0):
            raise ValueError(
                "watermarks must satisfy 0 < buffering < low < high < shedding <= 1"
            )
        if max_backpressure_seconds < 0:
            raise ValueError("max_backpressure_seconds must be >= 0")
        if recycle_batch <= 0:
            raise ValueError("recycle_batch must be > 0")

        self._put_fn = put_fn
        self._get_room_fn = get_room_fn
        self._max_items = max_items
        self._max_bytes = max_bytes
        self._max_item_bytes = max_item_bytes
        self._buffering_watermark = buffering_watermark
        self._high_watermark = high_watermark
        self._low_watermark = low_watermark
        self._shedding_watermark = shedding_watermark
        self._max_backpressure_seconds = max_backpressure_seconds
        self._recycle_batch = recycle_batch
        self._on_drop = on_drop
        self._on_state_change = on_state_change

        self._queue: Deque[PipelineDescriptor] = collections.deque()
        self._queued_bytes = 0
        self._condition = threading.Condition(threading.Lock())
        self._producer_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._recycler_thread: Optional[threading.Thread] = None
        self._state = OverflowState.STOPPED
        self._stats = OverflowStats()
        self._last_error: Optional[str] = None

    # ------------------------------- lifecycle -------------------------------

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._recycler_thread is not None and self._recycler_thread.is_alive():
                return
            self._stop_event.clear()
            with self._condition:
                self._set_state_locked(self._state_from_fill_locked())
            thread = threading.Thread(
                target=self._recycle_loop,
                daemon=True,
                name="doublepulse-overflow-recycler",
            )
            self._recycler_thread = thread
            thread.start()

    def stop(self, *, drain: bool = True, timeout: float = 2.0) -> bool:
        if timeout < 0:
            raise ValueError("timeout must be >= 0")
        if drain and not self.flush(timeout=timeout):
            return False
        self._stop_event.set()
        with self._condition:
            self._condition.notify_all()
        thread = self._recycler_thread
        if thread is not None:
            thread.join(timeout=timeout)
        with self._condition:
            stopped = thread is None or not thread.is_alive()
            if stopped:
                self._set_state_locked(OverflowState.STOPPED)
            return stopped

    def flush(self, timeout: float = 2.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._condition:
            self._condition.notify_all()
            while self._queue:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(timeout=remaining)
            return True

    # --------------------------------- put ----------------------------------

    def put(self, item: PipelineDescriptor, *, block: bool = True) -> PutResult:
        # Serialize Python producers so the reference implementation can offer
        # deterministic lane-wide FIFO. Native production lanes are SPSC and
        # avoid this lock by using one lane per worker/session shard.
        with self._producer_lock:
            return self._put_serialized(item, block=block)

    def _put_serialized(self, item: PipelineDescriptor, *, block: bool) -> PutResult:
        if item.length <= 0:
            raise ValueError("descriptor length must be > 0")
        if item.length > self._max_item_bytes:
            self._record_drop(item, DropReason.ITEM_TOO_LARGE)
            return PutResult(False, False, self.state(), DropReason.ITEM_TOO_LARGE)
        if item.expired():
            self._record_drop(item, DropReason.EXPIRED)
            return PutResult(False, False, self.state(), DropReason.EXPIRED)
        if self._stop_event.is_set():
            self._record_drop(item, DropReason.STOPPED)
            return PutResult(False, False, self.state(), DropReason.STOPPED)

        # Preserve lane-wide FIFO: direct delivery is allowed only while no
        # older descriptor is waiting in the overflow queue.
        with self._condition:
            queue_empty = not self._queue
        if queue_empty:
            try:
                if self._put_fn(item):
                    with self._condition:
                        self._stats = replace(
                            self._stats,
                            written_direct=self._stats.written_direct + 1,
                        )
                    return PutResult(True, False, self.state())
            except Exception as exc:  # callback failures must be visible
                self._record_callback_error(exc)

        drop_reason: Optional[DropReason] = None
        should_throttle = False
        expired_callbacks: list[PipelineDescriptor] = []
        with self._condition:
            expired_callbacks = self._purge_expired_locked(time.monotonic_ns())
            if len(self._queue) >= self._max_items:
                drop_reason = DropReason.FULL_ITEMS
            elif self._queued_bytes + item.length > self._max_bytes:
                drop_reason = DropReason.FULL_BYTES
            else:
                self._queue.append(item)
                self._queued_bytes += item.length
                new_items = len(self._queue)
                new_bytes = self._queued_bytes
                self._stats = replace(
                    self._stats,
                    written_overflow=self._stats.written_overflow + 1,
                    max_items_seen=max(self._stats.max_items_seen, new_items),
                    max_bytes_seen=max(self._stats.max_bytes_seen, new_bytes),
                )
                self._refresh_state_locked()
                should_throttle = self._state in (OverflowState.THROTTLED, OverflowState.SHEDDING)
                self._condition.notify_all()

        for expired_item in expired_callbacks:
            self._dispatch_drop(expired_item, DropReason.EXPIRED)

        if drop_reason is not None:
            self._record_drop(item, drop_reason)
            return PutResult(False, False, self.state(), drop_reason)

        if block and should_throttle and self._max_backpressure_seconds > 0:
            self._wait_for_low_watermark()
        return PutResult(True, True, self.state())

    def _wait_for_low_watermark(self) -> None:
        deadline = time.monotonic() + self._max_backpressure_seconds
        with self._condition:
            self._stats = replace(
                self._stats,
                throttle_events=self._stats.throttle_events + 1,
            )
            while self._fill_ratio_locked() > self._low_watermark and not self._stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._condition.wait(timeout=remaining)

    # ------------------------------ recycler --------------------------------

    def _recycle_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                room = self._recycle_batch
                room_error: Optional[Exception] = None
                if self._get_room_fn is not None:
                    try:
                        room = min(room, max(0, int(self._get_room_fn())))
                    except Exception as exc:
                        room_error = exc
                        room = 0

                expired_callbacks: list[PipelineDescriptor] = []
                with self._condition:
                    expired_callbacks = self._purge_expired_locked(time.monotonic_ns())
                    while not self._queue and not self._stop_event.is_set():
                        self._condition.wait()
                    if self._stop_event.is_set():
                        break
                    candidates = list(self._queue)[:room]

                if room_error is not None:
                    self._record_callback_error(room_error)
                for expired_item in expired_callbacks:
                    self._dispatch_drop(expired_item, DropReason.EXPIRED)

                moved = 0
                for item in candidates:
                    try:
                        accepted = self._put_fn(item)
                    except Exception as exc:
                        self._record_callback_error(exc)
                        accepted = False
                    if not accepted:
                        break
                    with self._condition:
                        # Only one recycler exists and producers append at the
                        # tail, so the head must still be this descriptor.
                        if not self._queue or self._queue[0] != item:
                            self._last_error = "overflow FIFO head changed unexpectedly"
                            self._set_state_locked(OverflowState.FAILED)
                            self._stop_event.set()
                            break
                        popped = self._queue.popleft()
                        self._queued_bytes -= popped.length
                        moved += 1
                        self._stats = replace(
                            self._stats,
                            recycled=self._stats.recycled + 1,
                        )
                        self._refresh_state_locked()
                        self._condition.notify_all()
                if moved == 0:
                    # Event-driven wakeup with a short health retry for a full
                    # downstream queue.  No fixed polling occurs while empty.
                    self._stop_event.wait(0.0005)
        except Exception as exc:  # recycler must never die silently
            with self._condition:
                self._last_error = repr(exc)
                self._stats = replace(
                    self._stats,
                    recycler_errors=self._stats.recycler_errors + 1,
                )
                self._set_state_locked(OverflowState.FAILED)
                self._condition.notify_all()
            logger.exception("DualSwitch overflow recycler failed")

    # ----------------------------- state/stats -------------------------------

    def _fill_ratio_locked(self) -> float:
        return max(len(self._queue) / self._max_items, self._queued_bytes / self._max_bytes)

    def _state_from_fill_locked(self) -> OverflowState:
        if self._stop_event.is_set():
            return OverflowState.STOPPED
        ratio = self._fill_ratio_locked()
        # Hysteresis: once throttled, stay throttled until below low watermark.
        if self._state in (OverflowState.THROTTLED, OverflowState.SHEDDING) and ratio > self._low_watermark:
            return OverflowState.SHEDDING if ratio >= self._shedding_watermark else OverflowState.THROTTLED
        if ratio >= self._shedding_watermark:
            return OverflowState.SHEDDING
        if ratio >= self._high_watermark:
            return OverflowState.THROTTLED
        if ratio >= self._buffering_watermark:
            return OverflowState.BUFFERING
        return OverflowState.NORMAL

    def _refresh_state_locked(self) -> None:
        if self._state is not OverflowState.FAILED:
            self._set_state_locked(self._state_from_fill_locked())

    def _set_state_locked(self, new_state: OverflowState) -> None:
        old_state = self._state
        if old_state is new_state:
            return
        self._state = new_state
        callback = self._on_state_change
        if callback is not None:
            # Execute asynchronously outside the condition lock to prevent a
            # user callback from stalling the lane.  State callbacks are
            # control-plane signals, never packet-path work.
            threading.Thread(
                target=self._safe_state_callback,
                args=(callback, old_state, new_state),
                daemon=True,
            ).start()

    def _safe_state_callback(self, callback: StateCallback, old: OverflowState, new: OverflowState) -> None:
        try:
            callback(old, new)
        except Exception as exc:
            self._record_callback_error(exc)

    def _purge_expired_locked(self, now_ns: int) -> list[PipelineDescriptor]:
        expired: list[PipelineDescriptor] = []
        while self._queue and self._queue[0].expired(now_ns):
            item = self._queue.popleft()
            self._queued_bytes -= item.length
            expired.append(item)
            self._stats = replace(
                self._stats,
                dropped=self._stats.dropped + 1,
                dropped_expired=self._stats.dropped_expired + 1,
            )
        if expired:
            self._refresh_state_locked()
            self._condition.notify_all()
        return expired

    def _record_drop(self, item: PipelineDescriptor, reason: DropReason) -> None:
        with self._condition:
            self._stats = replace(
                self._stats,
                dropped=self._stats.dropped + 1,
                dropped_expired=self._stats.dropped_expired + (1 if reason is DropReason.EXPIRED else 0),
            )
            self._refresh_state_locked()
        self._dispatch_drop(item, reason)

    def _dispatch_drop(self, item: PipelineDescriptor, reason: DropReason) -> None:
        callback = self._on_drop
        if callback is None:
            return
        try:
            callback(item, reason)
        except Exception as exc:
            self._record_callback_error(exc)

    def _record_callback_error(self, exc: Exception) -> None:
        with self._condition:
            self._last_error = repr(exc)
            self._stats = replace(
                self._stats,
                callback_errors=self._stats.callback_errors + 1,
            )
        logger.exception("DualSwitch overflow callback failed", exc_info=exc)

    def stats_snapshot(self) -> OverflowStats:
        with self._condition:
            return self._stats

    def state(self) -> OverflowState:
        with self._condition:
            return self._state

    def pending_items(self) -> int:
        with self._condition:
            return len(self._queue)

    def pending_bytes(self) -> int:
        with self._condition:
            return self._queued_bytes

    def fill_ratio(self) -> float:
        with self._condition:
            return self._fill_ratio_locked()

    def last_error(self) -> Optional[str]:
        with self._condition:
            return self._last_error

    def is_healthy(self) -> bool:
        with self._condition:
            return self._state is not OverflowState.FAILED and (
                self._recycler_thread is None or self._recycler_thread.is_alive()
            )
