"""Exact bounded replay window for Block240 monotonic sequence numbers."""
from __future__ import annotations

import threading


class ReplayWindow:
    def __init__(self, size: int = 4096):
        if size < 64 or size & (size - 1):
            raise ValueError("size must be a power of two >= 64")
        self._slots = [0] * size
        self._mask = size - 1
        self._highest = 0
        self._lock = threading.Lock()

    def commit(self, sequence: int) -> bool:
        """Thread-safe. Return True for replay/stale, False for first use."""
        with self._lock:
            return self.commit_owned(sequence)

    def commit_owned(self, sequence: int) -> bool:
        """Lock-free fast path for a receiver owned by one worker."""
        if sequence <= 0:
            return True
        if (
            self._highest
            and sequence <= self._highest
            and self._highest - sequence >= len(self._slots)
        ):
            return True
        slot = sequence & self._mask
        if self._slots[slot] == sequence:
            return True
        self._slots[slot] = sequence
        if sequence > self._highest:
            self._highest = sequence
        return False
