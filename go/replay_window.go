package doublepulse

import "sync"

// replayWindow is an exact bounded replay tracker for Block240's monotonic
// sequence numbers. It has O(1) memory and no hash-table growth. A sequence
// older than size behind the highest authenticated sequence is stale/replay.
type replayWindow struct {
	mu      sync.Mutex
	slots   []uint64
	mask    uint64
	highest uint64
}

func newReplayWindow(size int) *replayWindow {
	if size < 64 || size&(size-1) != 0 {
		panic("replay window size must be a power of two >= 64")
	}
	return &replayWindow{slots: make([]uint64, size), mask: uint64(size - 1)}
}

func (w *replayWindow) commit(sequence uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.commitOwned(sequence)
}

// commitOwned is for a receiver permanently owned by one goroutine.
func (w *replayWindow) commitOwned(sequence uint64) bool {
	if sequence == 0 {
		return true
	}
	if w.highest != 0 && sequence <= w.highest && w.highest-sequence >= uint64(len(w.slots)) {
		return true
	}
	slot := sequence & w.mask
	if w.slots[slot] == sequence {
		return true
	}
	w.slots[slot] = sequence
	if sequence > w.highest {
		w.highest = sequence
	}
	return false
}
