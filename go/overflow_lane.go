package doublepulse

// Fixed-capacity per-worker overflow lane for DualSwitch pipeline stages.
//
// The ring carries only 64-byte descriptors that reference packet bytes in an
// external buffer pool. It does not modify the DualSwitch wire format or any
// cryptographic computation. The hot path is allocation-free after creation.
// Exactly one producer and one consumer are permitted per lane.

import (
	"errors"
	"sync/atomic"
	"unsafe"
)

const (
	OverflowCacheLine    = 64
	OverflowWatermarkMax = 10_000
)

type OverflowState uint32

const (
	OverflowNormal OverflowState = iota
	OverflowBuffering
	OverflowThrottled
	OverflowShedding
	OverflowClosed
)

type OverflowPushResult uint32

const (
	OverflowPushOK OverflowPushResult = iota
	OverflowPushFullItems
	OverflowPushFullBytes
	OverflowPushItemTooLarge
	OverflowPushExpired
	OverflowPushClosed
)

var (
	ErrOverflowCapacity       = errors.New("overflow capacity must be a power of two and at least 2")
	ErrOverflowMaxBytes       = errors.New("overflow max bytes must be greater than zero")
	ErrOverflowWatermarks     = errors.New("overflow watermarks must satisfy buffering < low < high < shedding <= 10000")
	ErrOverflowDescriptorSize = errors.New("pipeline descriptor must remain exactly 64 bytes")
)

// PipelineDescriptor is exactly one cache line and references packet bytes in
// a separately owned, preallocated buffer pool. Moving a descriptor does not
// copy the 338-byte DualSwitch packet.
type PipelineDescriptor struct {
	BufferID     uint64
	Sequence     uint64
	ArrivalNS    uint64
	DeadlineNS   uint64 // zero means no deadline
	Offset       uint32
	Length       uint32
	SessionShard uint32
	Stage        uint32
	Reserved     [2]uint64
}

// These wrappers separate frequently written atomics onto independent cache
// lines. The tests assert that each wrapper remains exactly 64 bytes.
type cachePaddedUint64 struct {
	value atomic.Uint64
	_     [OverflowCacheLine - 8]byte
}

type cachePaddedUint32 struct {
	value atomic.Uint32
	_     [OverflowCacheLine - 4]byte
}

type OverflowStats struct {
	Pushed       uint64
	Popped       uint64
	Dropped      uint64
	PendingItems uint64
	PendingBytes uint64
	MaxItemsSeen uint64
	MaxBytesSeen uint64
	State        OverflowState
}

// OverflowLane is a bounded SPSC descriptor ring. The one-producer,
// one-consumer contract is part of the API; use one lane per worker/session
// shard rather than sharing one lane among multiple producers.
type OverflowLane struct {
	head      cachePaddedUint64 // producer-owned publication index
	tail      cachePaddedUint64 // consumer-owned publication index
	usedBytes cachePaddedUint64
	state     cachePaddedUint32
	closed    cachePaddedUint32

	// backing keeps the manually cache-line-aligned storage alive. entries is a
	// typed view into backing with a guaranteed 64-byte-aligned base address.
	backing []byte
	entries []PipelineDescriptor

	capacity    uint64
	mask        uint64
	maxBytes    uint64
	bufferingWM uint32
	lowWM       uint32
	highWM      uint32
	sheddingWM  uint32

	pushed       atomic.Uint64
	popped       atomic.Uint64
	dropped      atomic.Uint64
	maxItemsSeen atomic.Uint64
	maxBytesSeen atomic.Uint64
}

func NewOverflowLane(
	capacity int,
	maxBytes uint64,
	bufferingWM uint32,
	lowWM uint32,
	highWM uint32,
	sheddingWM uint32,
) (*OverflowLane, error) {
	if unsafe.Sizeof(PipelineDescriptor{}) != OverflowCacheLine {
		return nil, ErrOverflowDescriptorSize
	}
	if capacity < 2 || capacity&(capacity-1) != 0 {
		return nil, ErrOverflowCapacity
	}
	if maxBytes == 0 {
		return nil, ErrOverflowMaxBytes
	}
	if bufferingWM == 0 || !(bufferingWM < lowWM && lowWM < highWM && highWM < sheddingWM && sheddingWM <= OverflowWatermarkMax) {
		return nil, ErrOverflowWatermarks
	}

	// Go does not expose an aligned allocator. Allocate one cache line of
	// slack and form a typed slice starting at the next 64-byte boundary.
	raw := make([]byte, capacity*OverflowCacheLine+OverflowCacheLine-1)
	base := uintptr(unsafe.Pointer(&raw[0]))
	offset := int((OverflowCacheLine - base%OverflowCacheLine) % OverflowCacheLine)
	entries := unsafe.Slice((*PipelineDescriptor)(unsafe.Pointer(&raw[offset])), capacity)

	lane := &OverflowLane{
		backing:     raw,
		entries:     entries,
		capacity:    uint64(capacity),
		mask:        uint64(capacity - 1),
		maxBytes:    maxBytes,
		bufferingWM: bufferingWM,
		lowWM:       lowWM,
		highWM:      highWM,
		sheddingWM:  sheddingWM,
	}
	lane.state.value.Store(uint32(OverflowNormal))
	return lane, nil
}

func (lane *OverflowLane) Close() {
	if lane == nil {
		return
	}
	lane.closed.value.Store(1)
	lane.state.value.Store(uint32(OverflowClosed))
}

func (lane *OverflowLane) TryPush(desc PipelineDescriptor, nowNS uint64) OverflowPushResult {
	if lane == nil || len(lane.entries) == 0 || lane.closed.value.Load() != 0 {
		if lane != nil {
			lane.dropped.Add(1)
		}
		return OverflowPushClosed
	}
	if desc.Length == 0 || uint64(desc.Length) > lane.maxBytes {
		lane.dropped.Add(1)
		return OverflowPushItemTooLarge
	}
	if desc.DeadlineNS != 0 && nowNS >= desc.DeadlineNS {
		lane.dropped.Add(1)
		return OverflowPushExpired
	}

	head := lane.head.value.Load()
	tail := lane.tail.value.Load()
	items := head - tail
	if items >= lane.capacity {
		lane.dropped.Add(1)
		lane.refreshState(items, lane.usedBytes.value.Load())
		return OverflowPushFullItems
	}

	bytes := lane.usedBytes.value.Load()
	length := uint64(desc.Length)
	if bytes > lane.maxBytes || length > lane.maxBytes-bytes {
		lane.dropped.Add(1)
		lane.refreshState(items, bytes)
		return OverflowPushFullBytes
	}

	lane.entries[head&lane.mask] = desc
	lane.usedBytes.value.Add(length)
	// Atomic Store publishes the descriptor to the consumer.
	lane.head.value.Store(head + 1)
	lane.pushed.Add(1)
	atomicMax(&lane.maxItemsSeen, items+1)
	atomicMax(&lane.maxBytesSeen, bytes+length)
	lane.refreshState(items+1, bytes+length)
	return OverflowPushOK
}

func (lane *OverflowLane) TryPop() (PipelineDescriptor, bool) {
	if lane == nil || len(lane.entries) == 0 {
		return PipelineDescriptor{}, false
	}
	tail := lane.tail.value.Load()
	head := lane.head.value.Load()
	if tail == head {
		return PipelineDescriptor{}, false
	}

	desc := lane.entries[tail&lane.mask]
	lane.tail.value.Store(tail + 1)
	currentBytes := lane.usedBytes.value.Add(^uint64(desc.Length - 1)) // subtract Length
	lane.popped.Add(1)
	lane.refreshState(head-(tail+1), currentBytes)
	return desc, true
}

func (lane *OverflowLane) PendingItems() uint64 {
	if lane == nil {
		return 0
	}
	return lane.head.value.Load() - lane.tail.value.Load()
}

func (lane *OverflowLane) PendingBytes() uint64 {
	if lane == nil {
		return 0
	}
	return lane.usedBytes.value.Load()
}

func (lane *OverflowLane) State() OverflowState {
	if lane == nil {
		return OverflowClosed
	}
	return OverflowState(lane.state.value.Load())
}

func (lane *OverflowLane) Stats() OverflowStats {
	if lane == nil {
		return OverflowStats{State: OverflowClosed}
	}
	return OverflowStats{
		Pushed:       lane.pushed.Load(),
		Popped:       lane.popped.Load(),
		Dropped:      lane.dropped.Load(),
		PendingItems: lane.PendingItems(),
		PendingBytes: lane.PendingBytes(),
		MaxItemsSeen: lane.maxItemsSeen.Load(),
		MaxBytesSeen: lane.maxBytesSeen.Load(),
		State:        lane.State(),
	}
}

// BackoffHintNS is a control-plane hint only. TryPush and TryPop never sleep.
func (lane *OverflowLane) BackoffHintNS(maxBackoffNS uint64) uint64 {
	if lane == nil || maxBackoffNS == 0 {
		return 0
	}
	state := lane.State()
	if state == OverflowNormal || state == OverflowBuffering {
		return 0
	}
	fill := lane.fillBasisPoints(lane.PendingItems(), lane.PendingBytes())
	if fill <= lane.lowWM {
		return 0
	}
	span := uint64(OverflowWatermarkMax - lane.lowWM)
	over := uint64(fill - lane.lowWM)
	return maxBackoffNS * over / span
}

func (lane *OverflowLane) fillBasisPoints(items, bytes uint64) uint32 {
	itemBP := items * OverflowWatermarkMax / lane.capacity
	byteBP := bytes * OverflowWatermarkMax / lane.maxBytes
	fill := itemBP
	if byteBP > fill {
		fill = byteBP
	}
	if fill > OverflowWatermarkMax {
		fill = OverflowWatermarkMax
	}
	return uint32(fill)
}

func (lane *OverflowLane) refreshState(items, bytes uint64) {
	if lane.closed.value.Load() != 0 {
		lane.state.value.Store(uint32(OverflowClosed))
		return
	}
	fill := lane.fillBasisPoints(items, bytes)
	old := lane.State()
	var next OverflowState
	switch {
	case (old == OverflowThrottled || old == OverflowShedding) && fill > lane.lowWM:
		if fill >= lane.sheddingWM {
			next = OverflowShedding
		} else {
			next = OverflowThrottled
		}
	case fill >= lane.sheddingWM:
		next = OverflowShedding
	case fill >= lane.highWM:
		next = OverflowThrottled
	case fill >= lane.bufferingWM:
		next = OverflowBuffering
	default:
		next = OverflowNormal
	}
	lane.state.value.Store(uint32(next))
}

func atomicMax(target *atomic.Uint64, value uint64) {
	for {
		current := target.Load()
		if current >= value || target.CompareAndSwap(current, value) {
			return
		}
	}
}
