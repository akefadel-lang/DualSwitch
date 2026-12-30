package doublepulse

import (
	"runtime"
	"sync"
	"testing"
	"unsafe"
)

func testDescriptor(sequence uint64, length uint32) PipelineDescriptor {
	return PipelineDescriptor{
		BufferID:     sequence % 1024,
		Sequence:     sequence,
		ArrivalNS:    sequence * 10,
		Length:       length,
		SessionShard: 7,
		Stage:        2,
	}
}

func TestOverflowDescriptorAndPaddingSizes(t *testing.T) {
	if got := unsafe.Sizeof(PipelineDescriptor{}); got != OverflowCacheLine {
		t.Fatalf("descriptor size = %d, want %d", got, OverflowCacheLine)
	}
	if got := unsafe.Sizeof(cachePaddedUint64{}); got != OverflowCacheLine {
		t.Fatalf("uint64 padding size = %d, want %d", got, OverflowCacheLine)
	}
	if got := unsafe.Sizeof(cachePaddedUint32{}); got != OverflowCacheLine {
		t.Fatalf("uint32 padding size = %d, want %d", got, OverflowCacheLine)
	}
	lane, err := NewOverflowLane(8, 8*338, 5000, 5500, 7500, 9000)
	if err != nil {
		t.Fatal(err)
	}
	if uintptr(unsafe.Pointer(&lane.entries[0]))%OverflowCacheLine != 0 {
		t.Fatalf("entries base is not %d-byte aligned", OverflowCacheLine)
	}
}

func TestOverflowConfigValidation(t *testing.T) {
	cases := []struct {
		capacity   int
		maxBytes   uint64
		b, l, h, s uint32
	}{
		{1, 1024, 5000, 5500, 8000, 9500},
		{3, 1024, 5000, 5500, 8000, 9500},
		{4, 0, 5000, 5500, 8000, 9500},
		{4, 1024, 0, 5500, 8000, 9500},
		{4, 1024, 6000, 5500, 8000, 9500},
		{4, 1024, 5000, 5500, 9500, 9000},
		{4, 1024, 5000, 5500, 8000, 10001},
	}
	for _, tc := range cases {
		if _, err := NewOverflowLane(tc.capacity, tc.maxBytes, tc.b, tc.l, tc.h, tc.s); err == nil {
			t.Fatalf("invalid config unexpectedly accepted: %+v", tc)
		}
	}
}

func TestOverflowCapacityBytesFIFOAndHysteresis(t *testing.T) {
	lane, err := NewOverflowLane(8, 8*338, 5000, 5500, 7500, 9000)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i < 7; i++ {
		if got := lane.TryPush(testDescriptor(i, 338), 0); got != OverflowPushOK {
			t.Fatalf("push %d = %v", i, got)
		}
	}
	if state := lane.State(); state != OverflowThrottled {
		t.Fatalf("state = %v, want throttled", state)
	}
	for i := uint64(0); i < 7; i++ {
		item, ok := lane.TryPop()
		if !ok {
			t.Fatalf("missing item %d", i)
		}
		if item.Sequence != i {
			t.Fatalf("sequence = %d, want %d", item.Sequence, i)
		}
	}
	if lane.PendingItems() != 0 || lane.PendingBytes() != 0 {
		t.Fatalf("lane did not drain: %+v", lane.Stats())
	}
	if lane.State() != OverflowNormal {
		t.Fatalf("state after drain = %v, want normal", lane.State())
	}
}

func TestOverflowItemAndByteLimits(t *testing.T) {
	lane, err := NewOverflowLane(4, 600, 4000, 5000, 7000, 9000)
	if err != nil {
		t.Fatal(err)
	}
	if got := lane.TryPush(testDescriptor(1, 601), 0); got != OverflowPushItemTooLarge {
		t.Fatalf("oversize result = %v", got)
	}
	if got := lane.TryPush(testDescriptor(2, 338), 0); got != OverflowPushOK {
		t.Fatalf("first push = %v", got)
	}
	if got := lane.TryPush(testDescriptor(3, 338), 0); got != OverflowPushFullBytes {
		t.Fatalf("byte cap result = %v", got)
	}
	if stats := lane.Stats(); stats.PendingItems != 1 || stats.PendingBytes != 338 || stats.Dropped != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	itemsLane, err := NewOverflowLane(2, 4096, 4000, 5000, 7000, 9000)
	if err != nil {
		t.Fatal(err)
	}
	if itemsLane.TryPush(testDescriptor(1, 10), 0) != OverflowPushOK || itemsLane.TryPush(testDescriptor(2, 10), 0) != OverflowPushOK {
		t.Fatal("failed to fill item-limited lane")
	}
	if got := itemsLane.TryPush(testDescriptor(3, 10), 0); got != OverflowPushFullItems {
		t.Fatalf("item cap result = %v", got)
	}
}

func TestOverflowExpiryCloseAndBackoff(t *testing.T) {
	lane, err := NewOverflowLane(8, 4096, 4000, 5000, 7000, 9000)
	if err != nil {
		t.Fatal(err)
	}
	expired := testDescriptor(1, 338)
	expired.DeadlineNS = 10
	if got := lane.TryPush(expired, 10); got != OverflowPushExpired {
		t.Fatalf("expiry result = %v", got)
	}
	for i := uint64(0); i < 7; i++ {
		if lane.TryPush(testDescriptor(i+2, 338), 0) != OverflowPushOK {
			t.Fatal("failed to fill pressure lane")
		}
	}
	if hint := lane.BackoffHintNS(1_000_000); hint == 0 || hint > 1_000_000 {
		t.Fatalf("invalid backoff hint: %d", hint)
	}
	lane.Close()
	if lane.State() != OverflowClosed {
		t.Fatalf("state = %v, want closed", lane.State())
	}
	if got := lane.TryPush(testDescriptor(100, 338), 0); got != OverflowPushClosed {
		t.Fatalf("closed result = %v", got)
	}
	// Close rejects new work but already accepted descriptors remain drainable.
	for i := 0; i < 7; i++ {
		if _, ok := lane.TryPop(); !ok {
			t.Fatalf("closed lane lost queued item %d", i)
		}
	}
}

func TestOverflowSPSCConcurrencyPreservesEverySequence(t *testing.T) {
	lane, err := NewOverflowLane(1024, 1024*338, 5000, 5500, 8000, 9500)
	if err != nil {
		t.Fatal(err)
	}
	const count = 500_000
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for sequence := uint64(0); sequence < count; sequence++ {
			item := testDescriptor(sequence, 338)
			for lane.TryPush(item, 0) != OverflowPushOK {
				runtime.Gosched()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for expected := uint64(0); expected < count; expected++ {
			for {
				item, ok := lane.TryPop()
				if !ok {
					runtime.Gosched()
					continue
				}
				if item.Sequence != expected {
					t.Errorf("sequence = %d, want %d", item.Sequence, expected)
					return
				}
				break
			}
		}
	}()
	wg.Wait()
	stats := lane.Stats()
	if stats.Pushed != count || stats.Popped != count || stats.PendingItems != 0 || stats.PendingBytes != 0 {
		t.Fatalf("unexpected final stats: %+v", stats)
	}
}

func TestPipelinePressureControllerAndNUMARouting(t *testing.T) {
	controller := NewDefaultPipelinePressureController()
	normal := controller.Update(nil, 2)
	if normal.IngressCreditPercent != 100 || normal.ShedNewest {
		t.Fatalf("unexpected normal tuning: %+v", normal)
	}
	pressure := controller.Update([]LanePressureSample{{FillRatio: 0.9, State: OverflowThrottled}}, 2)
	if pressure.IngressCreditPercent != 35 || pressure.TargetWorkers <= normal.TargetWorkers {
		t.Fatalf("unexpected pressure tuning: %+v", pressure)
	}
	shedding := controller.Update([]LanePressureSample{{FillRatio: 0.99, State: OverflowShedding, DropDelta: 1}}, 2)
	if !shedding.ShedNewest || shedding.IngressCreditPercent != 10 {
		t.Fatalf("unexpected shedding tuning: %+v", shedding)
	}

	node1, lane1, err := NUMALaneIndex([]byte("session-A"), 2, 8)
	if err != nil {
		t.Fatal(err)
	}
	node2, lane2, err := NUMALaneIndex([]byte("session-A"), 2, 8)
	if err != nil {
		t.Fatal(err)
	}
	if node1 != node2 || lane1 != lane2 || node1 < 0 || node1 >= 2 || lane1 < 0 || lane1 >= 8 {
		t.Fatalf("unstable or invalid route: (%d,%d) vs (%d,%d)", node1, lane1, node2, lane2)
	}
}

func BenchmarkOverflowLaneSPSC(b *testing.B) {
	lane, err := NewOverflowLane(4096, 4096*338, 5000, 5500, 8000, 9500)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	done := make(chan struct{})
	go func() {
		for i := 0; i < b.N; i++ {
			for {
				if _, ok := lane.TryPop(); ok {
					break
				}
				runtime.Gosched()
			}
		}
		close(done)
	}()
	for i := 0; i < b.N; i++ {
		item := testDescriptor(uint64(i), 338)
		for lane.TryPush(item, 0) != OverflowPushOK {
			runtime.Gosched()
		}
	}
	<-done
}
