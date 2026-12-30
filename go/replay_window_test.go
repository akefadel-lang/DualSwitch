package doublepulse

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestReplayWindow(t *testing.T) {
	w := newReplayWindow(64)
	if w.commitOwned(1) || !w.commitOwned(1) || w.commitOwned(3) || w.commitOwned(2) {
		t.Fatal("basic replay semantics failed")
	}
	if w.commitOwned(100) || !w.commitOwned(36) || w.commitOwned(37) {
		t.Fatal("bounded reorder semantics failed")
	}
}

func TestReplayWindowRace(t *testing.T) {
	w := newReplayWindow(4096)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !w.commit(777) {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("got %d winners, want 1", winners.Load())
	}
}
