package doublepulse

import "sync"

// nonceSet is a mutex-guarded set of seen nonces, used by both
// FastVerifier and Engine for replay tracking.
//
// This is the one piece of state either type genuinely shares and
// mutates across every call in a session, by design -- replay
// detection only means something if every caller, on whatever
// goroutine, agrees on "have I seen this nonce before". That's
// different from the HMAC scratch-state problem that FastVerifier used
// to have (see fast_verify.go), which was solved by *not* sharing
// anything (a sync.Pool of independent hash.Hash objects) rather than
// locking around a shared one. Here, sharing is the point, so a mutex
// is the right tool -- but it does not need to be *one* mutex.
//
// Sharding: the set is split into nonceSetShards independently locked
// maps (same strategy as the C/Rust/Python ports). A nonce's 64-bit mix
// hash (same splitmix64-style mixer as the other ports) picks its
// shard, so a given nonce always lands in exactly one shard and the
// accept/reject decision any caller sees is identical to a single-lock
// set. Contains/Add/ContainsAndAdd never touch more than one shard's
// lock, and none of them ever hold a lock across cryptographic work.
const nonceSetShards = 16

func nonceMix64(x uint64) uint64 {
	x = (x ^ (x >> 33)) * 0xFF51AFD7ED558CCD
	x = (x ^ (x >> 33)) * 0xC4CEB9FE1A85EC53
	return x ^ (x >> 33)
}

func nonceShardIndex(nonce uint64) uint64 {
	return nonceMix64(nonce) >> (64 - 4) // top 4 bits, nonceSetShards == 16
}

type nonceSetShard struct {
	mu   sync.Mutex
	seen map[uint64]struct{}
}

type nonceSet struct {
	shards [nonceSetShards]*nonceSetShard
}

func newNonceSet() *nonceSet {
	s := &nonceSet{}
	for i := range s.shards {
		s.shards[i] = &nonceSetShard{seen: make(map[uint64]struct{})}
	}
	return s
}

func (s *nonceSet) shardFor(nonce uint64) *nonceSetShard {
	return s.shards[nonceShardIndex(nonce)]
}

// Contains is individually safe to call concurrently, but calling it
// and then, separately, Add() is NOT an atomic check-then-act -- see
// ContainsAndAdd for the version that closes that race. Fine for
// diagnostics or as a cheap non-authoritative early-out.
func (s *nonceSet) Contains(nonce uint64) bool {
	shard := s.shardFor(nonce)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	_, ok := shard.seen[nonce]
	return ok
}

func (s *nonceSet) Add(nonce uint64) {
	shard := s.shardFor(nonce)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	shard.seen[nonce] = struct{}{}
}

// ContainsAndAdd atomically checks membership and inserts if absent,
// under a single shard lock acquisition. Returns true if the nonce had
// already been seen (caller must reject as replay). Returns false if
// this call is the one that inserted it (caller may accept). This is
// the operation that actually has to gate the accept decision: two
// goroutines racing to verify the same valid packet must not both see
// "not seen yet" before either one inserts it.
func (s *nonceSet) ContainsAndAdd(nonce uint64) bool {
	shard := s.shardFor(nonce)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if _, ok := shard.seen[nonce]; ok {
		return true
	}
	shard.seen[nonce] = struct{}{}
	return false
}

func (s *nonceSet) Len() int {
	total := 0
	for _, shard := range s.shards {
		shard.mu.Lock()
		total += len(shard.seen)
		shard.mu.Unlock()
	}
	return total
}
