//! Exact nonce replay tracking (Rust port of dp_nonce_set.h/.c, matching
//! the Go `nonceSet` and Python `DpNonceSet` ports).
//!
//! Concurrency: this set is the one piece of state `Engine` / `FastVerifier`
//! genuinely share and mutate across every call, by design -- replay
//! detection only means something if every caller, on whatever thread,
//! agrees on "have I seen this nonce before". That's different from the
//! HMAC/cipher scratch-state problems elsewhere in this crate, which were
//! solved by giving each caller its own copy; here the sharing is the
//! point, so it still needs a `Mutex` -- but it does not need to be *one*
//! `Mutex`.
//!
//! Sharding: the set is split into `SHARDS` independently locked
//! `HashSet`s. A nonce's 64-bit mix hash (same splitmix64-style mixer as
//! the C/Go/Python ports) picks its shard with the high bits and its
//! position within that shard's `HashSet` with Rust's own hashing for the
//! low-level lookup, so a given nonce always lands in exactly one shard.
//! The accept/reject decision a caller sees is identical to a single-lock
//! set; only how often unrelated threads block on each other's lock
//! changes. `insert`/`contains` never touch more than one shard's lock,
//! and none of them ever hold a lock across cryptographic work.

use std::collections::HashSet;
use std::sync::Mutex;

const SHARDS: usize = 16;

fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 33)).wrapping_mul(0xFF51AFD7ED558CCD);
    x = (x ^ (x >> 33)).wrapping_mul(0xC4CEB9FE1A85EC53);
    x ^ (x >> 33)
}

fn shard_index(nonce: u64) -> usize {
    (mix64(nonce) >> (64 - 4)) as usize // top 4 bits, SHARDS == 16
}

pub struct NonceSet {
    shards: [Mutex<HashSet<u64>>; SHARDS],
}

impl NonceSet {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashSet::new())),
        }
    }

    /// Individually safe to call concurrently, but calling this and then,
    /// separately, `insert()` is NOT an atomic check-then-act -- see
    /// `insert()`'s doc for the version that closes that race. Fine for
    /// diagnostics or as a cheap non-authoritative early-out.
    pub fn contains(&self, nonce: u64) -> bool {
        let shard = &self.shards[shard_index(nonce)];
        shard.lock().expect("nonce set mutex poisoned").contains(&nonce)
    }

    /// Atomically checks membership and inserts if absent, under a single
    /// shard lock acquisition. Returns `true` if this call is the one
    /// that inserted `nonce` (caller may accept) -- mirrors
    /// `HashSet::insert`'s return convention. Returns `false` if the
    /// nonce had already been seen (caller must reject as replay). This
    /// is the operation that actually has to gate the accept decision:
    /// two threads racing to verify the same valid packet must not both
    /// see "not seen yet" before either one inserts it.
    pub fn insert(&self, nonce: u64) -> bool {
        let shard = &self.shards[shard_index(nonce)];
        shard.lock().expect("nonce set mutex poisoned").insert(nonce)
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().expect("nonce set mutex poisoned").len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for NonceSet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn basic_contains_and_insert() {
        let s = NonceSet::new();
        assert!(!s.contains(42));
        assert!(s.insert(42)); // first time: newly inserted
        assert!(s.contains(42));
        assert!(!s.insert(42)); // replay: already present
    }

    #[test]
    fn concurrent_distinct_nonces_across_shards() {
        const THREADS: u64 = 8;
        const PER_THREAD: u64 = 20_000;
        let set = Arc::new(NonceSet::new());
        let mut handles = Vec::new();
        for t in 0..THREADS {
            let set = Arc::clone(&set);
            handles.push(thread::spawn(move || {
                for i in 0..PER_THREAD {
                    let nonce = t * PER_THREAD + i;
                    assert!(set.insert(nonce), "every nonce here is globally unique");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        for i in 0..THREADS * PER_THREAD {
            assert!(set.contains(i));
            assert!(!set.insert(i), "second insert of the same nonce must be a replay");
        }
        assert_eq!(set.len() as u64, THREADS * PER_THREAD);
    }
}
