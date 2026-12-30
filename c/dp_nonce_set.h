
/* Minimal open-addressing uint64 hash set, used for exact nonce replay
 * tracking. Shared by dp_fast_verify.c and dp_engine.c so both use the
 * same (not a Bloom filter) exact-tracking strategy for typical session
 * sizes -- see dp_bloom.h for the opt-in probabilistic alternative.
 *
 * Thread-safety: this set is the one piece of state a dp_fast_verifier_t
 * / dp_engine_t genuinely shares and mutates across every call in a
 * session, by design -- replay detection only works if every caller, on
 * whatever thread, agrees on "have I seen this nonce before". That's
 * different from the HMAC scratch-context problem (see dp_fast_verify.h),
 * which was solved with thread-local state precisely so nothing needs to
 * be shared there. Here sharing is the point, so it still needs a lock --
 * but it does not need to be *one* lock.
 *
 * Sharding: the set is split into DP_NONCE_SET_SHARDS independently
 * locked hash tables. A nonce's 64-bit mix hash picks its shard (high
 * bits) and its slot within that shard (low bits), so the exact same
 * accept/reject decision comes out as the single-lock version -- a nonce
 * always lands in exactly one shard, and contains()/add()/contains_and_add()
 * only ever take that one shard's lock. This does not change replay
 * semantics or the decision any caller sees; it only reduces how often
 * unrelated threads block on each other's lock. The lock only ever
 * guards the hash-table lookup/insert, never any cryptographic work, so
 * contention cost is a handful of memory accesses, not a HMAC/AES-GCM
 * operation. */
#ifndef DOUBLEPULSE_DP_NONCE_SET_H
#define DOUBLEPULSE_DP_NONCE_SET_H

#include <stdint.h>
#include <stddef.h>
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Power of two. 16 is a deliberately modest default: enough to remove
 * most contention for typical worker counts (see the AVX-512 batch-width
 * trade-off in dp_prefilter_stream.h for why "more workers" already has
 * a cost elsewhere) without multiplying per-set memory overhead by more
 * shards than there is real contention to relieve. */
#define DP_NONCE_SET_SHARDS 16u

typedef struct {
    uint64_t *slots;
    uint8_t  *present;
    size_t    capacity; /* power of two */
    size_t    count;
    pthread_mutex_t lock;
} dp_nonce_set_shard_t;

typedef struct {
    dp_nonce_set_shard_t shards[DP_NONCE_SET_SHARDS];
} dp_nonce_set_t;

/* initial_capacity is the *total* starting capacity across all shards
 * combined (each shard gets initial_capacity / DP_NONCE_SET_SHARDS,
 * rounded up to a power of two, minimum 8) -- existing callers that pass
 * e.g. 1024 keep the same total footprint they had before sharding.
 * Returns 0 on success. */
int dp_nonce_set_init(dp_nonce_set_t *s, size_t initial_capacity);
void dp_nonce_set_free(dp_nonce_set_t *s);

/* Individually thread-safe (each locks internally), but calling
 * contains() then add() as two separate steps is NOT an atomic
 * check-then-act -- another thread can insert the same nonce in the
 * gap between your contains() and your add(). Fine for diagnostics/
 * tests; NOT fine for the actual accept/reject decision. Use
 * dp_nonce_set_contains_and_add() for that. */
int dp_nonce_set_contains(dp_nonce_set_t *s, uint64_t nonce);
/* Returns 0 on success, -1 on allocation failure during a grow. */
int dp_nonce_set_add(dp_nonce_set_t *s, uint64_t nonce);

/* Atomic check-and-insert under a single lock acquisition. Returns 1 if
 * the nonce had already been seen (caller must reject as replay) and
 * inserts nothing; returns 0 if this call is the one that inserted it
 * (caller may accept). On allocation failure during a grow, returns -1
 * and the nonce is NOT inserted -- callers should treat that as an
 * internal error, not as "not a replay". */
int dp_nonce_set_contains_and_add(dp_nonce_set_t *s, uint64_t nonce);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_NONCE_SET_H */

