/* DualSwitch bounded per-worker overflow lane.
 *
 * This module is transport/pipeline infrastructure only.  It does not alter
 * packet bytes, cryptographic formulas, replay semantics, or the 4x4 wire
 * matrix.  The fast path is a fixed-capacity SPSC ring: one producer and one
 * consumer per lane, no malloc/free after init, and no locks in try_push/pop.
 */
#ifndef DOUBLEPULSE_DP_OVERFLOW_LANE_H
#define DOUBLEPULSE_DP_OVERFLOW_LANE_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_OVERFLOW_CACHELINE 64u
#define DP_OVERFLOW_WM_SCALE 10000u

typedef enum {
    DP_OVERFLOW_NORMAL = 0,
    DP_OVERFLOW_BUFFERING = 1,
    DP_OVERFLOW_THROTTLED = 2,
    DP_OVERFLOW_SHEDDING = 3,
    DP_OVERFLOW_CLOSED = 4
} dp_overflow_state_t;

typedef enum {
    DP_OVERFLOW_PUSH_OK = 0,
    DP_OVERFLOW_PUSH_FULL_ITEMS = 1,
    DP_OVERFLOW_PUSH_FULL_BYTES = 2,
    DP_OVERFLOW_PUSH_ITEM_TOO_LARGE = 3,
    DP_OVERFLOW_PUSH_EXPIRED = 4,
    DP_OVERFLOW_PUSH_CLOSED = 5
} dp_overflow_push_result_t;

/* Exactly one cache line: a descriptor references packet bytes owned by an
 * external aligned buffer pool.  The ring never copies the 338-byte packet. */
typedef struct {
    uint64_t buffer_id;
    uint64_t sequence;
    uint64_t arrival_ns;
    uint64_t deadline_ns; /* zero = no deadline */
    uint32_t offset;
    uint32_t length;
    uint32_t session_shard;
    uint32_t stage;
    uint64_t reserved[2];
} dp_pipeline_desc_t;

_Static_assert(sizeof(dp_pipeline_desc_t) == DP_OVERFLOW_CACHELINE,
               "dp_pipeline_desc_t must remain one 64-byte cache line");

typedef struct {
    _Alignas(DP_OVERFLOW_CACHELINE) _Atomic size_t value;
    unsigned char pad[DP_OVERFLOW_CACHELINE - sizeof(_Atomic size_t)];
} dp_cacheline_atomic_size_t;

typedef struct {
    _Alignas(DP_OVERFLOW_CACHELINE) _Atomic uint64_t value;
    unsigned char pad[DP_OVERFLOW_CACHELINE - sizeof(_Atomic uint64_t)];
} dp_cacheline_atomic_u64_t;

typedef struct {
    _Alignas(DP_OVERFLOW_CACHELINE) _Atomic unsigned value;
    unsigned char pad[DP_OVERFLOW_CACHELINE - sizeof(_Atomic unsigned)];
} dp_cacheline_atomic_uint_t;

typedef struct {
    dp_cacheline_atomic_size_t head;       /* producer-owned */
    dp_cacheline_atomic_size_t tail;       /* consumer-owned */
    dp_cacheline_atomic_u64_t used_bytes;  /* producer + consumer */
    dp_cacheline_atomic_uint_t state;
    dp_cacheline_atomic_uint_t closed;

    dp_pipeline_desc_t *entries;
    size_t capacity;
    size_t mask;
    uint64_t max_bytes;
    uint32_t buffering_wm;
    uint32_t low_wm;
    uint32_t high_wm;
    uint32_t shedding_wm;

    _Atomic uint64_t pushed;
    _Atomic uint64_t popped;
    _Atomic uint64_t dropped;
    _Atomic uint64_t max_items_seen;
    _Atomic uint64_t max_bytes_seen;
} dp_overflow_lane_t;

typedef struct {
    uint64_t pushed;
    uint64_t popped;
    uint64_t dropped;
    uint64_t pending_items;
    uint64_t pending_bytes;
    uint64_t max_items_seen;
    uint64_t max_bytes_seen;
    dp_overflow_state_t state;
} dp_overflow_stats_t;

/* capacity must be a power of two and >= 2. Watermarks are basis points
 * (5000 = 50.00%) and must satisfy buffering < low < high < shedding. */
int dp_overflow_lane_init(dp_overflow_lane_t *lane,
                          size_t capacity,
                          uint64_t max_bytes,
                          uint32_t buffering_wm,
                          uint32_t low_wm,
                          uint32_t high_wm,
                          uint32_t shedding_wm);
void dp_overflow_lane_destroy(dp_overflow_lane_t *lane);
void dp_overflow_lane_close(dp_overflow_lane_t *lane);

/* SPSC contract: exactly one producer calls push and exactly one consumer
 * calls pop on each lane.  Use one lane per worker/session shard. */
dp_overflow_push_result_t dp_overflow_lane_try_push(
    dp_overflow_lane_t *lane,
    const dp_pipeline_desc_t *desc,
    uint64_t now_ns);
/* Two-phase consumer API used by ordered reinject paths.  peek does not
 * advance the consumer tail; consume removes exactly the descriptor returned
 * by the latest successful peek.  This lets a caller retain FIFO/session
 * ordering when the downstream queue is still overloaded. */
int dp_overflow_lane_try_peek(const dp_overflow_lane_t *lane,
                              dp_pipeline_desc_t *out_desc);
int dp_overflow_lane_consume(dp_overflow_lane_t *lane,
                             dp_pipeline_desc_t *out_desc);

/* Convenience pop implemented as peek + consume. */
int dp_overflow_lane_try_pop(dp_overflow_lane_t *lane,
                             dp_pipeline_desc_t *out_desc);

size_t dp_overflow_lane_pending_items(const dp_overflow_lane_t *lane);
uint64_t dp_overflow_lane_pending_bytes(const dp_overflow_lane_t *lane);
dp_overflow_state_t dp_overflow_lane_state(const dp_overflow_lane_t *lane);
void dp_overflow_lane_stats(const dp_overflow_lane_t *lane,
                            dp_overflow_stats_t *out_stats);

/* Control-plane hint only: the hot path never sleeps.  A scheduler may use
 * this to reduce ingress credits or spin-then-park outside the ring. */
uint64_t dp_overflow_lane_backoff_hint_ns(const dp_overflow_lane_t *lane,
                                          uint64_t max_backoff_ns);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_OVERFLOW_LANE_H */
