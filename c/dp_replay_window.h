/* Bounded exact replay window for monotonically increasing 64-bit sequences.
 *
 * The window stores the exact sequence value in a power-of-two ring slot.
 * It therefore has no Bloom-filter false positives and no hash-table growth.
 * A sequence older than window_size behind the highest authenticated sequence
 * is rejected as stale/replay. Out-of-order delivery inside the window is
 * accepted exactly once.
 */
#ifndef DOUBLEPULSE_DP_REPLAY_WINDOW_H
#define DOUBLEPULSE_DP_REPLAY_WINDOW_H

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_REPLAY_WINDOW_DEFAULT_SIZE 4096u

typedef struct {
    /* Total pure fast batches (consecutive + forward). */
    uint64_t fast_batch_commits;
    uint64_t fast_consecutive_batch_commits;
    uint64_t fast_forward_batch_commits;
    /* Batch combined direct-forward and exact lane decisions. */
    uint64_t hybrid_batch_commits;
    uint64_t slow_batch_commits;
    uint64_t replay_lanes;
    uint64_t error_lanes;
    uint64_t total_commit_ns;
    uint64_t max_commit_ns;
} dp_replay_window_metrics_t;

typedef struct {
    uint64_t *slots;
    size_t size;
    size_t mask;
    uint64_t highest;
    pthread_mutex_t lock;
    _Atomic unsigned metrics_enabled;
    _Atomic uint64_t metrics_fast_batch_commits;
    _Atomic uint64_t metrics_fast_consecutive_batch_commits;
    _Atomic uint64_t metrics_fast_forward_batch_commits;
    _Atomic uint64_t metrics_hybrid_batch_commits;
    _Atomic uint64_t metrics_slow_batch_commits;
    _Atomic uint64_t metrics_replay_lanes;
    _Atomic uint64_t metrics_error_lanes;
    _Atomic uint64_t metrics_total_commit_ns;
    _Atomic uint64_t metrics_max_commit_ns;
    int initialized;
} dp_replay_window_t;

/* window_size must be a power of two and at least 64. */
int dp_replay_window_init(dp_replay_window_t *window, size_t window_size);
void dp_replay_window_free(dp_replay_window_t *window);

/* Thread-safe commit. Returns 0 for first authenticated use, 1 for replay or
 * stale sequence, and -1 for invalid state/arguments. */
int dp_replay_window_commit(dp_replay_window_t *window, uint64_t sequence);

/* Lock-free owner fast path. The caller must guarantee that only one worker
 * accesses this window. Return values match dp_replay_window_commit(). */
int dp_replay_window_commit_owned(dp_replay_window_t *window, uint64_t sequence);

/* Lock-free batch owner commit for up to 64 authenticated sequence values.
 * active_mask selects lanes in sequences[0..count). accepted/replay/error masks
 * are always initialized by the function.
 *
 * The original fully-active consecutive fast path remains. For every other
 * fully authenticated batch, Round 42 applies an exact lane-forward rule: a
 * non-zero sequence greater than the current high-water mark is provably new
 * and can be committed directly. Old, reordered, duplicate, stale or invalid
 * lanes still use the generic exact decision in their original lane order.
 * A single exceptional lane therefore no longer forces unrelated forward lanes
 * through the slow checks, while masks and final ring state remain identical to
 * the per-lane reference semantics. Partial active masks remain on the compact
 * exact reference path. The caller must guarantee single-worker ownership. */
int dp_replay_window_commit_batch_owned(
    dp_replay_window_t *window,
    const uint64_t *sequences,
    size_t count,
    uint64_t active_mask,
    uint64_t *accepted_mask,
    uint64_t *replay_mask,
    uint64_t *error_mask);

/* Optional replay-jitter instrumentation. Individual commits are counted in
 * slow_batch_commits as one-lane commits, so replay/error telemetry is backend
 * independent. Disabled by default: the normal hot path performs no clock
 * reads and only one predictable metrics branch. */
void dp_replay_window_set_metrics_enabled(dp_replay_window_t *window,
                                          int enabled);
void dp_replay_window_reset_metrics(dp_replay_window_t *window);
int dp_replay_window_get_metrics(const dp_replay_window_t *window,
                                 dp_replay_window_metrics_t *out_metrics);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_REPLAY_WINDOW_H */
