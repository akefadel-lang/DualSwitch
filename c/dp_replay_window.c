#include "dp_replay_window.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t replay_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void atomic_max_u64(_Atomic uint64_t *target, uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    while (current < value &&
           !atomic_compare_exchange_weak_explicit(
               target, &current, value, memory_order_relaxed,
               memory_order_relaxed)) {}
}

static int replay_metrics_enabled(const dp_replay_window_t *window) {
    return window && atomic_load_explicit(
        &window->metrics_enabled, memory_order_relaxed) != 0u;
}

static void record_slow_commit_metrics(dp_replay_window_t *window, int rc,
                                       uint64_t start_ns) {
    const uint64_t end_ns = replay_now_ns();
    const uint64_t elapsed = end_ns >= start_ns ? end_ns - start_ns : 0u;
    atomic_fetch_add_explicit(&window->metrics_slow_batch_commits, 1u,
                              memory_order_relaxed);
    if (rc > 0)
        atomic_fetch_add_explicit(&window->metrics_replay_lanes, 1u,
                                  memory_order_relaxed);
    else if (rc < 0)
        atomic_fetch_add_explicit(&window->metrics_error_lanes, 1u,
                                  memory_order_relaxed);
    atomic_fetch_add_explicit(&window->metrics_total_commit_ns, elapsed,
                              memory_order_relaxed);
    atomic_max_u64(&window->metrics_max_commit_ns, elapsed);
}

typedef enum {
    DP_REPLAY_BATCH_METRIC_CONSECUTIVE = 0,
    DP_REPLAY_BATCH_METRIC_FORWARD = 1,
    DP_REPLAY_BATCH_METRIC_HYBRID = 2,
    DP_REPLAY_BATCH_METRIC_SLOW = 3
} dp_replay_batch_metric_path_t;

static void record_batch_metrics(dp_replay_window_t *window,
                                 dp_replay_batch_metric_path_t path,
                                 uint64_t replay_lanes,
                                 uint64_t error_lanes,
                                 uint64_t start_ns) {
    const uint64_t end_ns = replay_now_ns();
    const uint64_t elapsed = end_ns >= start_ns ? end_ns - start_ns : 0u;
    if (path == DP_REPLAY_BATCH_METRIC_CONSECUTIVE ||
        path == DP_REPLAY_BATCH_METRIC_FORWARD) {
        atomic_fetch_add_explicit(&window->metrics_fast_batch_commits, 1u,
                                  memory_order_relaxed);
        if (path == DP_REPLAY_BATCH_METRIC_CONSECUTIVE) {
            atomic_fetch_add_explicit(
                &window->metrics_fast_consecutive_batch_commits, 1u,
                memory_order_relaxed);
        } else {
            atomic_fetch_add_explicit(
                &window->metrics_fast_forward_batch_commits, 1u,
                memory_order_relaxed);
        }
    } else if (path == DP_REPLAY_BATCH_METRIC_HYBRID) {
        atomic_fetch_add_explicit(&window->metrics_hybrid_batch_commits, 1u,
                                  memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(&window->metrics_slow_batch_commits, 1u,
                                  memory_order_relaxed);
    }
    if (replay_lanes != 0u) {
        atomic_fetch_add_explicit(&window->metrics_replay_lanes,
                                  replay_lanes, memory_order_relaxed);
    }
    if (error_lanes != 0u) {
        atomic_fetch_add_explicit(&window->metrics_error_lanes,
                                  error_lanes, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&window->metrics_total_commit_ns, elapsed,
                              memory_order_relaxed);
    atomic_max_u64(&window->metrics_max_commit_ns, elapsed);
}

int dp_replay_window_init(dp_replay_window_t *window, size_t window_size) {
    if (!window || window_size < 64u ||
        (window_size & (window_size - 1u)) != 0u) {
        return -1;
    }
    memset(window, 0, sizeof(*window));
    window->slots = (uint64_t *)calloc(window_size, sizeof(uint64_t));
    if (!window->slots) return -1;
    if (pthread_mutex_init(&window->lock, NULL) != 0) {
        free(window->slots);
        memset(window, 0, sizeof(*window));
        return -1;
    }
    window->size = window_size;
    window->mask = window_size - 1u;
    atomic_init(&window->metrics_enabled, 0u);
    atomic_init(&window->metrics_fast_batch_commits, 0u);
    atomic_init(&window->metrics_fast_consecutive_batch_commits, 0u);
    atomic_init(&window->metrics_fast_forward_batch_commits, 0u);
    atomic_init(&window->metrics_hybrid_batch_commits, 0u);
    atomic_init(&window->metrics_slow_batch_commits, 0u);
    atomic_init(&window->metrics_replay_lanes, 0u);
    atomic_init(&window->metrics_error_lanes, 0u);
    atomic_init(&window->metrics_total_commit_ns, 0u);
    atomic_init(&window->metrics_max_commit_ns, 0u);
    window->initialized = 1;
    return 0;
}

void dp_replay_window_free(dp_replay_window_t *window) {
    if (!window) return;
    if (window->initialized) pthread_mutex_destroy(&window->lock);
    free(window->slots);
    memset(window, 0, sizeof(*window));
}

static int commit_unlocked(dp_replay_window_t *window, uint64_t sequence) {
    size_t slot;
    if (!window || !window->initialized || !window->slots || sequence == 0u)
        return -1;

    if (window->highest != 0u && sequence <= window->highest &&
        window->highest - sequence >= (uint64_t)window->size) {
        return 1; /* authenticated but outside the accepted reorder window */
    }

    slot = (size_t)(sequence & (uint64_t)window->mask);
    if (window->slots[slot] == sequence) return 1;
    window->slots[slot] = sequence;
    if (sequence > window->highest) window->highest = sequence;
    return 0;
}

int dp_replay_window_commit(dp_replay_window_t *window, uint64_t sequence) {
    int rc;
    int metrics_enabled;
    uint64_t metrics_start_ns;
    if (!window || !window->initialized) return -1;
    metrics_enabled = replay_metrics_enabled(window);
    metrics_start_ns = metrics_enabled ? replay_now_ns() : 0u;
    if (pthread_mutex_lock(&window->lock) != 0) {
        if (metrics_enabled)
            record_slow_commit_metrics(window, -1, metrics_start_ns);
        return -1;
    }
    rc = commit_unlocked(window, sequence);
    pthread_mutex_unlock(&window->lock);
    if (metrics_enabled)
        record_slow_commit_metrics(window, rc, metrics_start_ns);
    return rc;
}

int dp_replay_window_commit_owned(dp_replay_window_t *window, uint64_t sequence) {
    const int metrics_enabled = replay_metrics_enabled(window);
    const uint64_t metrics_start_ns = metrics_enabled ? replay_now_ns() : 0u;
    const int rc = commit_unlocked(window, sequence);
    if (metrics_enabled)
        record_slow_commit_metrics(window, rc, metrics_start_ns);
    return rc;
}


static __attribute__((noinline)) int commit_batch_exact_or_forward_owned(
    dp_replay_window_t *window,
    const uint64_t *sequences,
    size_t count,
    uint64_t active_mask,
    uint64_t *accepted_mask,
    uint64_t *replay_mask,
    uint64_t *error_mask,
    int metrics_enabled,
    uint64_t metrics_start_ns) {
    uint64_t accepted = 0u, replay = 0u, error = 0u;
    size_t direct_forward_lanes = 0u;
    const uint64_t valid_bits = count == 64u
        ? UINT64_MAX : ((UINT64_C(1) << count) - 1u);

    /* Partial authenticated masks remain on the compact exact reference path.
     * Round 42 measured no benefit from extra forward classification there. */
    if (active_mask != valid_bits) {
        for (size_t i = 0u; i < count; ++i) {
            const uint64_t bit = UINT64_C(1) << i;
            int rc;
            if ((active_mask & bit) == 0u) continue;
            rc = commit_unlocked(window, sequences[i]);
            if (rc == 0) accepted |= bit;
            else if (rc > 0) replay |= bit;
            else error |= bit;
        }
        *accepted_mask = accepted;
        *replay_mask = replay;
        *error_mask = error;
        if (metrics_enabled) {
            record_batch_metrics(
                window, DP_REPLAY_BATCH_METRIC_SLOW,
                (uint64_t)__builtin_popcountll(replay),
                (uint64_t)__builtin_popcountll(error),
                metrics_start_ns);
        }
        return 0;
    }

    /* Round 42 hardened exact lane-forward path for fully authenticated
     * batches. A non-zero value greater than current highest cannot be replay,
     * duplicate or stale. Every exceptional lane still uses the original exact
     * helper in lane order. */
    for (size_t i = 0u; i < count; ++i) {
        const uint64_t bit = UINT64_C(1) << i;
        const uint64_t sequence = sequences[i];
        int rc;
        if (sequence != 0u && sequence > window->highest) {
            window->slots[(size_t)(sequence & (uint64_t)window->mask)] =
                sequence;
            window->highest = sequence;
            accepted |= bit;
            ++direct_forward_lanes;
            continue;
        }
        rc = commit_unlocked(window, sequence);
        if (rc == 0) accepted |= bit;
        else if (rc > 0) replay |= bit;
        else error |= bit;
    }
    *accepted_mask = accepted;
    *replay_mask = replay;
    *error_mask = error;

    if (metrics_enabled) {
        const dp_replay_batch_metric_path_t path =
            direct_forward_lanes == count
                ? DP_REPLAY_BATCH_METRIC_FORWARD
                : (direct_forward_lanes != 0u
                    ? DP_REPLAY_BATCH_METRIC_HYBRID
                    : DP_REPLAY_BATCH_METRIC_SLOW);
        record_batch_metrics(
            window, path,
            (uint64_t)__builtin_popcountll(replay),
            (uint64_t)__builtin_popcountll(error),
            metrics_start_ns);
    }
    return 0;
}

int dp_replay_window_commit_batch_owned(
    dp_replay_window_t *window,
    const uint64_t *sequences,
    size_t count,
    uint64_t active_mask,
    uint64_t *accepted_mask,
    uint64_t *replay_mask,
    uint64_t *error_mask) {
    uint64_t valid_bits;
    const int metrics_enabled = replay_metrics_enabled(window);
    const uint64_t metrics_start_ns = metrics_enabled ? replay_now_ns() : 0u;

    if (accepted_mask) *accepted_mask = 0u;
    if (replay_mask) *replay_mask = 0u;
    if (error_mask) *error_mask = 0u;
    if (!window || !window->initialized || !window->slots || !sequences ||
        !accepted_mask || !replay_mask || !error_mask || count == 0u ||
        count > 64u) {
        return -1;
    }

    valid_bits = count == 64u ? UINT64_MAX : ((UINT64_C(1) << count) - 1u);
    active_mask &= valid_bits;
    if (active_mask == 0u) return 0;

    /* Original minimum-overhead production path remains isolated from all
     * Round 42 classification state. */
    if (active_mask == valid_bits && count <= window->size &&
        sequences[0] != 0u && sequences[0] > window->highest &&
        sequences[count - 1u] >= sequences[0] &&
        sequences[count - 1u] - sequences[0] == (uint64_t)(count - 1u)) {
        int consecutive = 1;
        for (size_t i = 1u; i < count; ++i) {
            if (sequences[i] != sequences[0] + (uint64_t)i) {
                consecutive = 0;
                break;
            }
        }
        if (consecutive) {
            for (size_t i = 0u; i < count; ++i) {
                window->slots[(size_t)(sequences[i] &
                                       (uint64_t)window->mask)] = sequences[i];
            }
            window->highest = sequences[count - 1u];
            *accepted_mask = valid_bits;
            if (metrics_enabled) {
                record_batch_metrics(
                    window, DP_REPLAY_BATCH_METRIC_CONSECUTIVE,
                    0u, 0u, metrics_start_ns);
            }
            return 0;
        }
    }

    return commit_batch_exact_or_forward_owned(
        window, sequences, count, active_mask,
        accepted_mask, replay_mask, error_mask,
        metrics_enabled, metrics_start_ns);
}

void dp_replay_window_set_metrics_enabled(dp_replay_window_t *window,
                                          int enabled) {
    if (!window) return;
    atomic_store_explicit(&window->metrics_enabled, enabled ? 1u : 0u,
                          memory_order_release);
}

void dp_replay_window_reset_metrics(dp_replay_window_t *window) {
    if (!window) return;
    atomic_store_explicit(&window->metrics_fast_batch_commits, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(
        &window->metrics_fast_consecutive_batch_commits, 0u,
        memory_order_relaxed);
    atomic_store_explicit(&window->metrics_fast_forward_batch_commits, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(&window->metrics_hybrid_batch_commits, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(&window->metrics_slow_batch_commits, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(&window->metrics_replay_lanes, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(&window->metrics_error_lanes, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(&window->metrics_total_commit_ns, 0u,
                          memory_order_relaxed);
    atomic_store_explicit(&window->metrics_max_commit_ns, 0u,
                          memory_order_relaxed);
}

int dp_replay_window_get_metrics(const dp_replay_window_t *window,
                                 dp_replay_window_metrics_t *out_metrics) {
    if (!window || !out_metrics || !window->initialized) return -1;
    out_metrics->fast_batch_commits = atomic_load_explicit(
        &window->metrics_fast_batch_commits, memory_order_relaxed);
    out_metrics->fast_consecutive_batch_commits = atomic_load_explicit(
        &window->metrics_fast_consecutive_batch_commits,
        memory_order_relaxed);
    out_metrics->fast_forward_batch_commits = atomic_load_explicit(
        &window->metrics_fast_forward_batch_commits,
        memory_order_relaxed);
    out_metrics->hybrid_batch_commits = atomic_load_explicit(
        &window->metrics_hybrid_batch_commits, memory_order_relaxed);
    out_metrics->slow_batch_commits = atomic_load_explicit(
        &window->metrics_slow_batch_commits, memory_order_relaxed);
    out_metrics->replay_lanes = atomic_load_explicit(
        &window->metrics_replay_lanes, memory_order_relaxed);
    out_metrics->error_lanes = atomic_load_explicit(
        &window->metrics_error_lanes, memory_order_relaxed);
    out_metrics->total_commit_ns = atomic_load_explicit(
        &window->metrics_total_commit_ns, memory_order_relaxed);
    out_metrics->max_commit_ns = atomic_load_explicit(
        &window->metrics_max_commit_ns, memory_order_relaxed);
    return 0;
}
