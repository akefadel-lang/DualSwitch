#define _POSIX_C_SOURCE 200112L
#include "dp_overflow_lane.h"

#include <stdlib.h>
#include <string.h>

static int is_power_of_two(size_t x) {
    return x >= 2u && (x & (x - 1u)) == 0u;
}

static uint64_t atomic_max_u64(_Atomic uint64_t *target, uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    while (current < value &&
           !atomic_compare_exchange_weak_explicit(target, &current, value,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed)) {
    }
    return current;
}

static uint32_t fill_basis_points(const dp_overflow_lane_t *lane,
                                  size_t items,
                                  uint64_t bytes) {
    uint64_t item_bp = (uint64_t)items * DP_OVERFLOW_WM_SCALE / lane->capacity;
    uint64_t byte_bp = bytes * DP_OVERFLOW_WM_SCALE / lane->max_bytes;
    uint64_t fill = item_bp > byte_bp ? item_bp : byte_bp;
    return fill > DP_OVERFLOW_WM_SCALE ? DP_OVERFLOW_WM_SCALE : (uint32_t)fill;
}

static void refresh_state(dp_overflow_lane_t *lane,
                          size_t items,
                          uint64_t bytes) {
    if (atomic_load_explicit(&lane->closed.value, memory_order_relaxed)) {
        atomic_store_explicit(&lane->state.value, DP_OVERFLOW_CLOSED,
                              memory_order_relaxed);
        return;
    }
    const uint32_t fill = fill_basis_points(lane, items, bytes);
    const dp_overflow_state_t old = (dp_overflow_state_t)
        atomic_load_explicit(&lane->state.value, memory_order_relaxed);
    dp_overflow_state_t next;

    if ((old == DP_OVERFLOW_THROTTLED || old == DP_OVERFLOW_SHEDDING) &&
        fill > lane->low_wm) {
        next = fill >= lane->shedding_wm ? DP_OVERFLOW_SHEDDING
                                        : DP_OVERFLOW_THROTTLED;
    } else if (fill >= lane->shedding_wm) {
        next = DP_OVERFLOW_SHEDDING;
    } else if (fill >= lane->high_wm) {
        next = DP_OVERFLOW_THROTTLED;
    } else if (fill >= lane->buffering_wm) {
        next = DP_OVERFLOW_BUFFERING;
    } else {
        next = DP_OVERFLOW_NORMAL;
    }
    atomic_store_explicit(&lane->state.value, (unsigned)next,
                          memory_order_relaxed);
}

int dp_overflow_lane_init(dp_overflow_lane_t *lane,
                          size_t capacity,
                          uint64_t max_bytes,
                          uint32_t buffering_wm,
                          uint32_t low_wm,
                          uint32_t high_wm,
                          uint32_t shedding_wm) {
    if (lane == NULL || !is_power_of_two(capacity) || max_bytes == 0u ||
        buffering_wm == 0u ||
        !(buffering_wm < low_wm && low_wm < high_wm &&
          high_wm < shedding_wm && shedding_wm <= DP_OVERFLOW_WM_SCALE)) {
        return -1;
    }
    memset(lane, 0, sizeof(*lane));
    void *mem = NULL;
    if (posix_memalign(&mem, DP_OVERFLOW_CACHELINE,
                       capacity * sizeof(dp_pipeline_desc_t)) != 0) {
        return -1;
    }
    memset(mem, 0, capacity * sizeof(dp_pipeline_desc_t));
    lane->entries = (dp_pipeline_desc_t *)mem;
    lane->capacity = capacity;
    lane->mask = capacity - 1u;
    lane->max_bytes = max_bytes;
    lane->buffering_wm = buffering_wm;
    lane->low_wm = low_wm;
    lane->high_wm = high_wm;
    lane->shedding_wm = shedding_wm;
    atomic_init(&lane->head.value, 0u);
    atomic_init(&lane->tail.value, 0u);
    atomic_init(&lane->used_bytes.value, 0u);
    atomic_init(&lane->state.value, DP_OVERFLOW_NORMAL);
    atomic_init(&lane->closed.value, 0u);
    atomic_init(&lane->pushed, 0u);
    atomic_init(&lane->popped, 0u);
    atomic_init(&lane->dropped, 0u);
    atomic_init(&lane->max_items_seen, 0u);
    atomic_init(&lane->max_bytes_seen, 0u);
    return 0;
}

void dp_overflow_lane_destroy(dp_overflow_lane_t *lane) {
    if (lane == NULL) return;
    free(lane->entries);
    lane->entries = NULL;
    lane->capacity = 0u;
    lane->mask = 0u;
}

void dp_overflow_lane_close(dp_overflow_lane_t *lane) {
    if (lane == NULL) return;
    atomic_store_explicit(&lane->closed.value, 1u, memory_order_release);
    atomic_store_explicit(&lane->state.value, DP_OVERFLOW_CLOSED,
                          memory_order_relaxed);
}

dp_overflow_push_result_t dp_overflow_lane_try_push(
    dp_overflow_lane_t *lane,
    const dp_pipeline_desc_t *desc,
    uint64_t now_ns) {
    if (lane == NULL || desc == NULL || lane->entries == NULL) {
        return DP_OVERFLOW_PUSH_CLOSED;
    }
    if (atomic_load_explicit(&lane->closed.value, memory_order_acquire)) {
        atomic_fetch_add_explicit(&lane->dropped, 1u, memory_order_relaxed);
        return DP_OVERFLOW_PUSH_CLOSED;
    }
    if (desc->length == 0u || desc->length > lane->max_bytes) {
        atomic_fetch_add_explicit(&lane->dropped, 1u, memory_order_relaxed);
        return DP_OVERFLOW_PUSH_ITEM_TOO_LARGE;
    }
    if (desc->deadline_ns != 0u && now_ns >= desc->deadline_ns) {
        atomic_fetch_add_explicit(&lane->dropped, 1u, memory_order_relaxed);
        return DP_OVERFLOW_PUSH_EXPIRED;
    }

    const size_t head = atomic_load_explicit(&lane->head.value,
                                             memory_order_relaxed);
    const size_t tail = atomic_load_explicit(&lane->tail.value,
                                             memory_order_acquire);
    const size_t items = head - tail;
    if (items >= lane->capacity) {
        atomic_fetch_add_explicit(&lane->dropped, 1u, memory_order_relaxed);
        refresh_state(lane, items, atomic_load_explicit(&lane->used_bytes.value,
                                                       memory_order_relaxed));
        return DP_OVERFLOW_PUSH_FULL_ITEMS;
    }
    const uint64_t bytes = atomic_load_explicit(&lane->used_bytes.value,
                                                memory_order_acquire);
    if (bytes + desc->length > lane->max_bytes) {
        atomic_fetch_add_explicit(&lane->dropped, 1u, memory_order_relaxed);
        refresh_state(lane, items, bytes);
        return DP_OVERFLOW_PUSH_FULL_BYTES;
    }

    lane->entries[head & lane->mask] = *desc;
    atomic_fetch_add_explicit(&lane->used_bytes.value, desc->length,
                              memory_order_release);
    atomic_store_explicit(&lane->head.value, head + 1u, memory_order_release);
    atomic_fetch_add_explicit(&lane->pushed, 1u, memory_order_relaxed);
    atomic_max_u64(&lane->max_items_seen, (uint64_t)(items + 1u));
    atomic_max_u64(&lane->max_bytes_seen, bytes + desc->length);
    refresh_state(lane, items + 1u, bytes + desc->length);
    return DP_OVERFLOW_PUSH_OK;
}

int dp_overflow_lane_try_peek(const dp_overflow_lane_t *lane,
                              dp_pipeline_desc_t *out_desc) {
    if (lane == NULL || out_desc == NULL || lane->entries == NULL) return 0;
    const size_t tail = atomic_load_explicit(&lane->tail.value,
                                             memory_order_relaxed);
    const size_t head = atomic_load_explicit(&lane->head.value,
                                             memory_order_acquire);
    if (tail == head) return 0;
    *out_desc = lane->entries[tail & lane->mask];
    return 1;
}

int dp_overflow_lane_consume(dp_overflow_lane_t *lane,
                             dp_pipeline_desc_t *out_desc) {
    if (lane == NULL || lane->entries == NULL) return 0;
    const size_t tail = atomic_load_explicit(&lane->tail.value,
                                             memory_order_relaxed);
    const size_t head = atomic_load_explicit(&lane->head.value,
                                             memory_order_acquire);
    if (tail == head) return 0;

    const dp_pipeline_desc_t desc = lane->entries[tail & lane->mask];
    if (out_desc != NULL) *out_desc = desc;
    atomic_store_explicit(&lane->tail.value, tail + 1u, memory_order_release);
    const uint64_t previous = atomic_fetch_sub_explicit(&lane->used_bytes.value,
                                                        desc.length,
                                                        memory_order_acq_rel);
    atomic_fetch_add_explicit(&lane->popped, 1u, memory_order_relaxed);
    refresh_state(lane, head - (tail + 1u), previous - desc.length);
    return 1;
}

int dp_overflow_lane_try_pop(dp_overflow_lane_t *lane,
                             dp_pipeline_desc_t *out_desc) {
    if (!dp_overflow_lane_try_peek(lane, out_desc)) return 0;
    return dp_overflow_lane_consume(lane, NULL);
}

size_t dp_overflow_lane_pending_items(const dp_overflow_lane_t *lane) {
    if (lane == NULL) return 0u;
    const size_t head = atomic_load_explicit(&lane->head.value,
                                             memory_order_acquire);
    const size_t tail = atomic_load_explicit(&lane->tail.value,
                                             memory_order_acquire);
    return head - tail;
}

uint64_t dp_overflow_lane_pending_bytes(const dp_overflow_lane_t *lane) {
    return lane == NULL ? 0u :
        atomic_load_explicit(&lane->used_bytes.value, memory_order_acquire);
}

dp_overflow_state_t dp_overflow_lane_state(const dp_overflow_lane_t *lane) {
    return lane == NULL ? DP_OVERFLOW_CLOSED : (dp_overflow_state_t)
        atomic_load_explicit(&lane->state.value, memory_order_relaxed);
}

void dp_overflow_lane_stats(const dp_overflow_lane_t *lane,
                            dp_overflow_stats_t *out_stats) {
    if (lane == NULL || out_stats == NULL) return;
    out_stats->pushed = atomic_load_explicit(&lane->pushed, memory_order_relaxed);
    out_stats->popped = atomic_load_explicit(&lane->popped, memory_order_relaxed);
    out_stats->dropped = atomic_load_explicit(&lane->dropped, memory_order_relaxed);
    out_stats->pending_items = dp_overflow_lane_pending_items(lane);
    out_stats->pending_bytes = dp_overflow_lane_pending_bytes(lane);
    out_stats->max_items_seen = atomic_load_explicit(&lane->max_items_seen,
                                                     memory_order_relaxed);
    out_stats->max_bytes_seen = atomic_load_explicit(&lane->max_bytes_seen,
                                                     memory_order_relaxed);
    out_stats->state = dp_overflow_lane_state(lane);
}

uint64_t dp_overflow_lane_backoff_hint_ns(const dp_overflow_lane_t *lane,
                                          uint64_t max_backoff_ns) {
    if (lane == NULL || max_backoff_ns == 0u) return 0u;
    const dp_overflow_state_t state = dp_overflow_lane_state(lane);
    if (state == DP_OVERFLOW_NORMAL || state == DP_OVERFLOW_BUFFERING) return 0u;
    const size_t items = dp_overflow_lane_pending_items(lane);
    const uint64_t bytes = dp_overflow_lane_pending_bytes(lane);
    const uint32_t fill = fill_basis_points(lane, items, bytes);
    if (fill <= lane->low_wm) return 0u;
    const uint32_t span = DP_OVERFLOW_WM_SCALE - lane->low_wm;
    const uint32_t over = fill - lane->low_wm;
    return (max_backoff_ns * over) / span;
}
