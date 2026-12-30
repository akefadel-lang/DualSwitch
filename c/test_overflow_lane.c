#define _POSIX_C_SOURCE 200809L
#include "dp_overflow_lane.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); return 0; \
} } while (0)

static dp_pipeline_desc_t desc(uint64_t seq, uint32_t len) {
    dp_pipeline_desc_t d;
    memset(&d, 0, sizeof(d));
    d.buffer_id = seq / 1024u;
    d.sequence = seq;
    d.length = len;
    d.session_shard = 7u;
    d.stage = 2u;
    return d;
}

static int test_capacity_and_bytes(void) {
    dp_overflow_lane_t lane;
    CHECK(dp_overflow_lane_init(&lane, 4u, 700u, 5000u, 5500u, 8000u, 9500u) == 0);
    dp_pipeline_desc_t d = desc(1u, 338u);
    CHECK(dp_overflow_lane_try_push(&lane, &d, 1u) == DP_OVERFLOW_PUSH_OK);
    d.sequence = 2u;
    CHECK(dp_overflow_lane_try_push(&lane, &d, 1u) == DP_OVERFLOW_PUSH_OK);
    d.sequence = 3u;
    CHECK(dp_overflow_lane_try_push(&lane, &d, 1u) == DP_OVERFLOW_PUSH_FULL_BYTES);
    CHECK(dp_overflow_lane_pending_items(&lane) == 2u);
    CHECK(dp_overflow_lane_pending_bytes(&lane) == 676u);
    dp_pipeline_desc_t out;
    CHECK(dp_overflow_lane_try_pop(&lane, &out) && out.sequence == 1u);
    CHECK(dp_overflow_lane_try_pop(&lane, &out) && out.sequence == 2u);
    CHECK(!dp_overflow_lane_try_pop(&lane, &out));
    dp_overflow_lane_destroy(&lane);
    return 1;
}

static int test_fifo_and_hysteresis(void) {
    dp_overflow_lane_t lane;
    CHECK(dp_overflow_lane_init(&lane, 8u, 8u * 338u, 5000u, 5500u, 7500u, 9000u) == 0);
    for (uint64_t i = 0; i < 7u; ++i) {
        dp_pipeline_desc_t d = desc(i, 338u);
        CHECK(dp_overflow_lane_try_push(&lane, &d, 1u) == DP_OVERFLOW_PUSH_OK);
    }
    CHECK(dp_overflow_lane_state(&lane) == DP_OVERFLOW_THROTTLED);
    dp_pipeline_desc_t out;
    for (uint64_t i = 0; i < 3u; ++i) {
        CHECK(dp_overflow_lane_try_pop(&lane, &out));
        CHECK(out.sequence == i);
    }
    CHECK(dp_overflow_lane_state(&lane) == DP_OVERFLOW_NORMAL ||
          dp_overflow_lane_state(&lane) == DP_OVERFLOW_BUFFERING);
    for (uint64_t i = 3u; i < 7u; ++i) {
        CHECK(dp_overflow_lane_try_pop(&lane, &out));
        CHECK(out.sequence == i);
    }
    dp_overflow_lane_destroy(&lane);
    return 1;
}

static int test_expiry_and_close(void) {
    dp_overflow_lane_t lane;
    CHECK(dp_overflow_lane_init(&lane, 4u, 4096u, 5000u, 5500u, 8000u, 9500u) == 0);
    dp_pipeline_desc_t d = desc(1u, 338u);
    d.deadline_ns = 10u;
    CHECK(dp_overflow_lane_try_push(&lane, &d, 10u) == DP_OVERFLOW_PUSH_EXPIRED);
    dp_overflow_lane_close(&lane);
    d.deadline_ns = 0u;
    CHECK(dp_overflow_lane_try_push(&lane, &d, 10u) == DP_OVERFLOW_PUSH_CLOSED);
    dp_overflow_lane_destroy(&lane);
    return 1;
}

typedef struct {
    dp_overflow_lane_t *lane;
    uint64_t count;
    _Atomic int failed;
} race_ctx_t;

static void *producer(void *arg) {
    race_ctx_t *ctx = (race_ctx_t *)arg;
    for (uint64_t i = 0; i < ctx->count; ++i) {
        dp_pipeline_desc_t d = desc(i, 338u);
        while (dp_overflow_lane_try_push(ctx->lane, &d, 0u) != DP_OVERFLOW_PUSH_OK) {
            sched_yield();
        }
    }
    return NULL;
}

static void *consumer(void *arg) {
    race_ctx_t *ctx = (race_ctx_t *)arg;
    uint64_t expected = 0u;
    while (expected < ctx->count) {
        dp_pipeline_desc_t d;
        if (!dp_overflow_lane_try_pop(ctx->lane, &d)) {
            sched_yield();
            continue;
        }
        if (d.sequence != expected || d.length != 338u) {
            atomic_store(&ctx->failed, 1);
            return NULL;
        }
        ++expected;
    }
    return NULL;
}

static int test_spsc_concurrency(void) {
    dp_overflow_lane_t lane;
    CHECK(dp_overflow_lane_init(&lane, 1024u, 1024u * 338u,
                                5000u, 5500u, 8000u, 9500u) == 0);
    race_ctx_t ctx = { .lane = &lane, .count = 500000u };
    atomic_init(&ctx.failed, 0);
    pthread_t p, c;
    CHECK(pthread_create(&p, NULL, producer, &ctx) == 0);
    CHECK(pthread_create(&c, NULL, consumer, &ctx) == 0);
    CHECK(pthread_join(p, NULL) == 0);
    CHECK(pthread_join(c, NULL) == 0);
    CHECK(!atomic_load(&ctx.failed));
    dp_overflow_stats_t stats;
    dp_overflow_lane_stats(&lane, &stats);
    CHECK(stats.pushed == ctx.count);
    CHECK(stats.popped == ctx.count);
    CHECK(stats.pending_items == 0u);
    dp_overflow_lane_destroy(&lane);
    return 1;
}

int main(void) {
    int ok = 1;
    ok &= test_capacity_and_bytes();
    ok &= test_fifo_and_hysteresis();
    ok &= test_expiry_and_close();
    ok &= test_spsc_concurrency();
    if (!ok) return 1;
    puts("overflow lane: ALL TESTS PASSED");
    return 0;
}
