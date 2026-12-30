#define _GNU_SOURCE
#include "dp_worker_runtime.h"

#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    dp_b240_packed_batch32_t *batches;
    _Atomic unsigned delivered;
} source_state_t;

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x4001020304050607);
    cfg->receiver_id = UINT64_C(0x4011121314151617);
    cfg->session_id = UINT64_C(0x4021222324252627);
    cfg->aad_flags = 0x4002u;
    cfg->nonce_prefix[0] = 0x40u;
    cfg->nonce_prefix[1] = 0x51u;
    cfg->nonce_prefix[2] = 0x62u;
    cfg->nonce_prefix[3] = 0x73u;
    for (size_t i = 0; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int build_batches(const dp_b240_session_config_t *cfg,
                         dp_b240_packed_batch32_t batches[2]) {
    dp_b240_builder_t builder;
    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint64_t seq[DP_B240_BATCH_WIDTH], ts[DP_B240_BATCH_WIDTH];
    if (dp_b240_builder_init(&builder, cfg) != 0) return -1;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 17u + i * 5u + 3u);
        payload_ptrs[lane] = payload[lane];
    }
    for (size_t batch = 0; batch < 2u; ++batch) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
            seq[lane] = batch * DP_B240_BATCH_WIDTH + lane + 1u;
            ts[lane] = UINT64_C(1700000000000) + seq[lane];
            packet_ptrs[lane] = batches[batch].wire[lane];
        }
        if (dp_b240_builder_build_batch32(
                &builder, seq, ts, payload_ptrs, packet_ptrs) != 0) {
            dp_b240_builder_free(&builder);
            return -1;
        }
    }
    dp_b240_builder_free(&builder);
    return 0;
}

static dp_worker_source_result_t source_callback(
    void *user, size_t worker_index, size_t *out_session_index,
    const dp_b240_packed_batch32_t **out_batches, size_t *out_batch_count,
    void **out_job_user) {
    source_state_t *state = user;
    (void)worker_index;
    (void)out_job_user;
    unsigned expected = 0u;
    if (atomic_compare_exchange_strong_explicit(
            &state->delivered, &expected, 1u,
            memory_order_acq_rel, memory_order_acquire)) {
        *out_session_index = 0u;
        *out_batches = state->batches;
        *out_batch_count = 2u;
        return DP_WORKER_SOURCE_READY;
    }
    return DP_WORKER_SOURCE_END;
}

static void sleep_ms(long ms) {
    struct timespec delay = {.tv_sec = ms / 1000L,
                             .tv_nsec = (ms % 1000L) * 1000000L};
    while (nanosleep(&delay, &delay) != 0) {
    }
}

int main(void) {
    dp_worker_session_spec_t spec;
    dp_worker_pool_config_t config;
    source_state_t source;
    unsigned prefetch = 1u;
    memset(&spec, 0, sizeof(spec));
    memset(&config, 0, sizeof(config));
    memset(&source, 0, sizeof(source));
    make_config(&spec.config);
    spec.owner_worker = 0u;
    assert(posix_memalign((void **)&source.batches, 64u,
                          2u * sizeof(*source.batches)) == 0);
    assert(build_batches(&spec.config, source.batches) == 0);
    atomic_init(&source.delivered, 0u);

    config.worker_count = 1u;
    config.session_count = 1u;
    config.queue_capacity = 2u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.enable_replay_metrics = 1;
    config.direct_owned_fast_path = 1;
    config.prefetch_distances = &prefetch;
    config.source_callback = source_callback;
    config.source_user = &source;

    dp_worker_pool_t *pool = NULL;
    assert(dp_worker_pool_create(&pool, &config, &spec) == 0);
    dp_worker_pool_release(pool);
    assert(dp_worker_pool_wait_drained(pool, UINT64_C(2000000000)) == 0);

    sleep_ms(10L);
    dp_worker_runtime_stats_t first;
    assert(dp_worker_pool_get_stats(pool, 0u, &first) == 0);
    assert(first.processed_packets == 2u * DP_B240_BATCH_WIDTH);
    assert(first.accepted_packets == 2u * DP_B240_BATCH_WIDTH);
    assert(first.rejected_packets == 0u);
    assert(first.replay_fast_batch_commits + first.replay_slow_batch_commits >= 2u);

    sleep_ms(30L);
    dp_worker_runtime_stats_t second;
    assert(dp_worker_pool_get_stats(pool, 0u, &second) == 0);
    assert(second.processed_packets == first.processed_packets);
    assert(second.accepted_packets == first.accepted_packets);
    assert(second.replay_fast_batch_commits == first.replay_fast_batch_commits);
    assert(second.replay_slow_batch_commits == first.replay_slow_batch_commits);

    dp_worker_pool_destroy(pool);
    free(source.batches);
    puts("Round40 worker PASS: two-batch direct span, targeted look-ahead, parked lifecycle and post-drain stats");
    return 0;
}
