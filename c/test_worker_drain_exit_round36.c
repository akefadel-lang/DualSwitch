#define _GNU_SOURCE
#include "dp_worker_runtime.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x0102030405060708);
    config->receiver_id = UINT64_C(0x1112131415161718);
    config->session_id = UINT64_C(0x3636000000000001);
    config->aad_flags = 0x3636u;
    config->nonce_prefix[0] = 0x36u;
    config->nonce_prefix[1] = 0x35u;
    config->nonce_prefix[2] = 0x34u;
    config->nonce_prefix[3] = 0x33u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i);
        config->hmac_key_a[i] = (uint8_t)(0x40u + i);
        config->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int build_batch(const dp_b240_session_config_t *config,
                       dp_b240_packed_batch32_t *batch) {
    dp_b240_builder_t builder;
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    if (dp_b240_builder_init(&builder, config) != 0) return -1;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = 1u + lane;
        timestamps[lane] = UINT64_C(1700000000000) + sequences[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payloads[lane][i] = (uint8_t)(lane * 13u + i * 7u);
        payload_ptrs[lane] = payloads[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    const int rc = dp_b240_builder_build_batch32(
        &builder, sequences, timestamps, payload_ptrs, packet_ptrs);
    dp_b240_builder_free(&builder);
    return rc;
}

static void sleep_ms(long milliseconds) {
    struct timespec delay;
    delay.tv_sec = milliseconds / 1000L;
    delay.tv_nsec = (milliseconds % 1000L) * 1000000L;
    while (nanosleep(&delay, &delay) != 0) {
    }
}

int main(void) {
    dp_worker_session_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    make_config(&spec.config);
    spec.owner_worker = 0u;

    dp_b240_packed_batch32_t *batch = NULL;
    assert(posix_memalign((void **)&batch, 64u, sizeof(*batch)) == 0);
    assert(build_batch(&spec.config, batch) == 0);

    dp_worker_pool_config_t config;
    memset(&config, 0, sizeof(config));
    config.worker_count = 1u;
    config.session_count = 1u;
    config.queue_capacity = 2u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.enable_replay_metrics = 1;

    dp_worker_pool_t *pool = NULL;
    assert(dp_worker_pool_create(&pool, &config, &spec) == 0);
    assert(pool != NULL);

    dp_worker_completion_t completion;
    dp_worker_completion_init(&completion);
    assert(dp_worker_pool_submit_index(pool, 0u, batch, &completion, NULL) ==
           DP_WORKER_SUBMIT_OK);

    /* Closing ingress is permanent. The queued job must finish, publish its
     * exact drain point, then park without spinning until destroy sets stop. */
    dp_worker_pool_close_ingress(pool);
    dp_worker_pool_release(pool);
    assert(dp_worker_pool_wait_drained(pool, UINT64_C(2000000000)) == 0);
    assert(dp_worker_completion_wait(&completion, UINT64_C(1000000000)) == 0);
    assert(completion.accepted == DP_B240_BATCH_WIDTH);

    /* Let the worker enter its post-drain state before taking the snapshot. */
    sleep_ms(10L);
    dp_worker_runtime_stats_t first;
    assert(dp_worker_pool_get_stats(pool, 0u, &first) == 0);
    assert(first.pending_jobs == 0u);
    assert(first.processed_packets == DP_B240_BATCH_WIDTH);
    assert(first.accepted_packets == DP_B240_BATCH_WIDTH);
    assert(first.rejected_packets == 0u);
    assert(first.replay_fast_batch_commits + first.replay_slow_batch_commits >=
           1u);

    /* Old code kept sched_yield-spinning until destroy. A naive immediate
     * thread exit fixes the spin but frees session/replay state too early.
     * The correct state is parked: counters and replay metrics stay frozen
     * and queryable until destroy wakes and joins the worker. */
    sleep_ms(50L);
    dp_worker_runtime_stats_t second;
    assert(dp_worker_pool_get_stats(pool, 0u, &second) == 0);
    assert(second.pending_jobs == 0u);
    assert(second.idle_spins == first.idle_spins);
    assert(second.replay_fast_batch_commits == first.replay_fast_batch_commits);
    assert(second.replay_slow_batch_commits == first.replay_slow_batch_commits);
    assert(second.replay_rejected_lanes == first.replay_rejected_lanes);
    assert(second.replay_error_lanes == first.replay_error_lanes);

    dp_worker_pool_destroy(pool);
    free(batch);
    puts("Round36 drain-park PASS: no post-drain spin and stats remain live until destroy");
    return 0;
}
