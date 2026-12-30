#define _GNU_SOURCE
#include "dp_worker_runtime.h"

#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <assert.h>
#include <stdatomic.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_WORKERS 4u
#define TEST_SESSIONS 8u

typedef struct {
    size_t expected_accepted;
    uint8_t expected[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    _Atomic int *failed;
} callback_expectation_t;

static void make_config(dp_b240_session_config_t *config, uint64_t shard) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x0102030405060708) + shard;
    config->receiver_id = UINT64_C(0x1112131415161718);
    config->session_id = UINT64_C(0x9000000000000000) + shard;
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = (uint8_t)(0xa0u + shard);
    config->nonce_prefix[1] = 0xb2u;
    config->nonce_prefix[2] = 0xc3u;
    config->nonce_prefix[3] = 0xd4u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(i + shard * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x20u + i + shard * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x40u + i + shard * 7u);
    }
}

static void fill_payload(uint8_t payload[DP_B240_PAYLOAD_LEN],
                         uint64_t session, uint64_t sequence) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i) {
        payload[i] = (uint8_t)((i * 17u + session * 13u + sequence * 3u) &
                               0xffu);
    }
}

static int build_batch(const dp_b240_session_config_t *config,
                       uint64_t sequence_base,
                       dp_b240_packed_batch32_t *batch,
                       uint8_t expected[DP_B240_BATCH_WIDTH]
                                       [DP_B240_PAYLOAD_LEN]) {
    dp_b240_builder_t builder;
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    if (dp_b240_builder_init(&builder, config) != 0) return -1;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = sequence_base + lane;
        timestamps[lane] = UINT64_C(1700000000000) + sequences[lane];
        fill_payload(expected[lane], config->session_id, sequences[lane]);
        payload_ptrs[lane] = expected[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    const int rc = dp_b240_builder_build_batch32(
        &builder, sequences, timestamps, payload_ptrs, packet_ptrs);
    dp_b240_builder_free(&builder);
    return rc;
}


typedef struct {
    dp_b240_packed_batch32_t *batches;
    callback_expectation_t *expectations;
    _Atomic unsigned served[2];
    int wrong_owner;
} direct_source_test_t;

typedef struct {
    dp_worker_pool_t *pool;
    const dp_b240_packed_batch32_t *batch;
    dp_worker_submit_result_t result;
} wrong_producer_arg_t;

static void *wrong_producer_main(void *opaque) {
    wrong_producer_arg_t *arg = (wrong_producer_arg_t *)opaque;
    arg->result = dp_worker_pool_submit_index(arg->pool, 0u, arg->batch,
                                               NULL, NULL);
    return NULL;
}

static dp_worker_source_result_t direct_test_source(
    void *source_user, size_t worker_index, size_t *out_session_index,
    const dp_b240_packed_batch32_t **out_batches, size_t *out_batch_count,
    void **out_job_user) {
    direct_source_test_t *source = (direct_source_test_t *)source_user;
    if (worker_index >= 2u) return DP_WORKER_SOURCE_ERROR;
    unsigned expected = 0u;
    if (!atomic_compare_exchange_strong_explicit(
            &source->served[worker_index], &expected, 1u,
            memory_order_acq_rel, memory_order_acquire))
        return DP_WORKER_SOURCE_END;
    *out_session_index = source->wrong_owner && worker_index == 1u
                             ? 0u
                             : worker_index;
    *out_batches = &source->batches[worker_index];
    *out_batch_count = 1u;
    *out_job_user = &source->expectations[worker_index];
    return DP_WORKER_SOURCE_READY;
}

static void verify_callback(
    void *callback_user, void *job_user, size_t worker_index,
    size_t session_index, size_t packet_count, uint32_t mask,
    const uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    (void)callback_user;
    (void)worker_index;
    (void)session_index;
    callback_expectation_t *expect = (callback_expectation_t *)job_user;
    if (!expect) return;
    const size_t accepted = (size_t)__builtin_popcount(mask);
    if (packet_count != DP_B240_BATCH_WIDTH || accepted != expect->expected_accepted) {
        atomic_store_explicit(expect->failed, 1, memory_order_relaxed);
        return;
    }
    if (accepted == DP_B240_BATCH_WIDTH &&
        memcmp(expect->expected, plaintext, sizeof(expect->expected)) != 0) {
        atomic_store_explicit(expect->failed, 1, memory_order_relaxed);
    }
}

int main(void) {
    dp_worker_session_spec_t specs[TEST_SESSIONS];
    dp_worker_completion_t completions[TEST_SESSIONS];
    dp_b240_packed_batch32_t *batches = NULL;
    callback_expectation_t *expectations = NULL;
    _Atomic int callback_failed;
    atomic_init(&callback_failed, 0);

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);

    if (posix_memalign((void **)&batches, 64u,
                       TEST_SESSIONS * sizeof(*batches)) != 0)
        return 1;
    expectations = calloc(TEST_SESSIONS + 2u, sizeof(*expectations));
    if (!expectations) return 1;

    for (size_t i = 0; i < TEST_SESSIONS; ++i) {
        make_config(&specs[i].config, i);
        specs[i].owner_worker = i % TEST_WORKERS;
        expectations[i].expected_accepted = DP_B240_BATCH_WIDTH;
        expectations[i].failed = &callback_failed;
        assert(build_batch(&specs[i].config, 1u, &batches[i],
                           expectations[i].expected) == 0);
        dp_worker_completion_init(&completions[i]);
    }

    dp_b240_prefilter_backend_t prefilters[TEST_WORKERS];
    dp_b240_gcm_backend_t gcms[TEST_WORKERS];
    unsigned prefetch[TEST_WORKERS];
    for (size_t i = 0; i < TEST_WORKERS; ++i) {
        prefilters[i] = DP_B240_PREFILTER_AUTO;
        gcms[i] = DP_B240_GCM_AUTO;
        prefetch[i] = 1u;
    }
    dp_worker_pool_config_t config;
    memset(&config, 0, sizeof(config));
    config.worker_count = TEST_WORKERS;
    config.session_count = TEST_SESSIONS;
    config.queue_capacity = 32u;
    config.prefilter_backends = prefilters;
    config.gcm_backends = gcms;
    config.prefetch_distances = prefetch;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.advise_hugepages = 1;
    config.callback = verify_callback;

    dp_worker_pool_t *pool = NULL;
    assert(dp_worker_pool_create(&pool, &config, specs) == 0);
    assert(pool != NULL);

    for (size_t i = 0; i < TEST_SESSIONS; ++i) {
        size_t found = SIZE_MAX;
        assert(dp_worker_pool_find_session(pool, specs[i].config.session_id,
                                           &found) == 0);
        assert(found == i);
        assert(dp_worker_pool_session_owner(pool, i) == i % TEST_WORKERS);
        assert(dp_worker_pool_submit_session(
                   pool, specs[i].config.session_id, &batches[i],
                   &completions[i], &expectations[i]) == DP_WORKER_SUBMIT_OK);
    }
    assert(dp_worker_pool_submit_session(pool, UINT64_C(0xdeadbeef),
                                         &batches[0], NULL, NULL) ==
           DP_WORKER_SUBMIT_UNKNOWN_SESSION);

    /* Each SPSC ingress queue is permanently bound to the first producer.
     * A second producer thread must be rejected before it can mutate head. */
    wrong_producer_arg_t wrong_producer = {pool, &batches[0],
                                           DP_WORKER_SUBMIT_OK};
    pthread_t wrong_thread;
    assert(pthread_create(&wrong_thread, NULL, wrong_producer_main,
                          &wrong_producer) == 0);
    assert(pthread_join(wrong_thread, NULL) == 0);
    assert(wrong_producer.result == DP_WORKER_SUBMIT_WRONG_PRODUCER);

    dp_worker_pool_release(pool);
    assert(dp_worker_pool_wait_completed(pool, TEST_SESSIONS,
                                         UINT64_C(10000000000)) == 0);
    for (size_t i = 0; i < TEST_SESSIONS; ++i) {
        assert(dp_worker_completion_wait(&completions[i],
                                         UINT64_C(1000000000)) == 0);
        assert(completions[i].accepted == DP_B240_BATCH_WIDTH);
        assert(completions[i].worker_index == i % TEST_WORKERS);
    }
    assert(atomic_load_explicit(&callback_failed, memory_order_relaxed) == 0);

    /* Replaying the exact same authenticated batch on the same owner must be
     * rejected by that session's private replay window. */
    dp_worker_completion_t replay;
    callback_expectation_t replay_expect;
    memset(&replay_expect, 0, sizeof(replay_expect));
    replay_expect.failed = &callback_failed;
    replay_expect.expected_accepted = 0u;
    dp_worker_completion_init(&replay);
    assert(dp_worker_pool_submit_index(pool, 0u, &batches[0], &replay,
                                       &replay_expect) == DP_WORKER_SUBMIT_OK);
    assert(dp_worker_completion_wait(&replay, UINT64_C(2000000000)) == 0);
    assert(replay.accepted == 0u);

    /* A valid batch for session 0 routed under session 1 must fail closed;
     * neither HMAC/AAD/GCM nor replay state may cross session ownership. */
    dp_worker_completion_t cross;
    callback_expectation_t cross_expect;
    memset(&cross_expect, 0, sizeof(cross_expect));
    cross_expect.failed = &callback_failed;
    cross_expect.expected_accepted = 0u;
    dp_worker_completion_init(&cross);
    assert(dp_worker_pool_submit_index(pool, 1u, &batches[0], &cross,
                                       &cross_expect) == DP_WORKER_SUBMIT_OK);
    assert(dp_worker_completion_wait(&cross, UINT64_C(2000000000)) == 0);
    assert(cross.accepted == 0u);
    assert(atomic_load_explicit(&callback_failed, memory_order_relaxed) == 0);

    for (size_t worker = 0; worker < TEST_WORKERS; ++worker) {
        dp_worker_runtime_stats_t stats;
        assert(dp_worker_pool_get_stats(pool, worker, &stats) == 0);
        assert(stats.owned_sessions == 2u);
        assert(stats.processed_jobs >= 2u);
        assert(stats.max_queue_depth >= 2u);
    }

    dp_worker_pool_destroy(pool);

    /* The optimized direct-owned path bypasses the descriptor ring entirely,
     * but must preserve the same session ownership and callback semantics. */
    direct_source_test_t direct_source;
    memset(&direct_source, 0, sizeof(direct_source));
    direct_source.batches = batches;
    direct_source.expectations = expectations;
    atomic_init(&direct_source.served[0], 0u);
    atomic_init(&direct_source.served[1], 0u);

    dp_worker_pool_config_t direct_config;
    memset(&direct_config, 0, sizeof(direct_config));
    direct_config.worker_count = 2u;
    direct_config.session_count = 2u;
    direct_config.queue_capacity = 2u;
    direct_config.prefilter_backends = prefilters;
    direct_config.gcm_backends = gcms;
    direct_config.prefetch_distances = prefetch;
    direct_config.start_paused = 1;
    direct_config.enable_safe_simd_opt_in = 1;
    direct_config.direct_owned_fast_path = 1;
    direct_config.source_callback = direct_test_source;
    direct_config.source_user = &direct_source;
    direct_config.callback = verify_callback;

    dp_worker_pool_t *direct_pool = NULL;
    assert(dp_worker_pool_create(&direct_pool, &direct_config, specs) == 0);
    dp_worker_pool_close_ingress(direct_pool);
    dp_worker_pool_release(direct_pool);
    assert(dp_worker_pool_wait_drained(direct_pool,
                                       UINT64_C(10000000000)) == 0);
    for (size_t worker = 0; worker < 2u; ++worker) {
        dp_worker_runtime_stats_t stats;
        assert(dp_worker_pool_get_stats(direct_pool, worker, &stats) == 0);
        assert(stats.processed_jobs == 1u);
        assert(stats.processed_packets == DP_B240_BATCH_WIDTH);
        assert(stats.accepted_packets == DP_B240_BATCH_WIDTH);
        assert(stats.rejected_packets == 0u);
        assert(stats.max_queue_depth == 0u);
        assert(stats.active_start_ns != 0u);
        assert(stats.active_end_ns >= stats.active_start_ns);
    }
    assert(atomic_load_explicit(&callback_failed, memory_order_relaxed) == 0);
    dp_worker_pool_destroy(direct_pool);

    /* A direct-owned source may only return sessions owned by the caller
     * worker. A cross-owner descriptor is counted as rejected and never
     * reaches the plaintext callback. */
    direct_source_test_t wrong_owner_source;
    memset(&wrong_owner_source, 0, sizeof(wrong_owner_source));
    wrong_owner_source.batches = batches;
    wrong_owner_source.expectations = expectations;
    wrong_owner_source.wrong_owner = 1;
    atomic_init(&wrong_owner_source.served[0], 1u); /* worker 0: END */
    atomic_init(&wrong_owner_source.served[1], 0u); /* worker 1: session 0 */
    direct_config.source_user = &wrong_owner_source;
    dp_worker_pool_t *wrong_owner_pool = NULL;
    assert(dp_worker_pool_create(&wrong_owner_pool, &direct_config, specs) == 0);
    dp_worker_pool_close_ingress(wrong_owner_pool);
    dp_worker_pool_release(wrong_owner_pool);
    assert(dp_worker_pool_wait_drained(wrong_owner_pool,
                                       UINT64_C(10000000000)) == 0);
    dp_worker_runtime_stats_t wrong_owner_stats;
    assert(dp_worker_pool_get_stats(wrong_owner_pool, 1u,
                                    &wrong_owner_stats) == 0);
    assert(wrong_owner_stats.processed_jobs == 1u);
    assert(wrong_owner_stats.processed_packets == DP_B240_BATCH_WIDTH);
    assert(wrong_owner_stats.accepted_packets == 0u);
    assert(wrong_owner_stats.rejected_packets == DP_B240_BATCH_WIDTH);
    dp_worker_pool_destroy(wrong_owner_pool);

    /* Duplicate session IDs are ambiguous and must fail pool creation. */
    dp_worker_session_spec_t duplicate_specs[2] = {specs[0], specs[1]};
    duplicate_specs[1].config.session_id = duplicate_specs[0].config.session_id;
    dp_worker_pool_t *duplicate_pool = NULL;
    assert(dp_worker_pool_create(&duplicate_pool, &direct_config,
                                 duplicate_specs) != 0);
    assert(duplicate_pool == NULL);

    /* A paused two-slot SPSC ring must apply bounded backpressure instead of
     * overwriting outstanding zero-copy descriptors. */
    dp_worker_pool_config_t tiny_config;
    memset(&tiny_config, 0, sizeof(tiny_config));
    tiny_config.worker_count = 1u;
    tiny_config.session_count = 1u;
    tiny_config.queue_capacity = 2u;
    tiny_config.start_paused = 1;
    tiny_config.enable_safe_simd_opt_in = 1;
    dp_worker_session_spec_t tiny_spec = specs[0];
    tiny_spec.owner_worker = 0u;
    dp_worker_pool_t *tiny_pool = NULL;
    assert(dp_worker_pool_create(&tiny_pool, &tiny_config, &tiny_spec) == 0);
    assert(dp_worker_pool_submit_index(tiny_pool, 0u, &batches[0], NULL, NULL) ==
           DP_WORKER_SUBMIT_OK);
    assert(dp_worker_pool_submit_index(tiny_pool, 0u, &batches[0], NULL, NULL) ==
           DP_WORKER_SUBMIT_OK);
    assert(dp_worker_pool_submit_index(tiny_pool, 0u, &batches[0], NULL, NULL) ==
           DP_WORKER_SUBMIT_QUEUE_FULL);
    dp_worker_runtime_stats_t tiny_stats;
    assert(dp_worker_pool_get_stats(tiny_pool, 0u, &tiny_stats) == 0);
    assert(tiny_stats.pending_jobs == 2u);
    assert(tiny_stats.queue_full_events == 1u);
    dp_worker_pool_destroy(tiny_pool);

    free(expectations);
    free(batches);
    puts("Round18 worker runtime PASS: affinity sharding, private crypto/replay, zero-copy queue and direct-owned fast paths, replay and cross-session fail-closed");
    return 0;
}
