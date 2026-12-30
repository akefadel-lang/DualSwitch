#define _GNU_SOURCE
#include "dp_cpu_gateway.h"
#include "dp_avx512_transpose.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TEST_BATCHES 5u

static void fail(const char *message) {
    fprintf(stderr, "Round 29 CPU-gateway failure: %s\n", message);
    exit(1);
}

static void make_session(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xb100000000000001);
    config->receiver_id = UINT64_C(0xb200000000000001);
    config->session_id = UINT64_C(0xb300000000000001);
    config->aad_flags = 0xb701u;
    config->nonce_prefix[0] = 0x21u;
    config->nonce_prefix[1] = 0x32u;
    config->nonce_prefix[2] = 0x43u;
    config->nonce_prefix[3] = 0x54u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i);
        config->hmac_key_a[i] = (uint8_t)(0x50u + i);
        config->hmac_key_b[i] = (uint8_t)(0x90u + i);
    }
}

static void build_batch(dp_b240_builder_t *builder, uint64_t first_sequence,
                        dp_b240_packed_batch32_t *batch) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        const uint64_t sequence = first_sequence + lane;
        for (size_t i = 0; i < sizeof(payload); ++i)
            payload[i] = (uint8_t)((sequence + i * 17u) & 0xffu);
        if (dp_b240_builder_build_packet(
                builder, sequence, UINT64_C(7000000) + sequence,
                payload, batch->wire[lane]) != 0)
            fail("packet build failed");
    }
}

static void configure_gateway(dp_cpu_gateway_config_t *config,
                              const dp_domain_spec_t *domain,
                              const dp_b240_prefilter_backend_t *prefilter,
                              const dp_b240_gcm_backend_t *gcm) {
    memset(config, 0, sizeof(*config));
    config->runtime.domain_count = 1u;
    config->runtime.domains = domain;
    config->runtime.session_count = 1u;
    config->runtime.ingress_capacity = 2u;
    config->runtime.completion_capacity = 16u;
    config->runtime.start_paused = 1;
    config->runtime.enable_safe_simd_opt_in = 1;
    config->runtime.enable_replay_jitter_metrics = 1;
    config->runtime.worker_prefilter_backends = prefilter;
    config->runtime.worker_gcm_backends = gcm;
    config->runtime.synchronized_start_delay_ns = UINT64_MAX;
    config->overflow_capacity = 4u;
    config->overflow_max_bytes =
        4u * sizeof(dp_b240_packed_batch32_t);
    config->overflow_default_ttl_ns = UINT64_C(1000000000);
    config->overflow_max_reinject_attempts = 8u;
    config->overflow_auto_reinject_budget = 1u;
}

static void wait_done(dp_worker_completion_t *completion,
                      size_t expected_accepted) {
    if (dp_worker_completion_wait(completion, UINT64_C(10000000000)) != 0 ||
        completion->accepted != expected_accepted ||
        completion->rejected != 0u || completion->error_code != 0)
        fail("completion mismatch");
}

static void test_ordered_buffer_and_reinject(
    const dp_domain_session_spec_t *session,
    dp_b240_packed_batch32_t batches[TEST_BATCHES],
    dp_b240_prefilter_backend_t expected_prefilter,
    dp_b240_gcm_backend_t expected_gcm) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 29u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;

    const dp_b240_prefilter_backend_t prefilter[1] = {
        DP_B240_PREFILTER_AUTO
    };
    const dp_b240_gcm_backend_t gcm[1] = {DP_B240_GCM_AUTO};
    dp_cpu_gateway_config_t config;
    configure_gateway(&config, &domain, prefilter, gcm);

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, session) != 0)
        fail("gateway create failed");

    dp_worker_completion_t completion[TEST_BATCHES];
    for (size_t i = 0; i < TEST_BATCHES; ++i)
        dp_worker_completion_init(&completion[i]);

    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[0],
                                    &completion[0], (void *)(uintptr_t)1u,
                                    0u) != DP_CPU_GATEWAY_ACCEPTED ||
        dp_cpu_gateway_submit_index(gateway, 0u, &batches[1],
                                    &completion[1], (void *)(uintptr_t)2u,
                                    0u) != DP_CPU_GATEWAY_ACCEPTED)
        fail("direct preload failed");

    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[2],
                                    &completion[2], (void *)(uintptr_t)3u,
                                    0u) != DP_CPU_GATEWAY_BUFFERED ||
        atomic_load_explicit(&completion[2].state, memory_order_acquire) !=
            DP_WORKER_COMPLETION_BUFFERED)
        fail("queue-full job was not buffered");

    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[3],
                                    &completion[3], (void *)(uintptr_t)4u,
                                    0u) != DP_CPU_GATEWAY_BUFFERED ||
        dp_cpu_gateway_pending_overflow(gateway) != 2u)
        fail("ordered second overflow job missing");

    if (dp_cpu_gateway_service_session_overflow(gateway, 0u, 4u) != 0 ||
        dp_cpu_gateway_pending_overflow(gateway) != 2u)
        fail("paused downstream should retain FIFO head");

    dp_cpu_gateway_release(gateway);
    wait_done(&completion[0], DP_B240_BATCH_WIDTH);
    wait_done(&completion[1], DP_B240_BATCH_WIDTH);

    if (dp_cpu_gateway_service_session_overflow(gateway, 0u, 4u) != 2 ||
        dp_cpu_gateway_pending_overflow(gateway) != 0u)
        fail("overflow reinject failed");
    wait_done(&completion[2], DP_B240_BATCH_WIDTH);
    wait_done(&completion[3], DP_B240_BATCH_WIDTH);

    /* Replaying a successfully reinjected batch must be rejected.  Buffering
     * itself did not commit replay state; only authenticated receive did. */
    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[2],
                                    &completion[4], (void *)(uintptr_t)5u,
                                    0u) != DP_CPU_GATEWAY_ACCEPTED)
        fail("replay submit failed");
    if (dp_worker_completion_wait(&completion[4],
                                  UINT64_C(10000000000)) != 0 ||
        completion[4].accepted != 0u ||
        completion[4].rejected != DP_B240_BATCH_WIDTH)
        fail("post-auth replay invariant failed");

    dp_cpu_gateway_worker_stats_t stats;
    if (dp_cpu_gateway_get_worker_stats(gateway, 0u, 0u, &stats) != 0 ||
        stats.direct_submits != 3u || stats.buffered_submits != 2u ||
        stats.reinjected_submits != 2u || stats.dropped_jobs != 0u ||
        stats.pending_jobs != 0u)
        fail("gateway stats invalid");

    dp_domain_worker_stats_t runtime_stats;
    if (dp_cpu_gateway_get_domain_worker_stats(gateway, 0u, 0u,
                                                &runtime_stats) != 0 ||
        runtime_stats.worker.prefilter_backend != expected_prefilter ||
        runtime_stats.worker.gcm_backend != expected_gcm ||
        runtime_stats.worker.replay_rejected_lanes < DP_B240_BATCH_WIDTH) {
        fprintf(stderr,
                "actual prefilter=%s(%d) expected=%s(%d) actual gcm=%s(%d) expected=%s(%d) replay=%llu\n",
                dp_b240_prefilter_backend_name(runtime_stats.worker.prefilter_backend),
                (int)runtime_stats.worker.prefilter_backend,
                dp_b240_prefilter_backend_name(expected_prefilter),
                (int)expected_prefilter,
                dp_b240_gcm_backend_name(runtime_stats.worker.gcm_backend),
                (int)runtime_stats.worker.gcm_backend,
                dp_b240_gcm_backend_name(expected_gcm), (int)expected_gcm,
                (unsigned long long)runtime_stats.worker.replay_rejected_lanes);
        fail("resolved gateway backend/replay state mismatch");
    }

    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0)
        fail("gateway drain failed");
    dp_cpu_gateway_destroy(gateway);
}


static void test_full_overflow_preserves_fifo_slots(
    const dp_domain_session_spec_t *session,
    dp_b240_packed_batch32_t batches[TEST_BATCHES]) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 31u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;
    const dp_b240_prefilter_backend_t prefilter[1] = {
        DP_B240_PREFILTER_AUTO
    };
    const dp_b240_gcm_backend_t gcm[1] = {DP_B240_GCM_AUTO};
    dp_cpu_gateway_config_t config;
    configure_gateway(&config, &domain, prefilter, gcm);
    config.overflow_capacity = 2u;
    config.overflow_max_bytes =
        2u * sizeof(dp_b240_packed_batch32_t);

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, session) != 0)
        fail("full-overflow gateway create failed");

    dp_worker_completion_t completion[TEST_BATCHES];
    for (size_t i = 0; i < TEST_BATCHES; ++i)
        dp_worker_completion_init(&completion[i]);

    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[0],
                                    &completion[0], NULL, 0u) !=
            DP_CPU_GATEWAY_ACCEPTED ||
        dp_cpu_gateway_submit_index(gateway, 0u, &batches[1],
                                    &completion[1], NULL, 0u) !=
            DP_CPU_GATEWAY_ACCEPTED ||
        dp_cpu_gateway_submit_index(gateway, 0u, &batches[2],
                                    &completion[2], NULL, 0u) !=
            DP_CPU_GATEWAY_BUFFERED ||
        dp_cpu_gateway_submit_index(gateway, 0u, &batches[3],
                                    &completion[3], NULL, 0u) !=
            DP_CPU_GATEWAY_BUFFERED)
        fail("full-overflow preload failed");

    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[4],
                                    &completion[4], NULL, 0u) !=
            DP_CPU_GATEWAY_FULL ||
        atomic_load_explicit(&completion[4].state, memory_order_acquire) !=
            DP_WORKER_COMPLETION_INTERNAL_ERROR ||
        completion[4].error_code != ENOBUFS ||
        completion[4].accepted != 0u ||
        completion[4].rejected != DP_B240_BATCH_WIDTH ||
        dp_cpu_gateway_pending_overflow(gateway) != 2u)
        fail("full overflow did not fail closed");

    dp_cpu_gateway_release(gateway);
    wait_done(&completion[0], DP_B240_BATCH_WIDTH);
    wait_done(&completion[1], DP_B240_BATCH_WIDTH);

    for (unsigned attempt = 0u;
         attempt < 100u && dp_cpu_gateway_pending_overflow(gateway) != 0u;
         ++attempt) {
        const int moved = dp_cpu_gateway_service_session_overflow(
            gateway, 0u, 2u);
        if (moved < 0) fail("full-overflow reinject error");
        if (moved == 0) {
            const struct timespec delay = {0, 1000000};
            (void)nanosleep(&delay, NULL);
        }
    }
    if (dp_cpu_gateway_pending_overflow(gateway) != 0u)
        fail("full-overflow FIFO did not drain");
    wait_done(&completion[2], DP_B240_BATCH_WIDTH);
    wait_done(&completion[3], DP_B240_BATCH_WIDTH);

    /* The rejected fifth job must not overwrite either buffered descriptor. */
    if (atomic_load_explicit(&completion[4].state, memory_order_acquire) !=
            DP_WORKER_COMPLETION_INTERNAL_ERROR ||
        completion[4].error_code != ENOBUFS)
        fail("full-overflow rejection was overwritten");

    dp_cpu_gateway_worker_stats_t stats;
    if (dp_cpu_gateway_get_worker_stats(gateway, 0u, 0u, &stats) != 0 ||
        stats.buffered_submits != 2u || stats.reinjected_submits != 2u ||
        stats.dropped_jobs != 1u || stats.pending_jobs != 0u)
        fail("full-overflow stats invalid");

    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0)
        fail("full-overflow gateway drain failed");
    dp_cpu_gateway_destroy(gateway);
}

static void test_expiry_fail_closed(
    const dp_domain_session_spec_t *session,
    dp_b240_packed_batch32_t batches[TEST_BATCHES]) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 30u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;
    const dp_b240_prefilter_backend_t prefilter[1] = {
        DP_B240_PREFILTER_AUTO
    };
    const dp_b240_gcm_backend_t gcm[1] = {DP_B240_GCM_AUTO};
    dp_cpu_gateway_config_t config;
    configure_gateway(&config, &domain, prefilter, gcm);

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, session) != 0)
        fail("expiry gateway create failed");

    dp_worker_completion_t direct[2], expired;
    dp_worker_completion_init(&direct[0]);
    dp_worker_completion_init(&direct[1]);
    dp_worker_completion_init(&expired);
    if (dp_cpu_gateway_submit_index(gateway, 0u, &batches[0], &direct[0],
                                    NULL, 0u) != DP_CPU_GATEWAY_ACCEPTED ||
        dp_cpu_gateway_submit_index(gateway, 0u, &batches[1], &direct[1],
                                    NULL, 0u) != DP_CPU_GATEWAY_ACCEPTED ||
        dp_cpu_gateway_submit_index(gateway, 0u, &batches[2], &expired,
                                    NULL, UINT64_C(1000000)) !=
            DP_CPU_GATEWAY_BUFFERED)
        fail("expiry preload failed");

    struct timespec delay = {0, 3000000};
    (void)nanosleep(&delay, NULL);
    if (dp_cpu_gateway_service_session_overflow(gateway, 0u, 1u) != 0 ||
        atomic_load_explicit(&expired.state, memory_order_acquire) !=
            DP_WORKER_COMPLETION_INTERNAL_ERROR ||
        expired.error_code != ETIMEDOUT ||
        expired.accepted != 0u ||
        expired.rejected != DP_B240_BATCH_WIDTH)
        fail("expired overflow was not fail-closed");

    dp_cpu_gateway_worker_stats_t stats;
    if (dp_cpu_gateway_get_worker_stats(gateway, 0u, 0u, &stats) != 0 ||
        stats.expired_jobs != 1u || stats.dropped_jobs != 1u ||
        stats.pending_jobs != 0u)
        fail("expiry telemetry invalid");

    dp_cpu_gateway_release(gateway);
    wait_done(&direct[0], DP_B240_BATCH_WIDTH);
    wait_done(&direct[1], DP_B240_BATCH_WIDTH);
    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0)
        fail("expiry gateway drain failed");
    dp_cpu_gateway_destroy(gateway);
}

int main(void) {
    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);

    dp_b240_dispatch_snapshot_t dispatch;
    if (dp_b240_capture_dispatch_snapshot(&dispatch) != 0)
        fail("dispatch snapshot failed");
    const dp_b240_prefilter_backend_t expected_prefilter =
        dispatch.avx512f_ready ? DP_B240_PREFILTER_BATCH32 :
        dispatch.avx2_ready ? DP_B240_PREFILTER_BATCH16 :
        dispatch.sha_ni_ready ? DP_B240_PREFILTER_SHA_NI :
                                DP_B240_PREFILTER_SCALAR;
    const dp_b240_gcm_backend_t expected_gcm =
        dispatch.vaes_vpclmul_mb16_ready ? DP_B240_GCM_VAES_MB16 :
                                           DP_B240_GCM_OPENSSL_EVP;

    dp_domain_session_spec_t session;
    memset(&session, 0, sizeof(session));
    make_session(&session.config);
    session.domain_index = 0u;
    session.worker_index = 0u;
    session.estimated_load_units = 1u;

    dp_b240_builder_t builder;
    memset(&builder, 0, sizeof(builder));
    if (dp_b240_builder_init(&builder, &session.config) != 0)
        fail("builder init failed");

    dp_b240_packed_batch32_t *batches = NULL;
    if (posix_memalign((void **)&batches, 64u,
                       TEST_BATCHES * sizeof(*batches)) != 0)
        fail("batch allocation failed");
    for (size_t i = 0; i < TEST_BATCHES; ++i)
        build_batch(&builder, i * DP_B240_BATCH_WIDTH + 1u, &batches[i]);

    test_ordered_buffer_and_reinject(&session, batches,
                                     expected_prefilter, expected_gcm);
    test_full_overflow_preserves_fifo_slots(&session, batches);
    test_expiry_fail_closed(&session, batches);

    free(batches);
    dp_b240_builder_free(&builder);
    printf("Round 29 CPU-standard gateway/session/overflow invariants: PASS "
           "(prefilter=%s gcm=%s)\n",
           dp_b240_prefilter_backend_name(expected_prefilter),
           dp_b240_gcm_backend_name(expected_gcm));
    return 0;
}
