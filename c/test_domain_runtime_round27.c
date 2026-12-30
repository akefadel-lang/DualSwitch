#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIG_BATCHES 32u

static void fail(const char *message) {
    fprintf(stderr, "Round 27 failure: %s\n", message);
    exit(1);
}

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x8100000000000001);
    config->receiver_id = UINT64_C(0x8200000000000001);
    config->session_id = UINT64_C(0x8300000000000001);
    config->aad_flags = 0x8701u;
    config->nonce_prefix[0] = 0x91u;
    config->nonce_prefix[1] = 0xa2u;
    config->nonce_prefix[2] = 0xb3u;
    config->nonce_prefix[3] = 0xc4u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i);
        config->hmac_key_a[i] = (uint8_t)(0x30u + i);
        config->hmac_key_b[i] = (uint8_t)(0x70u + i);
    }
}

static void build_batch(dp_b240_builder_t *builder, uint64_t first_sequence,
                        dp_b240_packed_batch32_t *batch) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        const uint64_t sequence = first_sequence + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[i] = (uint8_t)((i * 23u + sequence) & 0xffu);
        if (dp_b240_builder_build_packet(
                builder, sequence, UINT64_C(4000000) + sequence,
                payload, batch->wire[lane]) != 0)
            fail("packet build failed");
    }
}

static int external_capacity(void *user, size_t domain_index,
                             dp_domain_external_capacity_sample_t *out) {
    (void)user;
    if (domain_index != 0u || !out) return -1;
    out->frequency_capacity_ratio = 0.875;
    out->host_ready_ratio = 0.925;
    return 0;
}

int main(void) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 27u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;
    /* NUMA remains opt-in. Zero-initialized legacy callers do not bind node 0. */
    domain.enable_numa_binding = 0;

    dp_domain_session_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    make_config(&spec.config);
    spec.domain_index = 0u;
    spec.worker_index = 0u;
    spec.estimated_load_units = 3u;

    dp_b240_builder_t builder;
    memset(&builder, 0, sizeof(builder));
    if (dp_b240_builder_init(&builder, &spec.config) != 0)
        fail("builder init failed");

    dp_b240_packed_batch32_t *batches = NULL;
    if (posix_memalign((void **)&batches, 64u,
                       (BIG_BATCHES + 1u) * sizeof(*batches)) != 0)
        fail("batch allocation failed");
    for (size_t i = 0; i < BIG_BATCHES + 1u; ++i)
        build_batch(&builder, (uint64_t)i * DP_B240_BATCH_WIDTH + 1u,
                    &batches[i]);

    const uint64_t calibrated_service_ns[1] = {UINT64_C(1000)};
    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = 1u;
    config.domains = &domain;
    config.session_count = 1u;
    config.ingress_capacity = 8u;
    config.completion_capacity = 8u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.worker_service_ns_per_batch = calibrated_service_ns;
    config.admission_default_service_ns_per_batch = UINT64_C(1000);
    config.admission_soft_queue_wait_ns = UINT64_C(8000);
    config.admission_hard_queue_wait_ns = UINT64_C(16000);
    config.admission_recovery_queue_wait_ns = UINT64_C(4000);
    config.admission_forecast_horizon_ns = UINT64_C(8000);
    config.enable_replay_jitter_metrics = 1;
    config.external_capacity_callback = external_capacity;
    config.synchronized_start_delay_ns = UINT64_C(1000000);

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, &spec) != 0)
        fail("runtime create failed");

    dp_worker_completion_t big_completion;
    dp_worker_completion_init(&big_completion);
    if (dp_domain_runtime_submit_span_index(
            runtime, 0u, batches, BIG_BATCHES, &big_completion,
            (void *)(uintptr_t)1u) != DP_WORKER_SUBMIT_OK)
        fail("first large span was not accepted");

    dp_domain_worker_stats_t before;
    if (dp_domain_runtime_get_worker_stats(runtime, 0u, 0u, &before) != 0)
        fail("worker stats before overload failed");
    if (before.queued_batch_units != BIG_BATCHES ||
        before.queued_load_units != BIG_BATCHES * 3u)
        fail("work-aware queue accounting did not see large span");

    if (dp_domain_runtime_submit_index(
            runtime, 0u, &batches[BIG_BATCHES], NULL,
            (void *)(uintptr_t)2u) != DP_WORKER_SUBMIT_OVERLOADED)
        fail("predictive overload did not reject queued wait");

    dp_domain_worker_stats_t overloaded;
    if (dp_domain_runtime_get_worker_stats(runtime, 0u, 0u,
                                           &overloaded) != 0)
        fail("worker stats during overload failed");
    if (!overloaded.overload_active || overloaded.hard_overload_events == 0u ||
        overloaded.forecast_queue_wait_ns <
            config.admission_hard_queue_wait_ns)
        fail("overload telemetry invalid");

    dp_domain_runtime_release(runtime);
    if (dp_worker_completion_wait(&big_completion,
                                  UINT64_C(10000000000)) != 0 ||
        big_completion.accepted != BIG_BATCHES * DP_B240_BATCH_WIDTH)
        fail("large span completion failed");

    dp_worker_completion_t recovery_completion;
    dp_worker_completion_init(&recovery_completion);
    if (dp_domain_runtime_submit_index(
            runtime, 0u, &batches[BIG_BATCHES], &recovery_completion,
            (void *)(uintptr_t)3u) != DP_WORKER_SUBMIT_OK)
        fail("overload hysteresis did not recover after drain");
    if (dp_worker_completion_wait(&recovery_completion,
                                  UINT64_C(5000000000)) != 0 ||
        recovery_completion.accepted != DP_B240_BATCH_WIDTH)
        fail("recovery job failed");

    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime,
                                      UINT64_C(5000000000)) != 0)
        fail("runtime did not drain");

    dp_domain_worker_stats_t final_worker;
    if (dp_domain_runtime_get_worker_stats(runtime, 0u, 0u,
                                           &final_worker) != 0)
        fail("final worker stats failed");
    const uint64_t replay_commits =
        final_worker.worker.replay_fast_batch_commits +
        final_worker.worker.replay_slow_batch_commits;
    if (final_worker.queued_batch_units != 0u ||
        final_worker.overload_recovery_events == 0u ||
        replay_commits == 0u ||
        final_worker.worker.replay_total_commit_ns == 0u)
        fail("recovery or replay metrics missing");
    if (final_worker.worker.gcm_backend == DP_B240_GCM_VAES_MB16) {
        if (final_worker.worker.replay_fast_batch_commits == 0u)
            fail("accelerated replay fast-batch metrics missing");
    } else if (final_worker.worker.replay_slow_batch_commits == 0u) {
        fail("fallback replay commit metrics missing");
    }
    if (final_worker.worker.numa_node != -1 ||
        !final_worker.worker.numa_policy_ok)
        fail("disabled NUMA policy semantics invalid");

    dp_domain_capacity_snapshot_t snapshot;
    if (dp_domain_runtime_get_capacity_snapshot(runtime, 0u, &snapshot) != 0)
        fail("capacity snapshot failed");
    if (snapshot.allocated_worker_cpu_utilization <= 0.0 ||
        snapshot.allocated_worker_cpu_utilization > 1.0 ||
        snapshot.guest_visible_cpu_share <= 0.0 ||
        snapshot.guest_visible_cpu_share >
            snapshot.allocated_worker_cpu_utilization + 1e-12 ||
        fabs(snapshot.cpu_capacity_utilization -
             snapshot.allocated_worker_cpu_utilization) > 1e-12)
        fail("CPU metric semantics invalid");
    if (snapshot.worker_run_ratio <= 0.0 || snapshot.worker_run_ratio > 1.0 ||
        fabs(snapshot.frequency_capacity_ratio - 0.875) > 1e-12 ||
        fabs(snapshot.host_ready_ratio - 0.925) > 1e-12)
        fail("external capacity metrics invalid");
    if (snapshot.hard_overload_events == 0u ||
        snapshot.overload_recovery_events == 0u ||
        snapshot.replay_fast_batch_commits +
                snapshot.replay_slow_batch_commits == 0u)
        fail("domain telemetry aggregation invalid");

    dp_domain_runtime_destroy(runtime);
    dp_b240_builder_free(&builder);
    free(batches);
    puts("Round 27 predictive admission/CPU/NUMA/replay metrics: PASS");
    return 0;
}
