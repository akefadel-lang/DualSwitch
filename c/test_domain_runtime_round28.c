#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TEST_BATCHES 4u

static void fail(const char *message) {
    fprintf(stderr, "Round 28 failure: %s\n", message);
    exit(1);
}

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xa100000000000001);
    config->receiver_id = UINT64_C(0xa200000000000001);
    config->session_id = UINT64_C(0xa300000000000001);
    config->aad_flags = 0xa701u;
    config->nonce_prefix[0] = 0x11u;
    config->nonce_prefix[1] = 0x22u;
    config->nonce_prefix[2] = 0x33u;
    config->nonce_prefix[3] = 0x44u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i);
        config->hmac_key_a[i] = (uint8_t)(0x40u + i);
        config->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static void build_batch(dp_b240_builder_t *builder, uint64_t first_sequence,
                        dp_b240_packed_batch32_t *batch) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        const uint64_t sequence = first_sequence + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[i] = (uint8_t)((sequence + i * 31u) & 0xffu);
        if (dp_b240_builder_build_packet(
                builder, sequence, UINT64_C(6000000) + sequence,
                payload, batch->wire[lane]) != 0)
            fail("packet build failed");
    }
}

static void test_observer_state_machine(void) {
    dp_host_health_config_t config;
    memset(&config, 0, sizeof(config));
    config.allocated_workers = 1u;
    config.minimum_ratio_ppm = 250000u;
    config.degraded_ratio_ppm = 750000u;
    config.critical_ratio_ppm = 500000u;
    config.recovery_ratio_ppm = 850000u;
    config.degraded_samples = 1u;
    config.critical_samples = 1u;
    config.recovery_samples = 1u;
    config.ewma_shift = 1u;

    dp_host_health_observer_t observer;
    if (dp_host_health_init(&observer, &config) != 0)
        fail("observer init failed");

    dp_host_health_sample_t sample;
    memset(&sample, 0, sizeof(sample));
    sample.sample_time_ns = UINT64_C(1000000000);
    if (dp_host_health_update(&observer, &sample) != 0)
        fail("observer baseline failed");

    sample.sample_time_ns += UINT64_C(1000000000);
    sample.cumulative_thread_cpu_ns += UINT64_C(250000000);
    sample.cumulative_busy_wall_ns += UINT64_C(1000000000);
    sample.cumulative_processed_packets += DP_B240_BATCH_WIDTH;
    if (dp_host_health_update(&observer, &sample) != 1)
        fail("observer degraded sample failed");
    if (dp_host_health_state(&observer) != DP_HOST_HEALTH_DEGRADED)
        fail("observer did not enter DEGRADED");

    sample.sample_time_ns += UINT64_C(1000000000);
    sample.cumulative_thread_cpu_ns += UINT64_C(250000000);
    sample.cumulative_busy_wall_ns += UINT64_C(1000000000);
    sample.cumulative_processed_packets += DP_B240_BATCH_WIDTH;
    if (dp_host_health_update(&observer, &sample) != 1)
        fail("observer critical sample failed");
    if (dp_host_health_state(&observer) != DP_HOST_HEALTH_CRITICAL)
        fail("observer did not enter CRITICAL");

    for (unsigned i = 0; i < 4u; ++i) {
        sample.sample_time_ns += UINT64_C(1000000000);
        sample.cumulative_thread_cpu_ns += UINT64_C(1000000000);
        sample.cumulative_busy_wall_ns += UINT64_C(1000000000);
        sample.cumulative_processed_packets += DP_B240_BATCH_WIDTH;
        if (dp_host_health_update(&observer, &sample) != 1)
            fail("observer recovery sample failed");
    }
    if (dp_host_health_state(&observer) != DP_HOST_HEALTH_HEALTHY)
        fail("observer did not recover to HEALTHY");

    const uint64_t valid_time = sample.sample_time_ns;
    dp_host_health_sample_t invalid = sample;
    invalid.sample_time_ns -= UINT64_C(1);
    invalid.cumulative_thread_cpu_ns = 0u;
    if (dp_host_health_update(&observer, &invalid) != -1)
        fail("regressed observer sample was not rejected");
    if (dp_host_health_state(&observer) != DP_HOST_HEALTH_HEALTHY)
        fail("invalid observer sample changed health state");

    sample.sample_time_ns = valid_time + UINT64_C(1000000000);
    sample.cumulative_thread_cpu_ns += UINT64_C(1000000000);
    sample.cumulative_busy_wall_ns += UINT64_C(1000000000);
    sample.cumulative_processed_packets += DP_B240_BATCH_WIDTH;
    if (dp_host_health_update(&observer, &sample) != 1)
        fail("valid sample after rejection did not retain baseline");

    dp_host_health_snapshot_t snapshot;
    if (dp_host_health_get_snapshot(&observer, &snapshot) != 0 ||
        snapshot.state_transitions < 4u ||
        snapshot.sample_count != 7u ||
        snapshot.invalid_sample_count != 1u ||
        snapshot.health_ratio < 0.85)
        fail("observer telemetry invalid");
}

int main(void) {
    test_observer_state_machine();

    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 28u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;

    dp_domain_session_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    make_config(&spec.config);
    spec.domain_index = 0u;
    spec.worker_index = 0u;
    spec.estimated_load_units = 1u;

    dp_b240_builder_t builder;
    memset(&builder, 0, sizeof(builder));
    if (dp_b240_builder_init(&builder, &spec.config) != 0)
        fail("builder init failed");

    dp_b240_packed_batch32_t *batches = NULL;
    if (posix_memalign((void **)&batches, 64u,
                       TEST_BATCHES * sizeof(*batches)) != 0)
        fail("batch allocation failed");
    for (size_t i = 0; i < TEST_BATCHES; ++i)
        build_batch(&builder, i * DP_B240_BATCH_WIDTH + 1u, &batches[i]);

    const uint64_t calibrated_service[1] = {UINT64_C(1000)};
    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = 1u;
    config.domains = &domain;
    config.session_count = 1u;
    config.ingress_capacity = 8u;
    config.completion_capacity = 8u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.worker_service_ns_per_batch = calibrated_service;
    config.admission_default_service_ns_per_batch = UINT64_C(2000);
    config.admission_soft_queue_wait_ns = UINT64_C(7000);
    config.admission_hard_queue_wait_ns = UINT64_C(10000);
    config.admission_recovery_queue_wait_ns = UINT64_C(5000);
    config.enable_host_health_observer = 1;
    config.enable_host_health_auto_sample = 0;
    config.host_health_config.minimum_ratio_ppm = 250000u;
    config.host_health_config.degraded_ratio_ppm = 750000u;
    config.host_health_config.critical_ratio_ppm = 500000u;
    config.host_health_config.recovery_ratio_ppm = 850000u;
    config.host_health_config.degraded_samples = 1u;
    config.host_health_config.critical_samples = 1u;
    config.host_health_config.recovery_samples = 1u;
    config.host_health_config.ewma_shift = 1u;
    config.synchronized_start_delay_ns = UINT64_MAX;

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, &spec) != 0)
        fail("runtime create failed");

    size_t domain_before = SIZE_MAX, worker_before = SIZE_MAX;
    size_t local_before = SIZE_MAX;
    if (dp_domain_runtime_session_route(runtime, 0u, &domain_before,
                                        &worker_before, &local_before) != 0)
        fail("initial route lookup failed");

    dp_host_health_sample_t health;
    memset(&health, 0, sizeof(health));
    health.sample_time_ns = UINT64_C(1000000000);
    if (dp_domain_runtime_observe_health_sample(runtime, 0u, &health) != 0)
        fail("runtime health baseline failed");
    for (unsigned i = 0; i < 2u; ++i) {
        health.sample_time_ns += UINT64_C(1000000000);
        health.cumulative_thread_cpu_ns += UINT64_C(250000000);
        health.cumulative_busy_wall_ns += UINT64_C(1000000000);
        health.cumulative_processed_packets += DP_B240_BATCH_WIDTH;
        if (dp_domain_runtime_observe_health_sample(runtime, 0u,
                                                    &health) != 1)
            fail("runtime health sample failed");
    }

    dp_host_health_snapshot_t health_snapshot;
    if (dp_domain_runtime_get_health_snapshot(runtime, 0u,
                                              &health_snapshot) != 0 ||
        health_snapshot.state != DP_HOST_HEALTH_CRITICAL ||
        health_snapshot.health_ratio >= 0.50)
        fail("runtime health state invalid");

    dp_worker_completion_t first_completion;
    dp_worker_completion_init(&first_completion);
    if (dp_domain_runtime_submit_span_index(
            runtime, 0u, batches, 3u, &first_completion,
            (void *)(uintptr_t)1u) != DP_WORKER_SUBMIT_OK)
        fail("initial span rejected");

    if (dp_domain_runtime_submit_index(
            runtime, 0u, &batches[3], NULL,
            (void *)(uintptr_t)2u) != DP_WORKER_SUBMIT_OVERLOADED)
        fail("health-aware admission did not reject early");

    dp_domain_worker_stats_t overloaded;
    if (dp_domain_runtime_get_worker_stats(runtime, 0u, 0u,
                                           &overloaded) != 0 ||
        overloaded.base_service_ns_per_batch != UINT64_C(2000) ||
        overloaded.risk_adjusted_service_ns_per_batch <=
            overloaded.base_service_ns_per_batch ||
        overloaded.health_hard_overload_events == 0u)
        fail("health-aware admission telemetry invalid");

    size_t domain_after = SIZE_MAX, worker_after = SIZE_MAX;
    size_t local_after = SIZE_MAX;
    if (dp_domain_runtime_session_route(runtime, 0u, &domain_after,
                                        &worker_after, &local_after) != 0 ||
        domain_before != domain_after || worker_before != worker_after ||
        local_before != local_after)
        fail("health update changed immutable session route");

    dp_domain_runtime_release(runtime);
    if (dp_worker_completion_wait(&first_completion,
                                  UINT64_C(10000000000)) != 0 ||
        first_completion.accepted != 3u * DP_B240_BATCH_WIDTH)
        fail("initial span completion failed");

    dp_worker_completion_t retry_completion;
    dp_worker_completion_init(&retry_completion);
    if (dp_domain_runtime_submit_index(
            runtime, 0u, &batches[3], &retry_completion,
            (void *)(uintptr_t)3u) != DP_WORKER_SUBMIT_OK)
        fail("rejected sequence did not recover after drain");
    if (dp_worker_completion_wait(&retry_completion,
                                  UINT64_C(10000000000)) != 0 ||
        retry_completion.accepted != DP_B240_BATCH_WIDTH)
        fail("rejected sequence was incorrectly committed");

    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime,
                                      UINT64_C(5000000000)) != 0)
        fail("runtime did not drain");

    dp_domain_capacity_snapshot_t capacity;
    if (dp_domain_runtime_get_capacity_snapshot(runtime, 0u, &capacity) != 0 ||
        capacity.health_state != DP_HOST_HEALTH_CRITICAL ||
        capacity.health_hard_overload_events == 0u ||
        capacity.overload_recovery_events == 0u ||
        capacity.max_risk_adjusted_service_ns_per_batch <=
            capacity.max_base_service_ns_per_batch)
        fail("Round 28 capacity telemetry invalid");

    dp_domain_runtime_destroy(runtime);

    /* The automatic observer must sample idle workers without degrading them,
     * and destruction must interrupt the sampler instead of waiting for a
     * potentially long configured interval. */
    dp_domain_runtime_config_t auto_config = config;
    auto_config.enable_host_health_auto_sample = 1;
    auto_config.host_health_sample_interval_ns = UINT64_C(1000000);
    auto_config.admission_soft_queue_wait_ns = 0u;
    auto_config.admission_hard_queue_wait_ns = 0u;
    auto_config.admission_recovery_queue_wait_ns = 0u;
    dp_domain_runtime_t *auto_runtime = NULL;
    if (dp_domain_runtime_create(&auto_runtime, &auto_config, &spec) != 0)
        fail("automatic observer runtime create failed");
    struct timespec auto_wait = {0, 15000000};
    (void)nanosleep(&auto_wait, NULL);
    dp_host_health_snapshot_t auto_snapshot;
    if (dp_domain_runtime_get_health_snapshot(auto_runtime, 0u,
                                              &auto_snapshot) != 0 ||
        auto_snapshot.sample_count == 0u ||
        auto_snapshot.idle_sample_count == 0u ||
        auto_snapshot.state != DP_HOST_HEALTH_HEALTHY)
        fail("automatic idle observer telemetry invalid");
    dp_domain_runtime_destroy(auto_runtime);

    dp_b240_builder_free(&builder);
    free(batches);
    puts("Round 28 rolling health/admission/session/replay invariants: PASS");
    return 0;
}
