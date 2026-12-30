#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WEIGHTED_WORKERS 3u
#define WEIGHTED_SESSIONS 6u

static void fail(const char *message) {
    fprintf(stderr, "Round 26 failure: %s\n", message);
    exit(1);
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x6100000000000000) + index;
    config->receiver_id = UINT64_C(0x6200000000000000) + index;
    config->session_id = UINT64_C(0x6300000000000000) + index;
    config->aad_flags = (uint16_t)(0x6600u + index);
    config->nonce_prefix[0] = (uint8_t)(0x50u + index);
    config->nonce_prefix[1] = 0x71u;
    config->nonce_prefix[2] = 0x82u;
    config->nonce_prefix[3] = 0x93u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i + index * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x30u + i + index * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x70u + i + index * 7u);
    }
}

static void build_batch(dp_b240_builder_t *builder, size_t session_index,
                        uint64_t first_sequence,
                        dp_b240_packed_batch32_t *batch) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        const uint64_t sequence = first_sequence + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[i] = (uint8_t)((i * 19u + session_index * 11u + sequence) & 0xffu);
        if (dp_b240_builder_build_packet(
                builder, sequence, UINT64_C(2000000) + sequence,
                payload, batch->wire[lane]) != 0)
            fail("packet build failed");
    }
}

static size_t drain_events(dp_domain_runtime_t *runtime, size_t workers,
                           size_t expected) {
    size_t seen = 0u;
    for (size_t worker = 0; worker < workers; ++worker) {
        dp_domain_completion_event_t event;
        while (dp_domain_runtime_poll_completion(runtime, 0u, worker,
                                                  &event) == 1)
            ++seen;
    }
    if (seen != expected) fail("completion event count mismatch");
    return seen;
}

static void test_weighted_distribution_and_jitter(void) {
    const uint32_t weights[WEIGHTED_SESSIONS] = {8u, 4u, 4u, 2u, 2u, 2u};
    const uint32_t capacities[WEIGHTED_WORKERS] = {2u, 1u, 1u};
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 7u;
    domain.worker_count = WEIGHTED_WORKERS;
    domain.max_active_workers = WEIGHTED_WORKERS;

    dp_domain_session_spec_t specs[WEIGHTED_SESSIONS];
    dp_b240_builder_t builders[WEIGHTED_SESSIONS];
    dp_b240_packed_batch32_t batches[WEIGHTED_SESSIONS];
    dp_worker_completion_t completions[WEIGHTED_SESSIONS];
    memset(specs, 0, sizeof(specs));
    memset(builders, 0, sizeof(builders));
    for (size_t i = 0; i < WEIGHTED_SESSIONS; ++i) {
        make_config(&specs[i].config, i);
        specs[i].domain_index = DP_DOMAIN_AUTO;
        specs[i].worker_index = DP_DOMAIN_WORKER_AUTO;
        specs[i].estimated_load_units = weights[i];
        if (dp_b240_builder_init(&builders[i], &specs[i].config) != 0)
            fail("builder init failed");
        build_batch(&builders[i], i, 1u, &batches[i]);
        dp_worker_completion_init(&completions[i]);
    }

    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = 1u;
    config.domains = &domain;
    config.session_count = WEIGHTED_SESSIONS;
    config.ingress_capacity = 8u;
    config.completion_capacity = 16u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.worker_capacity_units = capacities;
    config.synchronized_start_delay_ns = UINT64_C(3000000);

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, specs) != 0)
        fail("weighted runtime create failed");

    double min_normalized = 1e30;
    double max_normalized = 0.0;
    size_t route_count[WEIGHTED_WORKERS] = {0u, 0u, 0u};
    for (size_t i = 0; i < WEIGHTED_SESSIONS; ++i) {
        size_t domain_index = 0u, worker_index = 0u;
        if (dp_domain_runtime_session_route(runtime, i, &domain_index,
                                            &worker_index, NULL) != 0 ||
            domain_index != 0u || worker_index >= WEIGHTED_WORKERS)
            fail("weighted route invalid");
        ++route_count[worker_index];
    }
    for (size_t worker = 0; worker < WEIGHTED_WORKERS; ++worker) {
        dp_domain_worker_stats_t stats;
        if (dp_domain_runtime_get_worker_stats(runtime, 0u, worker, &stats) != 0)
            fail("weighted stats failed");
        const double normalized = (double)stats.assigned_load_units /
                                  (double)stats.capacity_units;
        if (normalized < min_normalized) min_normalized = normalized;
        if (normalized > max_normalized) max_normalized = normalized;
        if (route_count[worker] == 0u) fail("weighted route left idle worker");
    }
    if (max_normalized - min_normalized > 1.01)
        fail("weighted normalized load spread too large");

    for (size_t i = 0; i < WEIGHTED_SESSIONS; ++i) {
        const dp_worker_submit_result_t submit_rc =
            dp_domain_runtime_submit_index(runtime, i, &batches[i],
                                           &completions[i],
                                           (void *)(uintptr_t)(i + 1u));
        if (submit_rc != DP_WORKER_SUBMIT_OK) {
            fprintf(stderr, "weighted submit i=%zu rc=%d\n", i, (int)submit_rc);
            fail("weighted submit failed");
        }
    }
    dp_domain_runtime_release(runtime);
    for (size_t i = 0; i < WEIGHTED_SESSIONS; ++i) {
        if (dp_worker_completion_wait(&completions[i], UINT64_C(5000000000)) != 0 ||
            completions[i].accepted != DP_B240_BATCH_WIDTH)
            fail("weighted completion failed");
    }
    drain_events(runtime, WEIGHTED_WORKERS, WEIGHTED_SESSIONS);
    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime, UINT64_C(5000000000)) != 0)
        fail("weighted runtime did not drain");

    dp_domain_capacity_snapshot_t snapshot;
    if (dp_domain_runtime_get_capacity_snapshot(runtime, 0u, &snapshot) != 0)
        fail("capacity snapshot failed");
    if (snapshot.processed_packets != WEIGHTED_SESSIONS * DP_B240_BATCH_WIDTH ||
        snapshot.observed_gbps <= 0.0)
        fail("capacity accounting invalid");
    if (snapshot.load_cv >= 0.11)
        fail("weighted load CV too high");
    if (snapshot.start_skew_ns > UINT64_C(100000000))
        fail("synchronized start skew unexpectedly high");
    if (snapshot.max_queue_wait_ns == 0u || snapshot.max_service_jitter_ns == 0u)
        fail("jitter telemetry was not populated");

    dp_domain_runtime_destroy(runtime);
    for (size_t i = 0; i < WEIGHTED_SESSIONS; ++i)
        dp_b240_builder_free(&builders[i]);
}

static void test_admission_capacity_gate(void) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 9u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;

    dp_domain_session_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    make_config(&spec.config, 100u);
    spec.domain_index = 0u;
    spec.worker_index = 0u;
    spec.estimated_load_units = 1u;

    dp_b240_builder_t builder;
    memset(&builder, 0, sizeof(builder));
    if (dp_b240_builder_init(&builder, &spec.config) != 0)
        fail("admission builder init failed");
    dp_b240_packed_batch32_t batches[3];
    build_batch(&builder, 100u, 1u, &batches[0]);
    build_batch(&builder, 100u, 33u, &batches[1]);
    build_batch(&builder, 100u, 65u, &batches[2]);

    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = 1u;
    config.domains = &domain;
    config.session_count = 1u;
    config.ingress_capacity = 4u;
    config.completion_capacity = 4u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.admission_high_water_percent = 50u;

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, &spec) != 0)
        fail("admission runtime create failed");
    dp_worker_completion_t first, second;
    dp_worker_completion_init(&first);
    dp_worker_completion_init(&second);
    if (dp_domain_runtime_submit_index(runtime, 0u, &batches[0], &first,
                                       (void *)1) != DP_WORKER_SUBMIT_OK ||
        dp_domain_runtime_submit_index(runtime, 0u, &batches[1], &second,
                                       (void *)2) != DP_WORKER_SUBMIT_OK)
        fail("admission accepted jobs failed");
    if (dp_domain_runtime_submit_index(runtime, 0u, &batches[2], NULL,
                                       (void *)3) != DP_WORKER_SUBMIT_OVERLOADED)
        fail("admission high-water gate did not reject overload");

    dp_domain_runtime_release(runtime);
    if (dp_worker_completion_wait(&first, UINT64_C(5000000000)) != 0 ||
        dp_worker_completion_wait(&second, UINT64_C(5000000000)) != 0)
        fail("admission completion failed");
    drain_events(runtime, 1u, 2u);
    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime, UINT64_C(5000000000)) != 0)
        fail("admission runtime did not drain");
    dp_domain_runtime_destroy(runtime);
    dp_b240_builder_free(&builder);
}

int main(void) {
    test_weighted_distribution_and_jitter();
    test_admission_capacity_gate();
    puts("Round 26 jitter/load/throughput/capacity runtime: PASS");
    return 0;
}
