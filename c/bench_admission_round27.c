#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TOTAL_BATCHES 1024u
#define CHUNK_BATCHES 8u
#define JOB_COUNT (TOTAL_BATCHES / CHUNK_BATCHES)

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x9100000000000001);
    config->receiver_id = UINT64_C(0x9200000000000001);
    config->session_id = UINT64_C(0x9300000000000001);
    config->aad_flags = 0x9701u;
    config->nonce_prefix[0] = 0xa1u;
    config->nonce_prefix[1] = 0xb2u;
    config->nonce_prefix[2] = 0xc3u;
    config->nonce_prefix[3] = 0xd4u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i);
        config->hmac_key_a[i] = (uint8_t)(0x30u + i);
        config->hmac_key_b[i] = (uint8_t)(0x70u + i);
    }
}

static int run_mode(int predictive) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = predictive ? 271u : 270u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;
    int cpu = 0;
    domain.cpu_ids = &cpu;

    dp_domain_session_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    make_config(&spec.config);
    spec.domain_index = 0u;
    spec.worker_index = 0u;
    spec.estimated_load_units = 1u;

    dp_b240_builder_t builder;
    memset(&builder, 0, sizeof(builder));
    if (dp_b240_builder_init(&builder, &spec.config) != 0) return 1;

    dp_b240_packed_batch32_t *batches = NULL;
    if (posix_memalign((void **)&batches, 64u,
                       TOTAL_BATCHES * sizeof(*batches)) != 0)
        return 1;
    for (size_t batch = 0; batch < TOTAL_BATCHES; ++batch) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            const uint64_t sequence =
                (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
            for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
                payload[i] = (uint8_t)((i * 29u + sequence) & 0xffu);
            if (dp_b240_builder_build_packet(
                    &builder, sequence, UINT64_C(5000000) + sequence,
                    payload, batches[batch].wire[lane]) != 0)
                return 1;
        }
    }

    dp_worker_completion_t *completions =
        calloc(JOB_COUNT, sizeof(*completions));
    if (!completions) return 1;
    for (size_t i = 0; i < JOB_COUNT; ++i)
        dp_worker_completion_init(&completions[i]);

    const uint64_t calibrated_service[1] = {UINT64_C(9000)};
    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = 1u;
    config.domains = &domain;
    config.session_count = 1u;
    config.ingress_capacity = 64u;
    config.completion_capacity = 256u;
    config.start_paused = 0;
    config.enable_safe_simd_opt_in = 1;
    config.worker_service_ns_per_batch = calibrated_service;
    config.admission_high_water_percent = 90u;
    if (predictive) {
        config.admission_soft_queue_wait_ns = UINT64_C(250000);
        config.admission_hard_queue_wait_ns = UINT64_C(500000);
        config.admission_recovery_queue_wait_ns = UINT64_C(150000);
        config.admission_forecast_horizon_ns = UINT64_C(250000);
        config.admission_default_service_ns_per_batch = UINT64_C(9000);
    }

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, &spec) != 0) return 1;

    uint64_t overload_retries = 0u;
    const uint64_t start_ns = now_ns();
    for (size_t job = 0; job < JOB_COUNT; ++job) {
        for (;;) {
            const dp_worker_submit_result_t rc =
                dp_domain_runtime_submit_span_index(
                    runtime, 0u, &batches[job * CHUNK_BATCHES],
                    CHUNK_BATCHES, &completions[job],
                    (void *)(uintptr_t)(job + 1u));
            if (rc == DP_WORKER_SUBMIT_OK) break;
            if (rc != DP_WORKER_SUBMIT_OVERLOADED &&
                rc != DP_WORKER_SUBMIT_QUEUE_FULL)
                return 1;
            ++overload_retries;
            sched_yield();
        }
    }
    for (size_t job = 0; job < JOB_COUNT; ++job) {
        if (dp_worker_completion_wait(&completions[job],
                                      UINT64_C(30000000000)) != 0)
            return 1;
    }
    const uint64_t end_ns = now_ns();

    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime, UINT64_C(5000000000)) != 0)
        return 1;
    dp_domain_capacity_snapshot_t snapshot;
    if (dp_domain_runtime_get_capacity_snapshot(runtime, 0u, &snapshot) != 0)
        return 1;
    const double gbps = end_ns > start_ns
        ? (double)TOTAL_BATCHES * DP_B240_BATCH_WIDTH * DP_PACKET_LEN * 8.0 /
          (double)(end_ns - start_ns)
        : 0.0;
    printf("round27_admission mode=%s Gbps=%.3f max_queue_wait_us=%.3f "
           "max_predicted_wait_us=%.3f max_forecast_wait_us=%.3f "
           "soft=%llu hard=%llu recoveries=%llu retries=%llu\n",
           predictive ? "predictive" : "descriptor",
           gbps, (double)snapshot.max_queue_wait_ns / 1e3,
           (double)snapshot.max_predicted_queue_wait_ns / 1e3,
           (double)snapshot.max_forecast_queue_wait_ns / 1e3,
           (unsigned long long)snapshot.soft_overload_events,
           (unsigned long long)snapshot.hard_overload_events,
           (unsigned long long)snapshot.overload_recovery_events,
           (unsigned long long)overload_retries);

    dp_domain_runtime_destroy(runtime);
    dp_b240_builder_free(&builder);
    free(completions);
    free(batches);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1) {
        if (run_mode(0) != 0 || run_mode(1) != 0) return 1;
        return 0;
    }
    if (argc != 2) return 2;
    if (strcmp(argv[1], "descriptor") == 0) return run_mode(0);
    if (strcmp(argv[1], "predictive") == 0) return run_mode(1);
    return 2;
}
