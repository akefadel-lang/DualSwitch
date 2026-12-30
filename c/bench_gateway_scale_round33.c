#define _GNU_SOURCE
#include "dp_cpu_gateway.h"

#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t parse_size(const char *text, const char *name) {
    char *end = NULL;
    errno = 0;
    const unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value == 0u ||
        value > SIZE_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (size_t)value;
}

static int get_allowed_cpus(int **out_ids, size_t *out_count) {
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return -1;

    size_t count = 0u;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &allowed)) ++count;
    }
    if (count == 0u) return -1;

    int *ids = calloc(count, sizeof(*ids));
    if (!ids) return -1;
    size_t index = 0u;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &allowed)) ids[index++] = cpu;
    }
    *out_ids = ids;
    *out_count = count;
    return 0;
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xd100000000000000) + index;
    config->receiver_id = UINT64_C(0xd200000000000000) + index;
    config->session_id = UINT64_C(0xd300000000000000) + index;
    config->aad_flags = (uint16_t)(0xd700u + index);
    config->nonce_prefix[0] = (uint8_t)(0x51u + index);
    config->nonce_prefix[1] = 0x62u;
    config->nonce_prefix[2] = 0x73u;
    config->nonce_prefix[3] = 0x84u;
    for (size_t i = 0u; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x13u + i + index * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x43u + i + index * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x83u + i + index * 7u);
    }
}

static int build_batches(dp_b240_builder_t *builder,
                         dp_b240_packed_batch32_t *batches,
                         size_t batch_count) {
    for (size_t batch = 0u; batch < batch_count; ++batch) {
        for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
            const uint64_t sequence =
                (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            for (size_t i = 0u; i < sizeof(payload); ++i) {
                payload[i] = (uint8_t)((sequence + i * 31u) & 0xffu);
            }
            if (dp_b240_builder_build_packet(
                    builder, sequence, UINT64_C(33000000) + sequence,
                    payload, batches[batch].wire[lane]) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static void free_inputs(size_t workers,
                        dp_b240_builder_t *builders,
                        dp_b240_packed_batch32_t **batches) {
    if (builders) {
        for (size_t worker = 0u; worker < workers; ++worker) {
            dp_b240_builder_free(&builders[worker]);
        }
    }
    if (batches) {
        for (size_t worker = 0u; worker < workers; ++worker) {
            free(batches[worker]);
        }
    }
}

int main(int argc, char **argv) {
    size_t workers = 1u;
    size_t batches_per_worker = 2048u;
    if (argc > 1) workers = parse_size(argv[1], "workers");
    if (argc > 2) {
        batches_per_worker = parse_size(argv[2], "batches_per_worker");
    }
    if (argc > 3) {
        fprintf(stderr, "usage: %s [workers] [batches_per_worker]\n", argv[0]);
        return 2;
    }

    int result = 1;
    int *allowed_cpus = NULL;
    size_t allowed_count = 0u;
    dp_domain_session_spec_t *sessions = NULL;
    dp_b240_builder_t *builders = NULL;
    dp_b240_packed_batch32_t **batches = NULL;
    dp_worker_completion_t *completions = NULL;
    dp_b240_prefilter_backend_t *prefilters = NULL;
    dp_b240_gcm_backend_t *gcms = NULL;
    dp_cpu_gateway_t *gateway = NULL;

    if (get_allowed_cpus(&allowed_cpus, &allowed_count) != 0 ||
        workers > allowed_count) {
        fprintf(stderr, "workers=%zu exceeds allowed CPUs=%zu\n",
                workers, allowed_count);
        goto cleanup;
    }

    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 33u;
    domain.worker_count = workers;
    domain.max_active_workers = workers;
    domain.cpu_ids = allowed_cpus;

    sessions = calloc(workers, sizeof(*sessions));
    builders = calloc(workers, sizeof(*builders));
    batches = calloc(workers, sizeof(*batches));
    completions = calloc(workers, sizeof(*completions));
    prefilters = calloc(workers, sizeof(*prefilters));
    gcms = calloc(workers, sizeof(*gcms));
    if (!sessions || !builders || !batches || !completions ||
        !prefilters || !gcms) {
        fprintf(stderr, "allocation failure\n");
        goto cleanup;
    }

    for (size_t worker = 0u; worker < workers; ++worker) {
        make_config(&sessions[worker].config, worker);
        sessions[worker].domain_index = 0u;
        sessions[worker].worker_index = worker;
        sessions[worker].estimated_load_units = 1u;
        prefilters[worker] = DP_B240_PREFILTER_AUTO;
        gcms[worker] = DP_B240_GCM_AUTO;
        if (dp_b240_builder_init(&builders[worker],
                                 &sessions[worker].config) != 0) {
            fprintf(stderr, "builder init failure worker=%zu\n", worker);
            goto cleanup;
        }
        if (posix_memalign((void **)&batches[worker], 64u,
                           batches_per_worker * sizeof(*batches[worker])) != 0) {
            fprintf(stderr, "batch allocation failure worker=%zu\n", worker);
            goto cleanup;
        }
        if (build_batches(&builders[worker], batches[worker],
                          batches_per_worker) != 0) {
            fprintf(stderr, "packet build failure worker=%zu\n", worker);
            goto cleanup;
        }
        dp_worker_completion_init(&completions[worker]);
    }

    dp_cpu_gateway_config_t config;
    memset(&config, 0, sizeof(config));
    config.runtime.domain_count = 1u;
    config.runtime.domains = &domain;
    config.runtime.session_count = workers;
    config.runtime.ingress_capacity = 4u;
    config.runtime.completion_capacity = 8u;
    config.runtime.start_paused = 1;
    config.runtime.require_cpu_affinity = 1;
    config.runtime.require_cpu_accelerated_backends = 0;
    config.runtime.enable_backend_startup_self_test = 1;
    config.runtime.enable_safe_simd_opt_in = 1;
    config.runtime.enable_replay_jitter_metrics = 1;
    config.runtime.worker_prefilter_backends = prefilters;
    config.runtime.worker_gcm_backends = gcms;
    config.runtime.synchronized_start_delay_ns = UINT64_C(2000000);
    config.overflow_capacity = 8u;
    config.overflow_max_bytes =
        8u * batches_per_worker * sizeof(dp_b240_packed_batch32_t);
    config.overflow_default_ttl_ns = UINT64_C(1000000000);

    if (dp_cpu_gateway_create(&gateway, &config, sessions) != 0) {
        fprintf(stderr, "gateway create failure\n");
        goto cleanup;
    }

    dp_cpu_gateway_startup_status_t startup;
    if (dp_cpu_gateway_get_startup_status(gateway, &startup) != 0 ||
        !startup.all_required_affinity_ok ||
        !startup.all_worker_dispatch_consistent ||
        !startup.all_startup_self_tests_ok ||
        startup.workers_with_sessions != workers) {
        fprintf(stderr,
                "gateway startup failure affinity=%d dispatch=%d self_test=%d sessions=%zu/%zu\n",
                startup.all_required_affinity_ok,
                startup.all_worker_dispatch_consistent,
                startup.all_startup_self_tests_ok,
                startup.workers_with_sessions, workers);
        goto cleanup;
    }

    for (size_t worker = 0u; worker < workers; ++worker) {
        const dp_cpu_gateway_submit_result_t submit =
            dp_cpu_gateway_submit_span_index(
                gateway, worker, batches[worker], batches_per_worker,
                &completions[worker], (void *)(uintptr_t)(worker + 1u),
                UINT64_MAX);
        if (submit != DP_CPU_GATEWAY_ACCEPTED) {
            fprintf(stderr, "submit failure worker=%zu rc=%d\n",
                    worker, (int)submit);
            goto cleanup;
        }
    }

    dp_cpu_gateway_release(gateway);

    const size_t expected_per_worker =
        batches_per_worker * DP_B240_BATCH_WIDTH;
    for (size_t worker = 0u; worker < workers; ++worker) {
        if (dp_worker_completion_wait(&completions[worker],
                                      UINT64_C(120000000000)) != 0 ||
            completions[worker].accepted != expected_per_worker ||
            completions[worker].rejected != 0u ||
            completions[worker].error_code != 0) {
            fprintf(stderr,
                    "completion failure worker=%zu accepted=%zu rejected=%zu error=%d\n",
                    worker, completions[worker].accepted,
                    completions[worker].rejected,
                    completions[worker].error_code);
            goto cleanup;
        }
    }

    /* Finalize worker-local counters and CPU-time accounting before reading
     * the control-plane snapshot. A single span is one queue job, while the
     * hot loop only periodically publishes accepted/rejected counters; reading
     * before drain would therefore report a false zero on short runs. */
    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0) {
        fprintf(stderr, "gateway close/drain failure\n");
        goto cleanup;
    }

    dp_domain_capacity_snapshot_t snapshot;
    if (dp_cpu_gateway_get_capacity_snapshot(gateway, 0u, &snapshot) != 0 ||
        snapshot.processed_packets != workers * expected_per_worker ||
        snapshot.active_span_ns == 0u) {
        fprintf(stderr,
                "capacity snapshot failure packets=%" PRIu64 " expected=%zu span=%" PRIu64 "\n",
                snapshot.processed_packets, workers * expected_per_worker,
                snapshot.active_span_ns);
        goto cleanup;
    }

    uint64_t accepted_total = 0u;
    uint64_t rejected_total = 0u;
    for (size_t worker = 0u; worker < workers; ++worker) {
        dp_domain_worker_stats_t stats;
        if (dp_cpu_gateway_get_domain_worker_stats(
                gateway, 0u, worker, &stats) != 0) {
            fprintf(stderr, "worker stats failure worker=%zu\n", worker);
            goto cleanup;
        }
        accepted_total += stats.worker.accepted_packets;
        rejected_total += stats.worker.rejected_packets;
        printf("ROUND33_WORKER worker=%zu cpu=%d affinity=%d prefilter=%s gcm=%s "
               "packets=%" PRIu64 " thread_cpu_ms=%.6f active_ms=%.6f\n",
               worker, stats.worker.cpu_id, stats.worker.affinity_ok,
               dp_b240_prefilter_backend_name(stats.worker.prefilter_backend),
               dp_b240_gcm_backend_name(stats.worker.gcm_backend),
               stats.worker.processed_packets,
               (double)stats.worker.thread_cpu_ns / 1e6,
               (double)stats.worker.active_elapsed_ns / 1e6);
    }

    printf("ROUND33_GATEWAY_JSON {\"mode\":\"full_gateway_static_batch32\","
           "\"workers\":%zu,\"batches_per_worker\":%zu,"
           "\"packets\":%" PRIu64 ",\"accepted\":%" PRIu64 ","
           "\"rejected\":%" PRIu64 ",\"active_span_ns\":%" PRIu64 ","
           "\"start_skew_ns\":%" PRIu64 ",\"finish_skew_ns\":%" PRIu64 ","
           "\"thread_cpu_ns\":%" PRIu64 ",\"effective_cores\":%.9f,"
           "\"active_concurrency\":%.9f,\"wire_gbps\":%.9f,"
           "\"gbps_per_effective_core\":%.9f,\"load_cv\":%.9f,"
           "\"processed_load_cv\":%.9f,\"batch16_workers\":%zu,"
           "\"batch32_workers\":%zu,\"sha_ni_workers\":%zu,"
           "\"scalar_workers\":%zu,\"openssl_evp_workers\":%zu,"
           "\"vaes_mb16_workers\":%zu,\"fallback_workers\":%zu,"
           "\"startup_self_test_workers\":%zu,\"overflow_pending\":%zu}\n",
           workers, batches_per_worker, snapshot.processed_packets,
           accepted_total, rejected_total, snapshot.active_span_ns,
           snapshot.start_skew_ns, snapshot.finish_skew_ns,
           snapshot.thread_cpu_ns, snapshot.effective_cores,
           snapshot.active_concurrency, snapshot.observed_gbps,
           snapshot.gbps_per_effective_core, snapshot.load_cv,
           snapshot.processed_load_cv, startup.batch16_workers,
           startup.batch32_workers, startup.sha_ni_workers,
           startup.scalar_workers, startup.openssl_evp_workers,
           startup.vaes_mb16_workers,
           startup.explicit_prefilter_fallback_workers +
               startup.explicit_gcm_fallback_workers,
           startup.startup_self_test_ok_workers,
           dp_cpu_gateway_pending_overflow(gateway));

    if (accepted_total != snapshot.processed_packets || rejected_total != 0u ||
        dp_cpu_gateway_pending_overflow(gateway) != 0u) {
        fprintf(stderr, "summary invariant failure\n");
        goto cleanup;
    }

    result = 0;

cleanup:
    if (gateway) dp_cpu_gateway_destroy(gateway);
    free_inputs(workers, builders, batches);
    free(gcms);
    free(prefilters);
    free(completions);
    free(batches);
    free(builders);
    free(sessions);
    free(allowed_cpus);
    return result;
}
