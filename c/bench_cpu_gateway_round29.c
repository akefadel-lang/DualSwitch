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
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) ++count;
    if (count == 0u) return -1;
    int *ids = calloc(count, sizeof(*ids));
    if (!ids) return -1;
    count = 0u;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) ids[count++] = cpu;
    *out_ids = ids;
    *out_count = count;
    return 0;
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xc100000000000000) + index;
    config->receiver_id = UINT64_C(0xc200000000000000) + index;
    config->session_id = UINT64_C(0xc300000000000000) + index;
    config->aad_flags = (uint16_t)(0xc700u + index);
    config->nonce_prefix[0] = (uint8_t)(0x31u + index);
    config->nonce_prefix[1] = 0x42u;
    config->nonce_prefix[2] = 0x53u;
    config->nonce_prefix[3] = 0x64u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x11u + i + index * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x41u + i + index * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x81u + i + index * 7u);
    }
}

static int build_batches(dp_b240_builder_t *builder,
                         dp_b240_packed_batch32_t *batches,
                         size_t batch_count) {
    for (size_t batch = 0; batch < batch_count; ++batch) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
            const uint64_t sequence =
                (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            for (size_t i = 0; i < sizeof(payload); ++i)
                payload[i] = (uint8_t)((sequence + i * 29u) & 0xffu);
            if (dp_b240_builder_build_packet(
                    builder, sequence, UINT64_C(9000000) + sequence,
                    payload, batches[batch].wire[lane]) != 0)
                return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    size_t workers = 4u;
    size_t batches_per_worker = 1024u;
    if (argc > 1) workers = parse_size(argv[1], "workers");
    if (argc > 2) batches_per_worker = parse_size(argv[2], "batches_per_worker");
    if (argc > 3) {
        fprintf(stderr, "usage: %s [workers] [batches_per_worker]\n", argv[0]);
        return 2;
    }

    int *allowed_cpus = NULL;
    size_t allowed_count = 0u;
    if (get_allowed_cpus(&allowed_cpus, &allowed_count) != 0 ||
        workers > allowed_count) {
        fprintf(stderr, "workers=%zu exceeds allowed CPUs=%zu\n",
                workers, allowed_count);
        free(allowed_cpus);
        return 2;
    }

    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 29u;
    domain.worker_count = workers;
    domain.max_active_workers = workers;
    domain.cpu_ids = allowed_cpus;

    dp_domain_session_spec_t *sessions = calloc(workers, sizeof(*sessions));
    dp_b240_builder_t *builders = calloc(workers, sizeof(*builders));
    dp_b240_packed_batch32_t **batches = calloc(workers, sizeof(*batches));
    dp_worker_completion_t *completions = calloc(workers, sizeof(*completions));
    dp_b240_prefilter_backend_t *prefilters = calloc(workers, sizeof(*prefilters));
    dp_b240_gcm_backend_t *gcms = calloc(workers, sizeof(*gcms));
    if (!sessions || !builders || !batches || !completions ||
        !prefilters || !gcms) {
        fprintf(stderr, "allocation failure\n");
        return 1;
    }

    for (size_t worker = 0; worker < workers; ++worker) {
        make_config(&sessions[worker].config, worker);
        sessions[worker].domain_index = 0u;
        sessions[worker].worker_index = worker;
        sessions[worker].estimated_load_units = 1u;
        prefilters[worker] = DP_B240_PREFILTER_BATCH32;
        gcms[worker] = DP_B240_GCM_VAES_MB16;
        if (dp_b240_builder_init(&builders[worker],
                                 &sessions[worker].config) != 0 ||
            posix_memalign((void **)&batches[worker], 64u,
                           batches_per_worker * sizeof(*batches[worker])) != 0 ||
            build_batches(&builders[worker], batches[worker],
                          batches_per_worker) != 0) {
            fprintf(stderr, "builder/batch failure worker=%zu\n", worker);
            return 1;
        }
        dp_worker_completion_init(&completions[worker]);
    }

    dp_cpu_gateway_config_t config;
    memset(&config, 0, sizeof(config));
    config.runtime.domain_count = 1u;
    config.runtime.domains = &domain;
    config.runtime.session_count = workers;
    config.runtime.ingress_capacity = 2u;
    config.runtime.completion_capacity = 8u;
    config.runtime.start_paused = 1;
    config.runtime.require_cpu_affinity = 1;
    config.runtime.require_cpu_accelerated_backends = 1;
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

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, sessions) != 0) {
        fprintf(stderr, "gateway create failure\n");
        return 1;
    }

    dp_cpu_gateway_startup_status_t startup;
    if (dp_cpu_gateway_get_startup_status(gateway, &startup) != 0 ||
        !startup.cpu_accelerated_ready ||
        !startup.all_required_affinity_ok ||
        !startup.all_worker_dispatch_consistent ||
        !startup.all_startup_self_tests_ok) {
        fprintf(stderr, "gateway startup dispatch/affinity failure\n");
        return 1;
    }
    printf("startup workers=%zu affinity=%zu/%zu batch16=%zu batch32=%zu "
           "vaes=%zu scalar=%zu shani=%zu fallback=%zu dispatch_mismatch=%zu "
           "self_test=%zu/%zu\n",
           startup.workers_with_sessions, startup.affinity_ok_workers,
           startup.affinity_requested_workers, startup.batch16_workers,
           startup.batch32_workers, startup.vaes_mb16_workers,
           startup.scalar_workers, startup.sha_ni_workers,
           startup.explicit_prefilter_fallback_workers +
               startup.explicit_gcm_fallback_workers,
           startup.dispatch_mismatch_workers,
           startup.startup_self_test_ok_workers,
           startup.workers_with_sessions);

    for (size_t worker = 0; worker < workers; ++worker) {
        const dp_cpu_gateway_submit_result_t rc =
            dp_cpu_gateway_submit_span_index(
                gateway, worker, batches[worker], batches_per_worker,
                &completions[worker], (void *)(uintptr_t)(worker + 1u),
                UINT64_MAX);
        if (rc != DP_CPU_GATEWAY_ACCEPTED) {
            fprintf(stderr, "submit failure worker=%zu rc=%d\n",
                    worker, (int)rc);
            return 1;
        }
    }

    dp_cpu_gateway_release(gateway);
    const size_t expected_per_worker =
        batches_per_worker * DP_B240_BATCH_WIDTH;
    for (size_t worker = 0; worker < workers; ++worker) {
        if (dp_worker_completion_wait(&completions[worker],
                                      UINT64_C(60000000000)) != 0 ||
            completions[worker].accepted != expected_per_worker ||
            completions[worker].rejected != 0u) {
            fprintf(stderr,
                    "completion failure worker=%zu accepted=%zu rejected=%zu error=%d\n",
                    worker, completions[worker].accepted,
                    completions[worker].rejected,
                    completions[worker].error_code);
            return 1;
        }
    }

    dp_domain_capacity_snapshot_t snapshot;
    if (dp_cpu_gateway_get_capacity_snapshot(gateway, 0u, &snapshot) != 0 ||
        snapshot.processed_packets != workers * expected_per_worker ||
        snapshot.active_span_ns == 0u) {
        fprintf(stderr, "capacity snapshot failure\n");
        return 1;
    }

    dp_domain_worker_stats_t worker0;
    if (dp_cpu_gateway_get_domain_worker_stats(gateway, 0u, 0u,
                                                &worker0) != 0) {
        fprintf(stderr, "worker stats failure\n");
        return 1;
    }

    printf("DualSwitch Round29 CPU gateway full receiver\n");
    printf("workers=%zu batches_per_worker=%zu packets=%" PRIu64
           " active_span_ms=%.6f mpps=%.6f wire_gbps=%.6f "
           "effective_cores=%.6f prefilter=%s gcm=%s overflow_pending=%zu\n",
           workers, batches_per_worker, snapshot.processed_packets,
           (double)snapshot.active_span_ns / 1e6,
           (double)snapshot.processed_packets * 1000.0 /
               (double)snapshot.active_span_ns,
           snapshot.observed_gbps, snapshot.effective_cores,
           dp_b240_prefilter_backend_name(worker0.worker.prefilter_backend),
           dp_b240_gcm_backend_name(worker0.worker.gcm_backend),
           dp_cpu_gateway_pending_overflow(gateway));

    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0) {
        fprintf(stderr, "gateway close/drain failure\n");
        return 1;
    }
    dp_cpu_gateway_destroy(gateway);

    for (size_t worker = 0; worker < workers; ++worker) {
        dp_b240_builder_free(&builders[worker]);
        free(batches[worker]);
    }
    free(gcms);
    free(prefilters);
    free(completions);
    free(batches);
    free(builders);
    free(sessions);
    free(allowed_cpus);
    return 0;
}
