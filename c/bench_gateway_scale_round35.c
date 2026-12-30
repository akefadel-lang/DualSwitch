#define _GNU_SOURCE
#include "dp_cpu_gateway.h"

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t parse_positive(const char *text, const char *name) {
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

static size_t parse_nonnegative(const char *text, const char *name) {
    char *end = NULL;
    errno = 0;
    const unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value > SIZE_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (size_t)value;
}

static int get_allowed_cpus(int **out_ids, size_t *out_count,
                            cpu_set_t *out_original) {
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return -1;
    if (out_original) *out_original = allowed;
    size_t count = 0u;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) ++count;
    if (count == 0u) return -1;
    int *ids = calloc(count, sizeof(*ids));
    if (!ids) return -1;
    size_t index = 0u;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) ids[index++] = cpu;
    *out_ids = ids;
    *out_count = count;
    return 0;
}


static int parse_csv_ints_exact(const char *text, int *out, size_t count) {
    if (!text || !*text || !out || count == 0u) return -1;
    const char *cursor = text;
    for (size_t i = 0u; i < count; ++i) {
        char *end = NULL;
        errno = 0;
        const long value = strtol(cursor, &end, 10);
        if (errno != 0 || end == cursor || value < INT32_MIN ||
            value > INT32_MAX)
            return -1;
        out[i] = (int)value;
        if (i + 1u == count) {
            if (*end != '\0') return -1;
        } else {
            if (*end != ',') return -1;
            cursor = end + 1;
        }
    }
    return 0;
}

static int cpu_selection_is_valid(const int *cpus, size_t count,
                                  const cpu_set_t *allowed) {
    if (!cpus || !allowed) return 0;
    for (size_t i = 0u; i < count; ++i) {
        if (cpus[i] < 0 || cpus[i] >= CPU_SETSIZE ||
            !CPU_ISSET(cpus[i], allowed))
            return 0;
        for (size_t j = 0u; j < i; ++j)
            if (cpus[j] == cpus[i]) return 0;
    }
    return 1;
}

static int env_flag_enabled(const char *name) {
    const char *value = getenv(name);
    return value && strcmp(value, "1") == 0;
}

static int pin_process_to_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    if (cpu < 0 || cpu >= CPU_SETSIZE) return -1;
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xe100000000000000) + index;
    config->receiver_id = UINT64_C(0xe200000000000000) + index;
    config->session_id = UINT64_C(0xe300000000000000) + index;
    config->aad_flags = (uint16_t)(0xe700u + index);
    config->nonce_prefix[0] = (uint8_t)(0x31u + index);
    config->nonce_prefix[1] = 0x42u;
    config->nonce_prefix[2] = 0x53u;
    config->nonce_prefix[3] = 0x64u;
    for (size_t i = 0u; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x17u + i + index * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x47u + i + index * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x87u + i + index * 7u);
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
            for (size_t i = 0u; i < sizeof(payload); ++i)
                payload[i] = (uint8_t)((sequence + i * 29u) & 0xffu);
            if (dp_b240_builder_build_packet(
                    builder, sequence, UINT64_C(35000000) + sequence,
                    payload, batches[batch].wire[lane]) != 0)
                return -1;
        }
    }
    return 0;
}

static void free_inputs(size_t workers, dp_b240_builder_t *builders,
                        dp_b240_packed_batch32_t **batches) {
    if (builders)
        for (size_t i = 0u; i < workers; ++i)
            dp_b240_builder_free(&builders[i]);
    if (batches)
        for (size_t i = 0u; i < workers; ++i)
            free(batches[i]);
}

int main(int argc, char **argv) {
    size_t workers = 1u;
    size_t batches_per_worker = 4096u;
    size_t prefetch_distance = 1u;
    size_t domain_size = 0u;
    if (argc > 1) workers = parse_positive(argv[1], "workers");
    if (argc > 2) batches_per_worker = parse_positive(argv[2], "batches");
    if (argc > 3) prefetch_distance = parse_nonnegative(argv[3], "prefetch");
    if (argc > 4) domain_size = parse_nonnegative(argv[4], "domain_size");
    if (argc > 5 || prefetch_distance > 64u) {
        fprintf(stderr,
                "usage: %s [workers] [batches_per_worker] "
                "[prefetch_distance] [domain_size;0=single]\n", argv[0]);
        return 2;
    }
    if (domain_size == 0u || domain_size > workers) domain_size = workers;
    const size_t domain_count = (workers + domain_size - 1u) / domain_size;

    int rc = 1;
    int *allowed_cpus = NULL;
    int *selected_cpus = NULL;
    int *domain_nodes = NULL;
    size_t allowed_count = 0u;
    cpu_set_t original_affinity;
    int affinity_saved = 0;
    CPU_ZERO(&original_affinity);
    dp_domain_spec_t *domains = NULL;
    dp_domain_session_spec_t *sessions = NULL;
    dp_b240_builder_t *builders = NULL;
    dp_b240_packed_batch32_t **batches = NULL;
    dp_worker_completion_t *completions = NULL;
    dp_b240_prefilter_backend_t *prefilters = NULL;
    dp_b240_gcm_backend_t *gcms = NULL;
    unsigned *prefetches = NULL;
    dp_cpu_gateway_t *gateway = NULL;

    if (get_allowed_cpus(&allowed_cpus, &allowed_count,
                         &original_affinity) != 0) {
        fprintf(stderr, "failed to query allowed CPUs\n");
        goto cleanup;
    }
    affinity_saved = 1;
    if (workers > allowed_count) {
        fprintf(stderr, "workers=%zu exceeds allowed CPUs=%zu\n",
                workers, allowed_count);
        goto cleanup;
    }
    selected_cpus = calloc(workers, sizeof(*selected_cpus));
    domain_nodes = calloc(domain_count, sizeof(*domain_nodes));
    domains = calloc(domain_count, sizeof(*domains));
    sessions = calloc(workers, sizeof(*sessions));
    builders = calloc(workers, sizeof(*builders));
    batches = calloc(workers, sizeof(*batches));
    completions = calloc(workers, sizeof(*completions));
    prefilters = calloc(workers, sizeof(*prefilters));
    gcms = calloc(workers, sizeof(*gcms));
    prefetches = calloc(workers, sizeof(*prefetches));
    if (!selected_cpus || !domain_nodes || !domains || !sessions ||
        !builders || !batches || !completions || !prefilters || !gcms ||
        !prefetches) {
        fprintf(stderr, "allocation failure\n");
        goto cleanup;
    }

    for (size_t i = 0u; i < workers; ++i) selected_cpus[i] = allowed_cpus[i];
    for (size_t d = 0u; d < domain_count; ++d) domain_nodes[d] = -1;

    const char *cpu_order_env = getenv("DP_SCALE_CPU_ORDER");
    if (cpu_order_env &&
        (parse_csv_ints_exact(cpu_order_env, selected_cpus, workers) != 0 ||
         !cpu_selection_is_valid(selected_cpus, workers,
                                 &original_affinity))) {
        fprintf(stderr, "invalid DP_SCALE_CPU_ORDER for %zu workers\n",
                workers);
        goto cleanup;
    }
    const char *numa_nodes_env = getenv("DP_SCALE_NUMA_NODES");
    if (numa_nodes_env &&
        parse_csv_ints_exact(numa_nodes_env, domain_nodes, domain_count) != 0) {
        fprintf(stderr, "invalid DP_SCALE_NUMA_NODES for %zu domains\n",
                domain_count);
        goto cleanup;
    }
    const int require_numa = env_flag_enabled("DP_SCALE_REQUIRE_NUMA");
    if (require_numa) {
        if (!numa_nodes_env) {
            fprintf(stderr, "NUMA binding required without node map\n");
            goto cleanup;
        }
        for (size_t d = 0u; d < domain_count; ++d) {
            if (domain_nodes[d] < 0) {
                fprintf(stderr, "NUMA binding required but domain=%zu has no node\n", d);
                goto cleanup;
            }
        }
    }

    for (size_t d = 0u; d < domain_count; ++d) {
        const size_t first = d * domain_size;
        const size_t remaining = workers - first;
        const size_t count = remaining < domain_size ? remaining : domain_size;
        domains[d].domain_id = (uint32_t)(3500u + d);
        domains[d].worker_count = count;
        domains[d].max_active_workers = count;
        domains[d].cpu_ids = &selected_cpus[first];
        domains[d].numa_node = domain_nodes[d];
        domains[d].enable_numa_binding = domain_nodes[d] >= 0;
        domains[d].require_numa_binding = require_numa;
    }

    for (size_t worker = 0u; worker < workers; ++worker) {
        const size_t d = worker / domain_size;
        const size_t local = worker % domain_size;
        make_config(&sessions[worker].config, worker);
        sessions[worker].domain_index = d;
        sessions[worker].worker_index = local;
        sessions[worker].estimated_load_units = 1u;
        prefilters[worker] = DP_B240_PREFILTER_AUTO;
        gcms[worker] = DP_B240_GCM_AUTO;
        prefetches[worker] = (unsigned)prefetch_distance;

        /* Benchmark input first-touch follows the eventual owner CPU. On a
         * real multi-NUMA host this prevents the main control thread from
         * placing every caller-owned packet span on one memory node. */
        if (pin_process_to_cpu(selected_cpus[worker]) != 0) {
            fprintf(stderr, "input first-touch pin failure worker=%zu cpu=%d\n",
                    worker, selected_cpus[worker]);
            goto cleanup;
        }
        if (dp_b240_builder_init(&builders[worker],
                                 &sessions[worker].config) != 0 ||
            posix_memalign((void **)&batches[worker], 4096u,
                           batches_per_worker * sizeof(*batches[worker])) != 0 ||
            build_batches(&builders[worker], batches[worker],
                          batches_per_worker) != 0) {
            fprintf(stderr, "input build failure worker=%zu\n", worker);
            goto cleanup;
        }
        dp_worker_completion_init(&completions[worker]);
    }
    if (sched_setaffinity(0, sizeof(original_affinity),
                          &original_affinity) != 0) {
        fprintf(stderr, "failed to restore control-thread affinity\n");
        goto cleanup;
    }

    dp_cpu_gateway_config_t config;
    memset(&config, 0, sizeof(config));
    config.runtime.domain_count = domain_count;
    config.runtime.domains = domains;
    config.runtime.session_count = workers;
    config.runtime.ingress_capacity = 4u;
    config.runtime.completion_capacity = 8u;
    config.runtime.start_paused = 1;
    config.runtime.require_cpu_affinity = 1;
    config.runtime.require_cpu_accelerated_backends = 0;
    config.runtime.enable_backend_startup_self_test = 1;
    config.runtime.enable_safe_simd_opt_in = 1;
    config.runtime.enable_replay_jitter_metrics = 1;
    config.runtime.advise_hugepages = 1;
    config.runtime.worker_prefilter_backends = prefilters;
    config.runtime.worker_gcm_backends = gcms;
    config.runtime.worker_prefetch_distances = prefetches;
    config.runtime.synchronized_start_delay_ns = UINT64_C(3000000);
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
                "startup failure affinity=%d dispatch=%d selftest=%d "
                "sessions=%zu/%zu\n",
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
    /* All finite-run spans were preloaded before the shared start. Close
     * ingress immediately so a worker that drains early exits instead of
     * spinning and stealing CPU from slower peers while the control thread
     * waits for completion objects. */
    if (dp_cpu_gateway_close_ingress(gateway) != 0) {
        fprintf(stderr, "gateway close failure after preload\n");
        goto cleanup;
    }

    const size_t expected_per_worker =
        batches_per_worker * DP_B240_BATCH_WIDTH;
    for (size_t worker = 0u; worker < workers; ++worker) {
        if (dp_worker_completion_wait(&completions[worker],
                                      UINT64_C(120000000000)) != 0 ||
            completions[worker].accepted != expected_per_worker ||
            completions[worker].rejected != 0u ||
            completions[worker].error_code != 0) {
            fprintf(stderr,
                    "completion failure worker=%zu accepted=%zu "
                    "rejected=%zu error=%d\n",
                    worker, completions[worker].accepted,
                    completions[worker].rejected,
                    completions[worker].error_code);
            goto cleanup;
        }
    }
    if (dp_cpu_gateway_wait_drained(gateway, UINT64_C(10000000000)) != 0) {
        fprintf(stderr, "gateway drain failure\n");
        goto cleanup;
    }

    const uint64_t expected_total =
        (uint64_t)workers * expected_per_worker;
    uint64_t accepted_total = 0u, rejected_total = 0u;
    uint64_t min_start = UINT64_MAX, max_start = 0u;
    uint64_t min_end = UINT64_MAX, max_end = 0u;
    uint64_t thread_cpu_ns = 0u, active_elapsed_sum_ns = 0u;
    uint64_t max_queue_wait_ns = 0u, max_service_jitter_ns = 0u;
    uint64_t replay_fast = 0u, replay_fast_consecutive = 0u,
             replay_fast_forward = 0u, replay_hybrid = 0u,
             replay_slow = 0u;
    size_t numa_configured_workers = 0u, numa_policy_ok_workers = 0u;
    long double worker_rate_sum = 0.0L, worker_rate_square_sum = 0.0L;
    double min_worker_gbps = HUGE_VAL, max_worker_gbps = 0.0;

    for (size_t d = 0u; d < domain_count; ++d) {
        dp_domain_capacity_snapshot_t snapshot;
        if (dp_cpu_gateway_get_capacity_snapshot(gateway, d, &snapshot) != 0) {
            fprintf(stderr, "domain snapshot failure domain=%zu\n", d);
            goto cleanup;
        }
        printf("ROUND35_DOMAIN domain=%zu workers=%zu packets=%" PRIu64
               " span_ms=%.6f gbps=%.9f start_skew_us=%.3f "
               "finish_skew_us=%.3f\n",
               d, snapshot.worker_count, snapshot.processed_packets,
               (double)snapshot.active_span_ns / 1e6, snapshot.observed_gbps,
               (double)snapshot.start_skew_ns / 1e3,
               (double)snapshot.finish_skew_ns / 1e3);
    }

    for (size_t worker = 0u; worker < workers; ++worker) {
        const size_t d = worker / domain_size;
        const size_t local = worker % domain_size;
        dp_domain_worker_stats_t stats;
        if (dp_cpu_gateway_get_domain_worker_stats(
                gateway, d, local, &stats) != 0) {
            fprintf(stderr, "worker stats failure worker=%zu\n", worker);
            goto cleanup;
        }
        accepted_total += stats.worker.accepted_packets;
        rejected_total += stats.worker.rejected_packets;
        thread_cpu_ns += stats.worker.thread_cpu_ns;
        active_elapsed_sum_ns += stats.worker.active_elapsed_ns;
        if (stats.worker.active_start_ns != 0u) {
            if (stats.worker.active_start_ns < min_start)
                min_start = stats.worker.active_start_ns;
            if (stats.worker.active_start_ns > max_start)
                max_start = stats.worker.active_start_ns;
        }
        if (stats.worker.last_job_end_ns != 0u) {
            if (stats.worker.last_job_end_ns < min_end)
                min_end = stats.worker.last_job_end_ns;
            if (stats.worker.last_job_end_ns > max_end)
                max_end = stats.worker.last_job_end_ns;
        }
        if (stats.worker.max_queue_wait_ns > max_queue_wait_ns)
            max_queue_wait_ns = stats.worker.max_queue_wait_ns;
        if (stats.worker.max_service_jitter_ns > max_service_jitter_ns)
            max_service_jitter_ns = stats.worker.max_service_jitter_ns;
        replay_fast += stats.worker.replay_fast_batch_commits;
        replay_fast_consecutive +=
            stats.worker.replay_fast_consecutive_batch_commits;
        replay_fast_forward +=
            stats.worker.replay_fast_forward_batch_commits;
        replay_hybrid += stats.worker.replay_hybrid_batch_commits;
        replay_slow += stats.worker.replay_slow_batch_commits;
        if (stats.worker.numa_node >= 0) {
            ++numa_configured_workers;
            if (stats.worker.numa_policy_ok) ++numa_policy_ok_workers;
        }
        const uint64_t worker_service_span_ns =
            stats.worker.last_job_end_ns >= stats.worker.active_start_ns
                ? stats.worker.last_job_end_ns - stats.worker.active_start_ns
                : 0u;
        const double worker_gbps = worker_service_span_ns == 0u ? 0.0 :
            (double)stats.worker.processed_packets * DP_PACKET_LEN * 8.0 /
            (double)worker_service_span_ns;
        if (worker_gbps < min_worker_gbps) min_worker_gbps = worker_gbps;
        if (worker_gbps > max_worker_gbps) max_worker_gbps = worker_gbps;
        worker_rate_sum += worker_gbps;
        worker_rate_square_sum += (long double)worker_gbps * worker_gbps;
        printf("ROUND35_WORKER worker=%zu domain=%zu local=%zu cpu=%d "
               "affinity=%d prefilter=%s gcm=%s packets=%" PRIu64
               " active_ms=%.6f service_ms=%.6f cpu_ms=%.6f gbps=%.9f "
               "queue_wait_us=%.3f numa_node=%d numa_ok=%d "
               "replay_fast=%" PRIu64 " replay_fast_consecutive=%" PRIu64
               " replay_fast_forward=%" PRIu64 " replay_hybrid=%" PRIu64
               " replay_slow=%" PRIu64 "\n",
               worker, d, local, stats.worker.cpu_id,
               stats.worker.affinity_ok,
               dp_b240_prefilter_backend_name(stats.worker.prefilter_backend),
               dp_b240_gcm_backend_name(stats.worker.gcm_backend),
               stats.worker.processed_packets,
               (double)stats.worker.active_elapsed_ns / 1e6,
               (double)worker_service_span_ns / 1e6,
               (double)stats.worker.thread_cpu_ns / 1e6,
               worker_gbps,
               (double)stats.worker.max_queue_wait_ns / 1e3,
               stats.worker.numa_node, stats.worker.numa_policy_ok,
               stats.worker.replay_fast_batch_commits,
               stats.worker.replay_fast_consecutive_batch_commits,
               stats.worker.replay_fast_forward_batch_commits,
               stats.worker.replay_hybrid_batch_commits,
               stats.worker.replay_slow_batch_commits);
    }

    if (min_start == UINT64_MAX || min_end == UINT64_MAX || max_end < min_start)
        goto cleanup;
    const uint64_t active_span_ns = max_end - min_start;
    const uint64_t start_skew_ns = max_start >= min_start ? max_start - min_start : 0u;
    const uint64_t finish_skew_ns = max_end >= min_end ? max_end - min_end : 0u;
    const double observed_gbps = active_span_ns == 0u ? 0.0 :
        (double)expected_total * DP_PACKET_LEN * 8.0 / active_span_ns;
    double active_concurrency = active_span_ns == 0u ? 0.0 :
        (double)active_elapsed_sum_ns / active_span_ns;
    if (active_concurrency > (double)workers)
        active_concurrency = (double)workers;
    const double thread_cpu_cores = active_span_ns == 0u ? 0.0 :
        (double)thread_cpu_ns / active_span_ns;
    const long double mean_rate = worker_rate_sum / workers;
    long double variance = worker_rate_square_sum / workers - mean_rate * mean_rate;
    if (variance < 0.0L) variance = 0.0L;
    const double worker_rate_cv = mean_rate == 0.0L ? 0.0 :
        (double)(sqrtl(variance) / mean_rate);
    const double start_skew_ratio = active_span_ns == 0u ? 0.0 :
        (double)start_skew_ns / active_span_ns;
    const double finish_skew_ratio = active_span_ns == 0u ? 0.0 :
        (double)finish_skew_ns / active_span_ns;

    printf("ROUND35_GATEWAY_JSON {\"mode\":\"full_gateway_static_batch32\","
           "\"workers\":%zu,\"domains\":%zu,\"domain_size\":%zu,"
           "\"batches_per_worker\":%zu,\"prefetch_distance\":%zu,"
           "\"packets\":%" PRIu64 ",\"accepted\":%" PRIu64 ","
           "\"rejected\":%" PRIu64 ",\"active_span_ns\":%" PRIu64 ","
           "\"start_skew_ns\":%" PRIu64 ",\"finish_skew_ns\":%" PRIu64 ","
           "\"start_skew_ratio\":%.9f,\"finish_skew_ratio\":%.9f,"
           "\"thread_cpu_ns\":%" PRIu64 ",\"thread_cpu_cores\":%.9f,"
           "\"active_elapsed_sum_ns\":%" PRIu64 ","
           "\"active_concurrency\":%.9f,\"worker_run_ratio\":%.9f,"
           "\"wire_gbps\":%.9f,\"worker_gbps_min\":%.9f,"
           "\"worker_gbps_max\":%.9f,\"worker_gbps_cv\":%.9f,"
           "\"max_queue_wait_ns\":%" PRIu64 ","
           "\"max_service_jitter_ns\":%" PRIu64 ","
           "\"replay_fast\":%" PRIu64 ","
           "\"replay_fast_consecutive\":%" PRIu64 ","
           "\"replay_fast_forward\":%" PRIu64 ","
           "\"replay_hybrid\":%" PRIu64 ","
           "\"replay_slow\":%" PRIu64 ","
           "\"batch16_workers\":%zu,\"batch32_workers\":%zu,"
           "\"openssl_evp_workers\":%zu,\"vaes_mb16_workers\":%zu,"
           "\"startup_self_test_workers\":%zu,"
           "\"numa_binding_required\":%d,"
           "\"numa_configured_workers\":%zu,"
           "\"numa_policy_ok_workers\":%zu,"
           "\"overflow_pending\":%zu}\n",
           workers, domain_count, domain_size, batches_per_worker,
           prefetch_distance, expected_total, accepted_total, rejected_total,
           active_span_ns, start_skew_ns, finish_skew_ns,
           start_skew_ratio, finish_skew_ratio, thread_cpu_ns,
           thread_cpu_cores, active_elapsed_sum_ns, active_concurrency,
           workers == 0u ? 0.0 : active_concurrency / workers,
           observed_gbps, min_worker_gbps, max_worker_gbps, worker_rate_cv,
           max_queue_wait_ns, max_service_jitter_ns, replay_fast,
           replay_fast_consecutive, replay_fast_forward, replay_hybrid,
           replay_slow,
           startup.batch16_workers, startup.batch32_workers,
           startup.openssl_evp_workers, startup.vaes_mb16_workers,
           startup.startup_self_test_ok_workers, require_numa,
           numa_configured_workers, numa_policy_ok_workers,
           dp_cpu_gateway_pending_overflow(gateway));

    if (accepted_total != expected_total || rejected_total != 0u ||
        dp_cpu_gateway_pending_overflow(gateway) != 0u ||
        startup.startup_self_test_ok_workers != workers ||
        (require_numa && (numa_configured_workers != workers ||
                          numa_policy_ok_workers != workers)))
        goto cleanup;
    rc = 0;

cleanup:
    if (affinity_saved)
        (void)sched_setaffinity(0, sizeof(original_affinity), &original_affinity);
    if (gateway) dp_cpu_gateway_destroy(gateway);
    free_inputs(workers, builders, batches);
    free(prefetches);
    free(gcms);
    free(prefilters);
    free(completions);
    free(batches);
    free(builders);
    free(sessions);
    free(domains);
    free(domain_nodes);
    free(selected_cpus);
    free(allowed_cpus);
    return rc;
}
