#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static size_t next_power_of_two(size_t value) {
    size_t result = 2u;
    while (result < value && result <= SIZE_MAX / 2u) result <<= 1u;
    return result;
}

static int parse_cpu_list(const char *text, int *out, size_t capacity) {
    if (!text || !*text) return 0;
    size_t count = 0u;
    const char *cursor = text;
    while (*cursor) {
        char *end = NULL;
        errno = 0;
        long value = strtol(cursor, &end, 10);
        if (errno != 0 || end == cursor || value < 0 || count >= capacity)
            return -1;
        out[count++] = (int)value;
        if (*end == '\0') break;
        if (*end != ',') return -1;
        cursor = end + 1;
    }
    return (int)count;
}

static int parse_capacity_list(const char *text, uint32_t *out,
                               size_t capacity) {
    if (!text || !*text) return 0;
    size_t count = 0u;
    const char *cursor = text;
    while (*cursor) {
        char *end = NULL;
        errno = 0;
        unsigned long value = strtoul(cursor, &end, 10);
        if (errno != 0 || end == cursor || value == 0ul ||
            value > UINT32_MAX || count >= capacity)
            return -1;
        out[count++] = (uint32_t)value;
        if (*end == '\0') break;
        if (*end != ',') return -1;
        cursor = end + 1;
    }
    return (int)count;
}

static int parse_u64_list(const char *text, uint64_t *out,
                          size_t capacity) {
    if (!text || !*text) return 0;
    size_t count = 0u;
    const char *cursor = text;
    while (*cursor) {
        char *end = NULL;
        errno = 0;
        unsigned long long value = strtoull(cursor, &end, 10);
        if (errno != 0 || end == cursor || value == 0ull ||
            count >= capacity)
            return -1;
        out[count++] = (uint64_t)value;
        if (*end == '\0') break;
        if (*end != ',') return -1;
        cursor = end + 1;
    }
    return (int)count;
}

static uint64_t env_u64(const char *name, uint64_t fallback) {
    const char *value = getenv(name);
    return value && *value ? strtoull(value, NULL, 10) : fallback;
}

static int env_bool(const char *name, int fallback) {
    const char *value = getenv(name);
    if (!value || !*value) return fallback;
    if (strcmp(value, "1") == 0 || strcmp(value, "true") == 0 ||
        strcmp(value, "yes") == 0 || strcmp(value, "on") == 0)
        return 1;
    if (strcmp(value, "0") == 0 || strcmp(value, "false") == 0 ||
        strcmp(value, "no") == 0 || strcmp(value, "off") == 0)
        return 0;
    fprintf(stderr, "invalid boolean %s=%s\n", name, value);
    exit(2);
}

static dp_b240_prefilter_backend_t parse_backend(void) {
    const char *value = getenv("DP_R28_PREFILTER");
    if (!value || strcmp(value, "auto") == 0) return DP_B240_PREFILTER_AUTO;
    if (strcmp(value, "batch16") == 0) return DP_B240_PREFILTER_BATCH16;
    if (strcmp(value, "batch32") == 0) return DP_B240_PREFILTER_BATCH32;
    if (strcmp(value, "scalar") == 0) return DP_B240_PREFILTER_SCALAR;
    if (strcmp(value, "sha-ni") == 0) return DP_B240_PREFILTER_SHA_NI;
    fprintf(stderr, "unknown DP_R28_PREFILTER=%s\n", value);
    exit(2);
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x7100000000000000) + index;
    config->receiver_id = UINT64_C(0x7200000000000000) + index;
    config->session_id = UINT64_C(0x7300000000000000) + index;
    config->aad_flags = (uint16_t)(0x7700u + index);
    config->nonce_prefix[0] = (uint8_t)(0x60u + index);
    config->nonce_prefix[1] = 0x71u;
    config->nonce_prefix[2] = 0x82u;
    config->nonce_prefix[3] = 0x93u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i + index * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x30u + i + index * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x70u + i + index * 7u);
    }
}

static void make_payload(uint8_t payload[DP_B240_PAYLOAD_LEN],
                         size_t session, uint64_t sequence) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 31u + session * 13u + sequence) & 0xffu);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
                "usage: %s WORKERS BASE_BATCHES "
                "MODE(uniform|skewed-unaware|skewed-aware)\n",
                argv[0]);
        return 2;
    }
    const size_t worker_count = (size_t)strtoull(argv[1], NULL, 10);
    const size_t base_batches = (size_t)strtoull(argv[2], NULL, 10);
    const int skewed = strncmp(argv[3], "skewed-", 7u) == 0;
    const int weighted = strcmp(argv[3], "skewed-aware") == 0;
    if (worker_count == 0u || worker_count > 64u || base_batches == 0u ||
        (strcmp(argv[3], "uniform") != 0 &&
         strcmp(argv[3], "skewed-unaware") != 0 && !weighted))
        return 2;

    const char *result_class = getenv("DP_R28_RESULT_CLASS");
    if (!result_class || !*result_class)
        result_class = base_batches >= 4096u ? "sustained" : "ab_short";
    const int topology_verified =
        env_bool("DP_R28_TOPOLOGY_VERIFIED", 0);

    const size_t sessions_per_worker = 3u;
    const size_t session_count = worker_count * sessions_per_worker;
    uint32_t *actual_weights = calloc(session_count, sizeof(*actual_weights));
    size_t *batch_counts = calloc(session_count, sizeof(*batch_counts));
    size_t *batch_offsets = calloc(session_count, sizeof(*batch_offsets));
    int *cpu_ids = calloc(worker_count, sizeof(*cpu_ids));
    uint32_t *capacity_units = calloc(worker_count, sizeof(*capacity_units));
    uint64_t *service_ns = calloc(worker_count, sizeof(*service_ns));
    dp_b240_prefilter_backend_t *backends = calloc(worker_count, sizeof(*backends));
    unsigned *prefetch = calloc(worker_count, sizeof(*prefetch));
    if (!actual_weights || !batch_counts || !batch_offsets || !cpu_ids ||
        !capacity_units || !service_ns || !backends || !prefetch)
        return 1;

    int parsed = parse_cpu_list(getenv("DP_CPU_LIST"), cpu_ids, worker_count);
    if (parsed < 0 || (parsed > 0 && (size_t)parsed < worker_count)) return 2;
    if (parsed == 0) {
        const long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        for (size_t i = 0; i < worker_count; ++i)
            cpu_ids[i] = ncpu > 0 ? (int)(i % (size_t)ncpu) : -1;
    }

    const dp_b240_prefilter_backend_t backend = parse_backend();
    const unsigned prefetch_distance = getenv("DP_R28_PREFETCH")
        ? (unsigned)strtoul(getenv("DP_R28_PREFETCH"), NULL, 10) : 1u;
    const int capacity_count = parse_capacity_list(
        getenv("DP_R28_CAPACITY_UNITS"), capacity_units, worker_count);
    if (capacity_count < 0 ||
        (capacity_count > 0 && (size_t)capacity_count != worker_count)) {
        fprintf(stderr,
                "DP_R28_CAPACITY_UNITS must contain exactly %zu positive values\n",
                worker_count);
        return 2;
    }
    const int service_count = parse_u64_list(
        getenv("DP_R28_SERVICE_NS_PER_BATCH"), service_ns, worker_count);
    if (service_count < 0 ||
        (service_count > 0 && (size_t)service_count != worker_count)) {
        fprintf(stderr,
                "DP_R28_SERVICE_NS_PER_BATCH must contain exactly %zu values\n",
                worker_count);
        return 2;
    }
    for (size_t i = 0; i < worker_count; ++i) {
        if (capacity_count == 0) capacity_units[i] = 1u;
        if (service_count == 0) service_ns[i] = 0u;
        backends[i] = backend;
        prefetch[i] = prefetch_distance;
    }

    size_t total_batches = 0u;
    for (size_t session = 0; session < session_count; ++session) {
        const uint32_t weight = skewed
            ? ((session % sessions_per_worker) == 0u ? 8u : 1u) : 1u;
        actual_weights[session] = weight;
        batch_counts[session] = base_batches * weight;
        batch_offsets[session] = total_batches;
        total_batches += batch_counts[session];
    }
    if (total_batches > SIZE_MAX / sizeof(dp_b240_packed_batch32_t)) return 2;

    dp_b240_packed_batch32_t *batches = NULL;
    if (posix_memalign((void **)&batches, 64u,
                       total_batches * sizeof(*batches)) != 0)
        batches = NULL;
    dp_domain_spec_t domain;
    dp_domain_session_spec_t *specs = calloc(session_count, sizeof(*specs));
    dp_b240_builder_t *builders = calloc(session_count, sizeof(*builders));
    dp_worker_completion_t *completions = calloc(session_count, sizeof(*completions));
    if (!batches || !specs || !builders || !completions) return 1;

    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 0u;
    domain.worker_count = worker_count;
    domain.cpu_ids = cpu_ids;
    domain.max_active_workers = worker_count;
    const char *numa_value = getenv("DP_R28_NUMA_NODE");
    if (numa_value && *numa_value) {
        domain.numa_node = (int)strtol(numa_value, NULL, 10);
        domain.enable_numa_binding = 1;
        domain.require_numa_binding = env_bool("DP_R28_REQUIRE_NUMA", 0);
    }

    for (size_t session = 0; session < session_count; ++session) {
        make_config(&specs[session].config, session);
        specs[session].domain_index = DP_DOMAIN_AUTO;
        specs[session].worker_index = DP_DOMAIN_WORKER_AUTO;
        specs[session].estimated_load_units = weighted
            ? actual_weights[session] : 1u;
        if (dp_b240_builder_init(&builders[session], &specs[session].config) != 0)
            return 1;
        dp_worker_completion_init(&completions[session]);
        for (size_t batch = 0; batch < batch_counts[session]; ++batch) {
            dp_b240_packed_batch32_t *out =
                &batches[batch_offsets[session] + batch];
            for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
                const uint64_t sequence =
                    (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
                uint8_t payload[DP_B240_PAYLOAD_LEN];
                make_payload(payload, session, sequence);
                if (dp_b240_builder_build_packet(
                        &builders[session], sequence,
                        UINT64_C(3000000) + sequence, payload,
                        out->wire[lane]) != 0)
                    return 1;
            }
        }
    }

    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = 1u;
    config.domains = &domain;
    config.session_count = session_count;
    config.ingress_capacity = next_power_of_two(session_count + 2u);
    config.completion_capacity = next_power_of_two(session_count + 2u);
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.advise_hugepages = env_bool("DP_R28_HUGEPAGES", 0);
    config.worker_prefilter_backends = backends;
    config.worker_prefetch_distances = prefetch;
    config.worker_capacity_units = capacity_units;
    config.worker_service_ns_per_batch = service_ns;
    config.admission_high_water_percent =
        (unsigned)env_u64("DP_R28_DESCRIPTOR_HIGH_WATER_PERCENT", 90u);
    config.admission_soft_queue_wait_ns =
        env_u64("DP_R28_SOFT_WAIT_NS", 0u);
    config.admission_hard_queue_wait_ns =
        env_u64("DP_R28_HARD_WAIT_NS", 0u);
    config.admission_recovery_queue_wait_ns =
        env_u64("DP_R28_RECOVERY_WAIT_NS", 0u);
    config.admission_forecast_horizon_ns =
        env_u64("DP_R28_FORECAST_HORIZON_NS", 0u);
    config.admission_default_service_ns_per_batch =
        env_u64("DP_R28_DEFAULT_SERVICE_NS_PER_BATCH", UINT64_C(9000));
    config.enable_replay_jitter_metrics =
        env_bool("DP_R28_REPLAY_METRICS", 0);
    config.enable_host_health_observer = 1;
    config.enable_host_health_auto_sample =
        env_bool("DP_R28_HEALTH_AUTO", 0);
    config.host_health_sample_interval_ns =
        env_u64("DP_R28_HEALTH_SAMPLE_INTERVAL_NS", UINT64_C(500000000));
    config.host_health_config.minimum_ratio_ppm =
        (uint32_t)env_u64("DP_R28_HEALTH_MIN_RATIO_PPM", 350000u);
    config.host_health_config.degraded_ratio_ppm =
        (uint32_t)env_u64("DP_R28_HEALTH_DEGRADED_PPM", 750000u);
    config.host_health_config.critical_ratio_ppm =
        (uint32_t)env_u64("DP_R28_HEALTH_CRITICAL_PPM", 500000u);
    config.host_health_config.recovery_ratio_ppm =
        (uint32_t)env_u64("DP_R28_HEALTH_RECOVERY_PPM", 850000u);
    config.host_health_config.degraded_samples =
        (unsigned)env_u64("DP_R28_HEALTH_DEGRADED_SAMPLES", 2u);
    config.host_health_config.critical_samples =
        (unsigned)env_u64("DP_R28_HEALTH_CRITICAL_SAMPLES", 2u);
    config.host_health_config.recovery_samples =
        (unsigned)env_u64("DP_R28_HEALTH_RECOVERY_SAMPLES", 3u);
    config.host_health_config.ewma_shift =
        (unsigned)env_u64("DP_R28_HEALTH_EWMA_SHIFT", 2u);
    const char *sync_value = getenv("DP_R28_SYNC_DELAY_NS");
    if (sync_value && strcmp(sync_value, "off") == 0)
        config.synchronized_start_delay_ns = UINT64_MAX;
    else if (sync_value)
        config.synchronized_start_delay_ns = strtoull(sync_value, NULL, 10);
    else
        config.synchronized_start_delay_ns = UINT64_C(3000000);

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, specs) != 0) return 1;
    if (dp_domain_runtime_sample_health(runtime, 0u) < 0) return 1;
    for (size_t session = 0; session < session_count; ++session) {
        const dp_worker_submit_result_t rc = dp_domain_runtime_submit_span_index(
            runtime, session, &batches[batch_offsets[session]],
            batch_counts[session], &completions[session],
            (void *)(uintptr_t)(session + 1u));
        if (rc != DP_WORKER_SUBMIT_OK) {
            fprintf(stderr, "submit failed session=%zu rc=%d\n", session, (int)rc);
            return 1;
        }
    }
    dp_domain_runtime_release(runtime);
    for (size_t session = 0; session < session_count; ++session) {
        if (dp_worker_completion_wait(&completions[session],
                                      UINT64_C(30000000000)) != 0)
            return 1;
    }
    if (dp_domain_runtime_sample_health(runtime, 0u) < 0) return 1;
    size_t events = 0u;
    for (size_t worker = 0; worker < worker_count; ++worker) {
        dp_domain_completion_event_t event;
        while (dp_domain_runtime_poll_completion(runtime, 0u, worker, &event) == 1)
            ++events;
    }
    if (events != session_count) return 1;
    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime, UINT64_C(30000000000)) != 0)
        return 1;

    dp_domain_capacity_snapshot_t snapshot;
    if (dp_domain_runtime_get_capacity_snapshot(runtime, 0u, &snapshot) != 0)
        return 1;
    printf("round28 class=%s topology_verified=%d mode=%s workers=%zu sessions=%zu total_batches=%zu batches_per_worker=%zu "
           "Gbps=%.3f effective_cores=%.3f gbps_per_core=%.3f "
           "start_skew_us=%.3f finish_skew_ms=%.3f "
           "queue_wait_max_us=%.3f service_jitter_max_ms=%.3f "
           "load_cv=%.6f processed_load_cv=%.6f "
           "max_queue_util=%.6f allocated_worker_cpu_util=%.6f "
           "guest_cpu_share=%.6f worker_run_ratio=%.6f "
           "health_state=%s health_ratio=%.6f window_effective_cores=%.3f window_expected_cores=%.3f window_run_ratio=%.6f "
           "base_service_ns=%llu risk_service_ns=%llu "
           "queued_batches=%llu predicted_wait_us=%.3f forecast_wait_us=%.3f "
           "soft_overloads=%llu hard_overloads=%llu recoveries=%llu "
           "health_soft_overloads=%llu health_hard_overloads=%llu "
           "replay_metrics=%d replay_fast=%llu replay_slow=%llu replay_max_us=%.3f "
           "projected_cpu_ceiling=%.3f\n",
           result_class, topology_verified, argv[3], worker_count, session_count,
           total_batches, total_batches / worker_count,
           snapshot.observed_gbps, snapshot.effective_cores,
           snapshot.gbps_per_effective_core,
           (double)snapshot.start_skew_ns / 1e3,
           (double)snapshot.finish_skew_ns / 1e6,
           (double)snapshot.max_queue_wait_ns / 1e3,
           (double)snapshot.max_service_jitter_ns / 1e6,
           snapshot.load_cv, snapshot.processed_load_cv,
           snapshot.max_queue_utilization,
           snapshot.allocated_worker_cpu_utilization,
           snapshot.guest_visible_cpu_share, snapshot.worker_run_ratio,
           dp_host_health_state_name(snapshot.health_state),
           snapshot.health_ratio, snapshot.window_effective_cores,
           snapshot.window_expected_cores, snapshot.window_worker_run_ratio,
           (unsigned long long)snapshot.max_base_service_ns_per_batch,
           (unsigned long long)snapshot.max_risk_adjusted_service_ns_per_batch,
           (unsigned long long)snapshot.queued_batch_units,
           (double)snapshot.max_predicted_queue_wait_ns / 1e3,
           (double)snapshot.max_forecast_queue_wait_ns / 1e3,
           (unsigned long long)snapshot.soft_overload_events,
           (unsigned long long)snapshot.hard_overload_events,
           (unsigned long long)snapshot.overload_recovery_events,
           (unsigned long long)snapshot.health_soft_overload_events,
           (unsigned long long)snapshot.health_hard_overload_events,
           config.enable_replay_jitter_metrics,
           (unsigned long long)snapshot.replay_fast_batch_commits,
           (unsigned long long)snapshot.replay_slow_batch_commits,
           (double)snapshot.replay_max_commit_ns / 1e3,
           snapshot.projected_cpu_ceiling_gbps);

    for (size_t worker = 0; worker < worker_count; ++worker) {
        dp_domain_worker_stats_t stats;
        if (dp_domain_runtime_get_worker_stats(runtime, 0u, worker, &stats) != 0)
            return 1;
        printf("worker=%zu sessions=%zu assigned_load=%llu capacity=%u "
               "packets=%llu queued_batches=%llu forecast_wait_us=%.3f "
               "overload=%d service_ewma_ns=%llu base_service_ns=%llu risk_service_ns=%llu "
               "health_soft=%llu health_hard=%llu numa_node=%d numa_ok=%d "
               "queue_wait_max_us=%.3f service_jitter_max_ms=%.3f\n",
               worker, stats.local_session_count,
               (unsigned long long)stats.assigned_load_units,
               stats.capacity_units,
               (unsigned long long)stats.worker.processed_packets,
               (unsigned long long)stats.queued_batch_units,
               (double)stats.forecast_queue_wait_ns / 1e3,
               stats.overload_active,
               (unsigned long long)stats.worker.service_ns_per_batch_ewma,
               (unsigned long long)stats.base_service_ns_per_batch,
               (unsigned long long)stats.risk_adjusted_service_ns_per_batch,
               (unsigned long long)stats.health_soft_overload_events,
               (unsigned long long)stats.health_hard_overload_events,
               stats.worker.numa_node, stats.worker.numa_policy_ok,
               (double)stats.worker.max_queue_wait_ns / 1e3,
               (double)stats.worker.max_service_jitter_ns / 1e6);
    }

    dp_domain_runtime_destroy(runtime);
    for (size_t session = 0; session < session_count; ++session)
        dp_b240_builder_free(&builders[session]);
    free(actual_weights);
    free(batch_counts);
    free(batch_offsets);
    free(cpu_ids);
    free(capacity_units);
    free(service_ns);
    free(backends);
    free(prefetch);
    free(batches);
    free(specs);
    free(builders);
    free(completions);
    return 0;
}
