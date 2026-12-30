#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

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

static dp_b240_prefilter_backend_t parse_backend(void) {
    const char *value = getenv("DP_R25_PREFILTER");
    if (!value || strcmp(value, "auto") == 0) return DP_B240_PREFILTER_AUTO;
    if (strcmp(value, "batch16") == 0) return DP_B240_PREFILTER_BATCH16;
    if (strcmp(value, "batch32") == 0) return DP_B240_PREFILTER_BATCH32;
    if (strcmp(value, "scalar") == 0) return DP_B240_PREFILTER_SCALAR;
    if (strcmp(value, "sha-ni") == 0) return DP_B240_PREFILTER_SHA_NI;
    fprintf(stderr, "unknown DP_R25_PREFILTER=%s\n", value);
    exit(2);
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x1100000000000000) + index;
    config->receiver_id = UINT64_C(0x2200000000000000) + index;
    config->session_id = UINT64_C(0x3300000000000000) + index;
    config->aad_flags = (uint16_t)(0x5500u + index);
    config->nonce_prefix[0] = (uint8_t)(0x40u + index);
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
        payload[i] = (uint8_t)((i * 29u + session * 11u + sequence) & 0xffu);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
                "usage: %s DOMAINS WORKERS_PER_DOMAIN BATCHES_PER_WORKER "
                "[SESSIONS_PER_WORKER]\n", argv[0]);
        return 2;
    }
    const size_t domain_count = (size_t)strtoull(argv[1], NULL, 10);
    const size_t workers_per_domain = (size_t)strtoull(argv[2], NULL, 10);
    const size_t batches_per_worker = (size_t)strtoull(argv[3], NULL, 10);
    const size_t sessions_per_worker = argc >= 5
        ? (size_t)strtoull(argv[4], NULL, 10) : 2u;
    if (domain_count == 0u || workers_per_domain == 0u ||
        batches_per_worker == 0u || sessions_per_worker == 0u ||
        workers_per_domain > DP_DOMAIN_RECOMMENDED_WORKERS_PER_MEMORY_DOMAIN) {
        fprintf(stderr, "invalid arguments or workers/domain exceeds cap 6\n");
        return 2;
    }

    const size_t worker_count = domain_count * workers_per_domain;
    const size_t session_count = worker_count * sessions_per_worker;
    const size_t total_batches = worker_count * batches_per_worker;
    if (worker_count > 128u || total_batches > SIZE_MAX / sizeof(dp_b240_packed_batch32_t))
        return 2;

    int *cpu_ids = malloc(worker_count * sizeof(*cpu_ids));
    int parsed = parse_cpu_list(getenv("DP_CPU_LIST"), cpu_ids, worker_count);
    if (parsed < 0) {
        fprintf(stderr, "invalid DP_CPU_LIST\n");
        return 2;
    }
    if (parsed == 0) {
        const long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        for (size_t i = 0; i < worker_count; ++i)
            cpu_ids[i] = ncpu > 0 ? (int)(i % (size_t)ncpu) : -1;
    } else if ((size_t)parsed < worker_count) {
        fprintf(stderr, "DP_CPU_LIST needs at least %zu CPUs\n", worker_count);
        return 2;
    }

    dp_domain_spec_t *domains = calloc(domain_count, sizeof(*domains));
    dp_domain_session_spec_t *session_specs =
        calloc(session_count, sizeof(*session_specs));
    dp_b240_builder_t *builders = calloc(session_count, sizeof(*builders));
    dp_b240_packed_batch32_t *batches = NULL;
    dp_worker_completion_t *completions =
        calloc(session_count, sizeof(*completions));
    dp_b240_prefilter_backend_t *backends =
        calloc(worker_count, sizeof(*backends));
    unsigned *prefetch = calloc(worker_count, sizeof(*prefetch));
    if (posix_memalign((void **)&batches, 64u,
                       total_batches * sizeof(*batches)) != 0)
        batches = NULL;
    if (!domains || !session_specs || !builders || !batches || !completions ||
        !backends || !prefetch || !cpu_ids) {
        fprintf(stderr, "allocation failed\n");
        return 1;
    }

    const dp_b240_prefilter_backend_t backend = parse_backend();
    const unsigned prefetch_distance = getenv("DP_R25_PREFETCH")
        ? (unsigned)strtoul(getenv("DP_R25_PREFETCH"), NULL, 10) : 1u;
    for (size_t i = 0; i < worker_count; ++i) {
        backends[i] = backend;
        prefetch[i] = prefetch_distance;
    }
    for (size_t d = 0; d < domain_count; ++d) {
        domains[d].domain_id = (uint32_t)d;
        domains[d].worker_count = workers_per_domain;
        domains[d].cpu_ids = &cpu_ids[d * workers_per_domain];
        domains[d].max_active_workers = workers_per_domain;
    }

    for (size_t session = 0; session < session_count; ++session) {
        const size_t flat_worker = session / sessions_per_worker;
        const size_t domain = flat_worker / workers_per_domain;
        const size_t worker = flat_worker % workers_per_domain;
        make_config(&session_specs[session].config, session);
        session_specs[session].domain_index = domain;
        session_specs[session].worker_index = worker;
        if (dp_b240_builder_init(&builders[session],
                                 &session_specs[session].config) != 0) {
            fprintf(stderr, "builder init failed\n");
            return 1;
        }
        dp_worker_completion_init(&completions[session]);
    }

    /* Pre-build every packet outside the measurement window. Each session gets
     * a contiguous span so one ingress descriptor amortizes many batch32s. */
    const size_t batches_per_session = batches_per_worker / sessions_per_worker;
    if (batches_per_session == 0u ||
        batches_per_session * sessions_per_worker != batches_per_worker) {
        fprintf(stderr, "batches/worker must be divisible by sessions/worker\n");
        return 2;
    }
    for (size_t session = 0; session < session_count; ++session) {
        const size_t worker = session / sessions_per_worker;
        const size_t local_session = session % sessions_per_worker;
        const size_t first_batch = worker * batches_per_worker +
                                   local_session * batches_per_session;
        for (size_t batch = 0; batch < batches_per_session; ++batch) {
            dp_b240_packed_batch32_t *out = &batches[first_batch + batch];
            for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
                const uint64_t sequence =
                    (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
                uint8_t payload[DP_B240_PAYLOAD_LEN];
                make_payload(payload, session, sequence);
                if (dp_b240_builder_build_packet(
                        &builders[session], sequence,
                        UINT64_C(1000000) + sequence, payload,
                        out->wire[lane]) != 0) {
                    fprintf(stderr, "build failed\n");
                    return 1;
                }
            }
        }
    }

    dp_domain_runtime_config_t runtime_config;
    memset(&runtime_config, 0, sizeof(runtime_config));
    runtime_config.domain_count = domain_count;
    runtime_config.domains = domains;
    runtime_config.session_count = session_count;
    runtime_config.ingress_capacity = next_power_of_two(sessions_per_worker + 2u);
    runtime_config.completion_capacity =
        next_power_of_two(sessions_per_worker + 2u);
    runtime_config.start_paused = 1;
    runtime_config.enable_safe_simd_opt_in = 1;
    runtime_config.advise_hugepages = getenv("DP_R25_HUGEPAGES")
        ? atoi(getenv("DP_R25_HUGEPAGES")) != 0 : 0;
    runtime_config.worker_prefilter_backends = backends;
    runtime_config.worker_prefetch_distances = prefetch;

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &runtime_config, session_specs) != 0) {
        fprintf(stderr, "runtime create failed\n");
        return 1;
    }

    for (size_t session = 0; session < session_count; ++session) {
        const size_t worker = session / sessions_per_worker;
        const size_t local_session = session % sessions_per_worker;
        const size_t first_batch = worker * batches_per_worker +
                                   local_session * batches_per_session;
        if (dp_domain_runtime_submit_span_index(
                runtime, session, &batches[first_batch], batches_per_session,
                &completions[session], (void *)(uintptr_t)(session + 1u)) !=
            DP_WORKER_SUBMIT_OK) {
            fprintf(stderr, "submit failed for session %zu\n", session);
            return 1;
        }
    }

    const double start = now_sec();
    dp_domain_runtime_release(runtime);
    for (size_t session = 0; session < session_count; ++session) {
        if (dp_worker_completion_wait(&completions[session],
                                      UINT64_C(120000000000)) != 0 ||
            completions[session].accepted !=
                batches_per_session * DP_B240_BATCH_WIDTH) {
            fprintf(stderr, "completion failed for session %zu accepted=%zu\n",
                    session, completions[session].accepted);
            return 1;
        }
    }
    const double elapsed = now_sec() - start;
    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime, UINT64_C(5000000000)) != 0) {
        fprintf(stderr, "runtime did not drain\n");
        return 1;
    }

    size_t completion_events = 0u;
    for (size_t d = 0; d < domain_count; ++d) {
        for (size_t w = 0; w < workers_per_domain; ++w) {
            dp_domain_completion_event_t event;
            while (dp_domain_runtime_poll_completion(runtime, d, w, &event) == 1)
                ++completion_events;
        }
    }
    if (completion_events != session_count) {
        fprintf(stderr, "completion event mismatch %zu != %zu\n",
                completion_events, session_count);
        return 1;
    }

    double thread_cpu = 0.0;
    double active_elapsed_sum = 0.0;
    uint64_t min_start = UINT64_MAX;
    uint64_t max_end = 0u;
    size_t total_owned_sessions = 0u;
    for (size_t d = 0; d < domain_count; ++d) {
        for (size_t w = 0; w < workers_per_domain; ++w) {
            dp_domain_worker_stats_t stats;
            if (dp_domain_runtime_get_worker_stats(runtime, d, w, &stats) != 0)
                return 1;
            thread_cpu += (double)stats.worker.thread_cpu_ns * 1e-9;
            active_elapsed_sum += (double)stats.worker.active_elapsed_ns * 1e-9;
            if (stats.worker.active_start_ns != 0u &&
                stats.worker.active_start_ns < min_start)
                min_start = stats.worker.active_start_ns;
            if (stats.worker.active_end_ns > max_end)
                max_end = stats.worker.active_end_ns;
            total_owned_sessions += stats.local_session_count;
        }
    }
    const double active_span = min_start != UINT64_MAX && max_end >= min_start
        ? (double)(max_end - min_start) * 1e-9 : elapsed;
    const double packets = (double)total_batches * DP_B240_BATCH_WIDTH;
    const double gbps = packets * (double)DP_PACKET_LEN * 8.0 / elapsed / 1e9;
    const double effective_cores = active_span > 0.0 ? thread_cpu / active_span : 0.0;
    const double active_concurrency = active_span > 0.0
        ? active_elapsed_sum / active_span : 0.0;

    printf("round25 domains=%zu workers_per_domain=%zu workers=%zu "
           "sessions=%zu batches_per_worker=%zu elapsed=%.9f active_span=%.9f "
           "active_elapsed_sum=%.9f active_concurrency=%.3f "
           "thread_cpu=%.9f effective_cores=%.3f Gbps=%.3f "
           "completion_events=%zu owned_sessions=%zu backend=%d prefetch=%u\n",
           domain_count, workers_per_domain, worker_count, session_count,
           batches_per_worker, elapsed, active_span, active_elapsed_sum,
           active_concurrency, thread_cpu, effective_cores, gbps,
           completion_events, total_owned_sessions,
           (int)backend, prefetch_distance);

    dp_domain_runtime_destroy(runtime);
    for (size_t session = 0; session < session_count; ++session)
        dp_b240_builder_free(&builders[session]);
    free(domains);
    free(session_specs);
    free(builders);
    free(batches);
    free(completions);
    free(backends);
    free(prefetch);
    free(cpu_ids);
    return 0;
}
