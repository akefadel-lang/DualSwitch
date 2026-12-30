#define _GNU_SOURCE
#include "dp_worker_runtime.h"

#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/mman.h>
#endif

#define MAX_WORKERS 64

typedef struct __attribute__((aligned(DP_WORKER_RUNTIME_CACHELINE))) {
    size_t worker_index;
    size_t batches;
    int cpu_id;
    dp_worker_session_spec_t *spec;
    dp_b240_packed_batch32_t *store;
    size_t cursor;
    size_t span;
    pthread_barrier_t *run_barrier;
    int source_started;
    int advise_hugepages;
} build_arg_t;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int get_allowed_cpus(int cpus[MAX_WORKERS]) {
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0) return 0;
    int count = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE && count < MAX_WORKERS; ++cpu)
        if (CPU_ISSET(cpu, &set)) cpus[count++] = cpu;
    return count;
#else
    long count = sysconf(_SC_NPROCESSORS_ONLN);
    if (count > MAX_WORKERS) count = MAX_WORKERS;
    for (int i = 0; i < count; ++i) cpus[i] = i;
    return (int)count;
#endif
}



static int cpu_is_allowed(int cpu, const int allowed_cpus[MAX_WORKERS],
                          int allowed_count) {
    for (int i = 0; i < allowed_count; ++i)
        if (allowed_cpus[i] == cpu) return 1;
    return 0;
}

static int apply_cpu_list_env(int cpu_ids[MAX_WORKERS], int workers,
                              const int allowed_cpus[MAX_WORKERS],
                              int allowed_count) {
    const char *text = getenv("DP_R18_CPU_LIST");
    if (!text || *text == '\0') return 0;
    char *copy = strdup(text);
    if (!copy) return -1;
    int count = 0;
    char *save = NULL;
    for (char *token = strtok_r(copy, ",", &save); token;
         token = strtok_r(NULL, ",", &save)) {
        if (count >= workers) { free(copy); return -1; }
        char *end = NULL;
        long value = strtol(token, &end, 10);
        if (!end || *end != '\0' || value < 0 || value > INT_MAX ||
            !cpu_is_allowed((int)value, allowed_cpus, allowed_count)) {
            free(copy);
            return -1;
        }
        for (int i = 0; i < count; ++i)
            if (cpu_ids[i] == (int)value) { free(copy); return -1; }
        cpu_ids[count++] = (int)value;
    }
    free(copy);
    return count == workers ? 1 : -1;
}

static void format_cpu_list(const int cpu_ids[MAX_WORKERS], int workers,
                            char *out, size_t out_size) {
    size_t used = 0u;
    if (out_size == 0u) return;
    out[0] = '\0';
    for (int i = 0; i < workers; ++i) {
        const int written = snprintf(out + used, out_size - used,
                                     i == 0 ? "%d" : ",%d", cpu_ids[i]);
        if (written < 0 || (size_t)written >= out_size - used) break;
        used += (size_t)written;
    }
}

static void make_config(dp_b240_session_config_t *config, uint64_t shard) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x0102030405060708) + shard;
    config->receiver_id = UINT64_C(0x1112131415161718);
    config->session_id = UINT64_C(0xa000000000000000) + shard;
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = (uint8_t)(0xa1u + shard);
    config->nonce_prefix[1] = 0xb2u;
    config->nonce_prefix[2] = 0xc3u;
    config->nonce_prefix[3] = 0xd4u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(i + shard * 7u);
        config->hmac_key_a[i] = (uint8_t)(0x20u + i + shard * 11u);
        config->hmac_key_b[i] = (uint8_t)(0x40u + i + shard * 13u);
    }
}

static void fill_payload(uint8_t payload[DP_B240_PAYLOAD_LEN],
                         uint64_t shard, uint64_t sequence) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 17u + shard * 29u + sequence) & 0xffu);
}

static int prepare_worker(void *user, size_t worker_index) {
    build_arg_t *args = (build_arg_t *)user;
    build_arg_t *arg = &args[worker_index];
#ifdef __linux__
    if (arg->advise_hugepages)
        (void)madvise(arg->store, arg->batches * sizeof(*arg->store),
                      MADV_HUGEPAGE);
#endif
    dp_b240_builder_t builder;
    if (dp_b240_builder_init(&builder, &arg->spec->config) != 0)
        return -1;
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        fill_payload(payloads[lane], arg->worker_index, lane + 1u);
        payload_ptrs[lane] = payloads[lane];
    }
    for (size_t batch = 0; batch < arg->batches; ++batch) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
            const uint64_t sequence =
                (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
            sequences[lane] = sequence;
            timestamps[lane] = UINT64_C(1700000000000) + sequence;
            packet_ptrs[lane] = arg->store[batch].wire[lane];
        }
        if (dp_b240_builder_build_batch32(&builder, sequences, timestamps,
                                           payload_ptrs, packet_ptrs) != 0) {
            dp_b240_builder_free(&builder);
            return -1;
        }
    }
    dp_b240_builder_free(&builder);
    return 0;
}

static dp_worker_source_result_t source_worker(
    void *user, size_t worker_index, size_t *out_session_index,
    const dp_b240_packed_batch32_t **out_batches, size_t *out_batch_count,
    void **out_job_user) {
    build_arg_t *args = (build_arg_t *)user;
    build_arg_t *arg = &args[worker_index];
    if (!arg->source_started) {
        arg->source_started = 1;
        if (arg->run_barrier)
            (void)pthread_barrier_wait(arg->run_barrier);
    }
    if (arg->cursor >= arg->batches) return DP_WORKER_SOURCE_END;
    const size_t remaining = arg->batches - arg->cursor;
    const size_t count = remaining < arg->span ? remaining : arg->span;
    *out_session_index = worker_index;
    *out_batches = &arg->store[arg->cursor];
    *out_batch_count = count;
    *out_job_user = NULL;
    arg->cursor += count;
    return DP_WORKER_SOURCE_READY;
}

static size_t next_pow2(size_t value) {
    size_t result = 2u;
    while (result < value) result <<= 1u;
    return result;
}

static dp_b240_prefilter_backend_t parse_prefilter(const char *name) {
    if (name && strcmp(name, "batch16") == 0)
        return DP_B240_PREFILTER_BATCH16;
    if (name && strcmp(name, "scalar") == 0)
        return DP_B240_PREFILTER_SCALAR;
    if (name && strcmp(name, "sha-ni") == 0)
        return DP_B240_PREFILTER_SHA_NI;
    if (name && strcmp(name, "auto") == 0)
        return DP_B240_PREFILTER_AUTO;
    return DP_B240_PREFILTER_BATCH32;
}

static int apply_backend_list_env(
    dp_b240_prefilter_backend_t *backends, int workers) {
    const char *text = getenv("DP_R18_BACKEND_LIST");
    if (!text || *text == '\0') return 0;
    char *copy = strdup(text);
    if (!copy) return -1;
    int count = 0;
    char *save = NULL;
    for (char *token = strtok_r(copy, ",", &save); token;
         token = strtok_r(NULL, ",", &save)) {
        if (count >= workers) { free(copy); return -1; }
        backends[count++] = parse_prefilter(token);
    }
    free(copy);
    return count == workers ? 1 : -1;
}

static int apply_prefetch_list_env(unsigned *prefetches, int workers) {
    const char *text = getenv("DP_R18_PREFETCH_LIST");
    if (!text || *text == '\0') return 0;
    char *copy = strdup(text);
    if (!copy) return -1;
    int count = 0;
    char *save = NULL;
    for (char *token = strtok_r(copy, ",", &save); token;
         token = strtok_r(NULL, ",", &save)) {
        if (count >= workers) { free(copy); return -1; }
        char *end = NULL;
        unsigned long value = strtoul(token, &end, 10);
        if (!end || *end != '\0' || value > UINT_MAX) {
            free(copy);
            return -1;
        }
        prefetches[count++] = (unsigned)value;
    }
    free(copy);
    return count == workers ? 1 : -1;
}

static void format_backend_list(
    const dp_b240_prefilter_backend_t *backends, int workers,
    char *out, size_t out_size) {
    size_t used = 0u;
    if (out_size == 0u) return;
    out[0] = '\0';
    for (int i = 0; i < workers; ++i) {
        const char *name = dp_b240_prefilter_backend_name(backends[i]);
        const int written = snprintf(out + used, out_size - used,
                                     i == 0 ? "%s" : ",%s", name);
        if (written < 0 || (size_t)written >= out_size - used) break;
        used += (size_t)written;
    }
}

static void format_prefetch_list(const unsigned *prefetches, int workers, char *out, size_t out_size) {
    size_t used = 0u;
    if (out_size == 0u) return;
    out[0] = '\0';
    for (int i = 0; i < workers; ++i) {
        const int written = snprintf(out + used, out_size - used,
                                     i == 0 ? "%u" : ",%u",
                                     prefetches[i]);
        if (written < 0 || (size_t)written >= out_size - used) break;
        used += (size_t)written;
    }
}

int main(int argc, char **argv) {
    int cpu_ids[MAX_WORKERS];
    int allowed_cpus[MAX_WORKERS];
    const int allowed = get_allowed_cpus(allowed_cpus);
    memcpy(cpu_ids, allowed_cpus, sizeof(cpu_ids));
    const int workers = argc > 1 ? atoi(argv[1]) : 6;
    const size_t batches = argc > 2
                               ? (size_t)strtoull(argv[2], NULL, 10)
                               : 8192u;
    const char *backend_name = argc > 3 ? argv[3] : "batch32";
    const unsigned prefetch = argc > 4 ? (unsigned)strtoul(argv[4], NULL, 10)
                                       : 1u;
    const size_t span = argc > 5 ? (size_t)strtoull(argv[5], NULL, 10) : 512u;
    const char *ingress_mode = argc > 6 ? argv[6] : "direct";
    const int direct_source = strcmp(ingress_mode, "direct") == 0;
    const char *hp_env = getenv("DP_R18_HUGEPAGES");
    const int advise_hugepages = hp_env && strcmp(hp_env, "1") == 0;
    if (workers < 1 || workers > allowed || workers > MAX_WORKERS ||
        batches < 1u || span < 1u || span > batches ||
        (!direct_source && strcmp(ingress_mode, "queue") != 0)) {
        fprintf(stderr,
                "usage: %s workers batches batch16|batch32|auto|sha-ni prefetch span direct|queue\n",
                argv[0]);
        return 2;
    }

    if (apply_cpu_list_env(cpu_ids, workers, allowed_cpus, allowed) < 0) {
        fputs("invalid DP_R18_CPU_LIST for worker count/affinity\n", stderr);
        return 2;
    }

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);

    dp_worker_session_spec_t *specs = calloc((size_t)workers, sizeof(*specs));
    dp_b240_packed_batch32_t **stores = calloc((size_t)workers,
                                               sizeof(*stores));
    build_arg_t *build_args = NULL;
    if (posix_memalign((void **)&build_args, DP_WORKER_RUNTIME_CACHELINE,
                       (size_t)workers * sizeof(*build_args)) == 0)
        memset(build_args, 0, (size_t)workers * sizeof(*build_args));
    dp_b240_prefilter_backend_t *prefilters = calloc((size_t)workers,
                                                     sizeof(*prefilters));
    dp_b240_gcm_backend_t *gcms = calloc((size_t)workers, sizeof(*gcms));
    unsigned *prefetches = calloc((size_t)workers, sizeof(*prefetches));
    if (!specs || !stores || !build_args || !prefilters || !gcms ||
        !prefetches)
        return 1;

    pthread_barrier_t run_barrier;
    int run_barrier_initialized = 0;
    if (direct_source &&
        pthread_barrier_init(&run_barrier, NULL, (unsigned)workers) == 0)
        run_barrier_initialized = 1;
    else if (direct_source)
        return 1;

    const dp_b240_prefilter_backend_t backend = parse_prefilter(backend_name);
    for (int i = 0; i < workers; ++i) {
        make_config(&specs[i].config, (uint64_t)i);
        specs[i].owner_worker = (size_t)i;
        const size_t bytes = batches * sizeof(**stores);
        if (posix_memalign((void **)&stores[i], 4096u, bytes) != 0) return 1;
        build_args[i].worker_index = (size_t)i;
        build_args[i].batches = batches;
        build_args[i].cpu_id = cpu_ids[i];
        build_args[i].spec = &specs[i];
        build_args[i].store = stores[i];
        build_args[i].cursor = 0u;
        build_args[i].span = span;
        build_args[i].run_barrier = run_barrier_initialized ? &run_barrier : NULL;
        build_args[i].source_started = 0;
        build_args[i].advise_hugepages = advise_hugepages;
        prefilters[i] = backend;
        gcms[i] = DP_B240_GCM_AUTO;
        prefetches[i] = prefetch;
    }
    const int backend_list_active =
        apply_backend_list_env(prefilters, workers);
    const int prefetch_list_active =
        apply_prefetch_list_env(prefetches, workers);
    if (backend_list_active < 0 || prefetch_list_active < 0) {
        fputs("invalid DP_R18_BACKEND_LIST or DP_R18_PREFETCH_LIST\n",
              stderr);
        return 2;
    }

    dp_worker_pool_config_t config;
    memset(&config, 0, sizeof(config));
    config.worker_count = (size_t)workers;
    config.session_count = (size_t)workers;
    const size_t descriptors_per_worker = (batches + span - 1u) / span;
    config.queue_capacity = next_pow2(descriptors_per_worker);
    config.cpu_ids = cpu_ids;
    config.prefilter_backends = prefilters;
    config.gcm_backends = gcms;
    config.prefetch_distances = prefetches;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.enable_backend_startup_self_test = 1;
    config.require_cpu_accelerated_backends = 1;
    config.advise_hugepages = advise_hugepages;
    config.direct_owned_fast_path = direct_source;
    config.prepare_callback = prepare_worker;
    config.prepare_user = build_args;
    if (direct_source) {
        config.source_callback = source_worker;
        config.source_user = build_args;
    }

    dp_worker_pool_t *pool = NULL;
    if (dp_worker_pool_create(&pool, &config, specs) != 0) {
        fputs("worker pool init failed\n", stderr);
        return 1;
    }
    if (!direct_source) {
        for (int worker = 0; worker < workers; ++worker) {
            for (size_t batch = 0; batch < batches; batch += span) {
                const size_t count = batch + span <= batches ? span
                                                            : batches - batch;
                const dp_worker_submit_result_t rc =
                    dp_worker_pool_submit_span_index(
                        pool, (size_t)worker, &stores[worker][batch], count,
                        NULL, NULL);
                if (rc != DP_WORKER_SUBMIT_OK) {
                    fprintf(stderr,
                            "submit failed worker=%d batch=%zu rc=%d\n",
                            worker, batch, (int)rc);
                    return 1;
                }
            }
        }
    }

    const uint64_t total_descriptors =
        (uint64_t)workers * descriptors_per_worker;
    dp_worker_pool_close_ingress(pool);
    const uint64_t start = now_ns();
    dp_worker_pool_release(pool);
    if (dp_worker_pool_wait_drained(pool, UINT64_C(120000000000)) != 0) {
        fputs("worker pool timeout\n", stderr);
        return 1;
    }
    const uint64_t controller_elapsed = now_ns() - start;

    uint64_t accepted = 0u, rejected = 0u, total_cpu = 0u;
    uint64_t slowest_elapsed = 0u, earliest_start = UINT64_MAX;
    uint64_t latest_start = 0u, earliest_end = UINT64_MAX;
    uint64_t latest_end = 0u, max_depth = 0u, queue_full = 0u;
    int pinned = 0;
    int resolved_batch16 = 0, resolved_batch32 = 0;
    int resolved_evp = 0, resolved_vaes_mb16 = 0;
    int startup_self_test = 0;
    for (int worker = 0; worker < workers; ++worker) {
        dp_worker_runtime_stats_t stats;
        if (dp_worker_pool_get_stats(pool, (size_t)worker, &stats) != 0)
            return 1;
        accepted += stats.accepted_packets;
        rejected += stats.rejected_packets;
        total_cpu += stats.thread_cpu_ns;
        if (stats.active_elapsed_ns > slowest_elapsed)
            slowest_elapsed = stats.active_elapsed_ns;
        if (stats.active_start_ns != 0u && stats.active_start_ns < earliest_start)
            earliest_start = stats.active_start_ns;
        if (stats.active_start_ns > latest_start)
            latest_start = stats.active_start_ns;
        if (stats.active_end_ns != 0u && stats.active_end_ns < earliest_end)
            earliest_end = stats.active_end_ns;
        if (stats.active_end_ns > latest_end)
            latest_end = stats.active_end_ns;
        if (stats.max_queue_depth > max_depth)
            max_depth = stats.max_queue_depth;
        queue_full += stats.queue_full_events;
        pinned += stats.affinity_ok;
        resolved_batch16 +=
            stats.prefilter_backend == DP_B240_PREFILTER_BATCH16;
        resolved_batch32 +=
            stats.prefilter_backend == DP_B240_PREFILTER_BATCH32;
        resolved_evp += stats.gcm_backend == DP_B240_GCM_OPENSSL_EVP;
        resolved_vaes_mb16 += stats.gcm_backend == DP_B240_GCM_VAES_MB16;
        startup_self_test += stats.backend_startup_self_test_ok;
    }
    /* Persistent workers are initialized before the run. Measure from the
     * earliest first descriptor/source span to the latest worker drain. This
     * includes real inter-worker start skew but excludes one-time pool wakeup
     * and condition-variable release latency. */
    const uint64_t measured =
        earliest_start != UINT64_MAX && latest_end >= earliest_start
            ? latest_end - earliest_start
            : controller_elapsed;
    const uint64_t packets =
        (uint64_t)workers * batches * DP_B240_BATCH_WIDTH;
    const double service_gbps = (double)packets * DP_PACKET_LEN * 8.0 /
                                (double)measured;
    const double crypto_gbps = slowest_elapsed > 0u
                                   ? (double)packets * DP_PACKET_LEN * 8.0 /
                                         (double)slowest_elapsed
                                   : 0.0;
    const uint64_t start_skew =
        earliest_start != UINT64_MAX && latest_start >= earliest_start
            ? latest_start - earliest_start
            : 0u;
    const uint64_t finish_skew =
        earliest_end != UINT64_MAX && latest_end >= earliest_end
            ? latest_end - earliest_end
            : 0u;
    const double effective_cores = measured > 0u
                                       ? (double)total_cpu / (double)measured
                                       : 0.0;
    const double record_bits = (double)DP_PACKET_LEN * 8.0;
    const double mrecords_s = measured > 0u
                                  ? ((double)packets * 1000.0) /
                                        (double)measured
                                  : 0.0;
    const double ns_record = packets > 0u
                                 ? (double)measured / (double)packets
                                 : 0.0;
    const double us_batch32 = ns_record * 32.0 / 1000.0;
    const double cpu_gbps_per_core = total_cpu > 0u
                                         ? ((double)packets * record_bits) /
                                               (double)total_cpu
                                         : 0.0;
    const double projected_worker_capacity_gbps =
        cpu_gbps_per_core * (double)workers;
    char cpu_list_text[512];
    char backend_list_text[768];
    char prefetch_list_text[512];
    format_cpu_list(cpu_ids, workers, cpu_list_text, sizeof(cpu_list_text));
    format_backend_list(prefilters, workers, backend_list_text,
                        sizeof(backend_list_text));
    format_prefetch_list(prefetches, workers, prefetch_list_text,
                         sizeof(prefetch_list_text));
    printf("ROUND38_CPU_PROCESSING workers=%d sessions=%d batches_per_worker=%zu span=%zu ingress=%s requested_backend=%s requested_backend_profile=%s hugepages=%s prefetch=%u prefetch_profile=%s cpus=%s pinned=%d/%d resolved_batch16=%d resolved_batch32=%d resolved_evp=%d resolved_vaes_mb16=%d startup_self_test=%d/%d packets=%llu records=%llu accepted=%llu rejected=%llu measured_s=%.9f measured_ms=%.6f controller_s=%.9f worker_active_max_s=%.9f start_skew_us=%.3f finish_skew_us=%.3f thread_cpu_s=%.9f effective_cores=%.6f efficiency=%.6f mrecords_s=%.6f ns_record=%.6f us_batch32=%.6f cpu_gbps_per_core=%.6f projected_worker_capacity_gbps=%.6f slowest_worker_span_gbps=%.6f descriptors=%llu max_queue_depth=%llu queue_full=%llu wall_gbps=%.6f\n",
           workers, workers, batches, span, ingress_mode,
           backend_list_active ? "mixed" : backend_name,
           backend_list_text, advise_hugepages ? "madvise" : "off",
           prefetch, prefetch_list_text, cpu_list_text, pinned, workers,
           resolved_batch16, resolved_batch32, resolved_evp,
           resolved_vaes_mb16, startup_self_test, workers,
           (unsigned long long)packets, (unsigned long long)packets,
           (unsigned long long)accepted, (unsigned long long)rejected,
           (double)measured / 1e9, (double)measured / 1e6,
           (double)controller_elapsed / 1e9,
           (double)slowest_elapsed / 1e9,
           (double)start_skew / 1e3, (double)finish_skew / 1e3,
           (double)total_cpu / 1e9, effective_cores,
           effective_cores / (double)workers, mrecords_s, ns_record,
           us_batch32, cpu_gbps_per_core,
           projected_worker_capacity_gbps, crypto_gbps,
           (unsigned long long)total_descriptors,
           (unsigned long long)max_depth,
           (unsigned long long)queue_full, service_gbps);

    const char *require_native = getenv("DP_R38_REQUIRE_NATIVE");
    const int native_required = require_native &&
        (strcmp(require_native, "1") == 0 ||
         strcmp(require_native, "true") == 0 ||
         strcmp(require_native, "TRUE") == 0);
    const int native_ok = resolved_batch32 == workers &&
                          resolved_vaes_mb16 == workers &&
                          startup_self_test == workers;


    dp_worker_pool_destroy(pool);
    if (run_barrier_initialized)
        (void)pthread_barrier_destroy(&run_barrier);
    for (int i = 0; i < workers; ++i) free(stores[i]);
    free(prefetches);
    free(gcms);
    free(prefilters);
    free(build_args);
    free(stores);
    free(specs);
    if (native_required && !native_ok) return 3;
    return rejected == 0u && accepted == packets ? 0 : 1;
}
