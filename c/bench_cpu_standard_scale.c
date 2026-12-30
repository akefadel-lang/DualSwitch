#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "dp_fast_verify_batch.h"
#include "dp_sha256_core.h"

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DEFAULT_PACKET_PATH "../interop/block240_v6_packet.bin"
#define DEFAULT_DURATION_MS 500u
#define DEFAULT_WARMUP_MS 100u
#define DEFAULT_BATCH_GROUPS 32u
#define DP_WIRE_BITS ((double)DP_PACKET_LEN * 8.0)

typedef struct {
    pthread_barrier_t *barrier;
    uint64_t start_ns;
    uint64_t deadline_ns;
    unsigned batch_groups;
    int cpu_id;
    uint8_t packets[32][DP_PACKET_LEN];
    uint8_t key_a[32];
    uint8_t key_b[32];
    uint64_t processed;
    uint64_t end_ns;
    uint64_t cpu_ns;
    uint64_t sink;
    int error;
} worker_t;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint64_t thread_cpu_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int load_packet(const char *path, uint8_t packet[DP_PACKET_LEN]) {
    FILE *file = fopen(path, "rb");
    if (!file) return -1;
    const size_t count = fread(packet, 1u, DP_PACKET_LEN, file);
    const int extra = fgetc(file);
    fclose(file);
    return count == DP_PACKET_LEN && extra == EOF ? 0 : -1;
}

static unsigned parse_u32(const char *text, const char *name) {
    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    if (errno != 0 || !end || *end != '\0' || value == 0u || value > UINT32_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (unsigned)value;
}

static int get_allowed_cpus(int **out_ids, size_t *out_count) {
    cpu_set_t allowed;
    size_t count = 0u;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return -1;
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

static void wait_until(uint64_t target_ns) {
    struct timespec ts = {
        .tv_sec = (time_t)(target_ns / UINT64_C(1000000000)),
        .tv_nsec = (long)(target_ns % UINT64_C(1000000000))
    };
    int rc;
    do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    } while (rc == EINTR);
}

static void *worker_main(void *opaque) {
    worker_t *worker = opaque;
    cpu_set_t set;
    dp_fast_verifier_batch_t verifier;
    const uint8_t *packet_ptrs[32];
    uint64_t nonces[32];
    uint64_t processed = 0u;
    uint64_t sink = 0u;

    CPU_ZERO(&set);
    CPU_SET(worker->cpu_id, &set);
    const int affinity_rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (affinity_rc != 0) worker->error = affinity_rc;
    if (dp_fast_verifier_batch_init(&verifier, worker->key_a, sizeof(worker->key_a),
                                    worker->key_b, sizeof(worker->key_b)) != 0)
        worker->error = EINVAL;
    for (unsigned lane = 0; lane < 32u; ++lane) packet_ptrs[lane] = worker->packets[lane];

    for (unsigned i = 0; i < 1024u && worker->error == 0; ++i) {
        const uint32_t mask = dp_fast_verify_batch32_mask(
            &verifier, packet_ptrs, DP_PACKET_LEN, nonces);
        sink ^= mask;
        if (mask != UINT32_MAX) worker->error = EPROTO;
    }

    pthread_barrier_wait(worker->barrier);
    pthread_barrier_wait(worker->barrier);
    if (worker->error != 0) {
        dp_fast_verifier_batch_free(&verifier);
        return NULL;
    }
    wait_until(worker->start_ns);
    const uint64_t cpu_start = thread_cpu_ns();

    while (now_ns() < worker->deadline_ns) {
        for (unsigned group = 0; group < worker->batch_groups; ++group) {
            const uint32_t mask = dp_fast_verify_batch32_mask(
                &verifier, packet_ptrs, DP_PACKET_LEN, nonces);
            sink ^= mask;
            if (mask != UINT32_MAX) {
                worker->error = EPROTO;
                goto done;
            }
            processed += 32u;
        }
    }

done:
    worker->cpu_ns = thread_cpu_ns() - cpu_start;
    worker->end_ns = now_ns();
    worker->processed = processed;
    worker->sink = sink;
    dp_fast_verifier_batch_free(&verifier);
    return NULL;
}

int main(int argc, char **argv) {
    const char *packet_path = DEFAULT_PACKET_PATH;
    const char *json_path = NULL;
    unsigned threads_requested = 1u;
    unsigned duration_ms = DEFAULT_DURATION_MS;
    unsigned warmup_ms = DEFAULT_WARMUP_MS;
    unsigned batch_groups = DEFAULT_BATCH_GROUPS;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--packet") == 0 && i + 1 < argc) packet_path = argv[++i];
        else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) json_path = argv[++i];
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads_requested = parse_u32(argv[++i], "threads");
        else if (strcmp(argv[i], "--duration-ms") == 0 && i + 1 < argc) duration_ms = parse_u32(argv[++i], "duration-ms");
        else if (strcmp(argv[i], "--warmup-ms") == 0 && i + 1 < argc) warmup_ms = parse_u32(argv[++i], "warmup-ms");
        else if (strcmp(argv[i], "--batch-groups") == 0 && i + 1 < argc) batch_groups = parse_u32(argv[++i], "batch-groups");
        else {
            fprintf(stderr, "usage: %s [--packet FILE] [--json FILE] [--threads N] [--duration-ms N] [--warmup-ms N] [--batch-groups N]\n", argv[0]);
            return 2;
        }
    }

    uint8_t golden[DP_PACKET_LEN];
    if (load_packet(packet_path, golden) != 0) {
        fprintf(stderr, "cannot load exact 338-byte packet: %s\n", packet_path);
        return 1;
    }
    int *cpu_ids = NULL;
    size_t allowed_count = 0u;
    if (get_allowed_cpus(&cpu_ids, &allowed_count) != 0 || threads_requested > allowed_count) {
        fprintf(stderr, "requested %u threads but allowed CPUs=%zu\n", threads_requested, allowed_count);
        free(cpu_ids);
        return 1;
    }

    worker_t *workers = calloc(threads_requested, sizeof(*workers));
    pthread_t *threads = calloc(threads_requested, sizeof(*threads));
    if (!workers || !threads) return 1;
    pthread_barrier_t barrier;
    if (pthread_barrier_init(&barrier, NULL, threads_requested + 1u) != 0) return 1;

    for (unsigned i = 0; i < threads_requested; ++i) {
        workers[i].barrier = &barrier;
        workers[i].cpu_id = cpu_ids[i];
        workers[i].batch_groups = batch_groups;
        for (unsigned lane = 0; lane < 32u; ++lane)
            memcpy(workers[i].packets[lane], golden, DP_PACKET_LEN);
        for (unsigned k = 0; k < 32u; ++k) {
            workers[i].key_a[k] = (uint8_t)(0x20u + k);
            workers[i].key_b[k] = (uint8_t)(0x40u + k);
        }
        if (pthread_create(&threads[i], NULL, worker_main, &workers[i]) != 0) _Exit(1);
    }

    pthread_barrier_wait(&barrier);
    const uint64_t start_ns = now_ns() + (uint64_t)warmup_ms * UINT64_C(1000000);
    const uint64_t deadline_ns = start_ns + (uint64_t)duration_ms * UINT64_C(1000000);
    for (unsigned i = 0; i < threads_requested; ++i) {
        workers[i].start_ns = start_ns;
        workers[i].deadline_ns = deadline_ns;
    }
    pthread_barrier_wait(&barrier);
    for (unsigned i = 0; i < threads_requested; ++i) pthread_join(threads[i], NULL);

    uint64_t total_packets = 0u, total_cpu_ns = 0u, latest_end_ns = 0u;
    uint64_t min_packets = UINT64_MAX, max_packets = 0u, sink = 0u;
    double variance = 0.0;
    for (unsigned i = 0; i < threads_requested; ++i) {
        if (workers[i].error != 0) {
            fprintf(stderr, "worker %u failed: %s\n", i, strerror(workers[i].error));
            return 1;
        }
        total_packets += workers[i].processed;
        total_cpu_ns += workers[i].cpu_ns;
        sink ^= workers[i].sink;
        if (workers[i].end_ns > latest_end_ns) latest_end_ns = workers[i].end_ns;
        if (workers[i].processed < min_packets) min_packets = workers[i].processed;
        if (workers[i].processed > max_packets) max_packets = workers[i].processed;
    }
    const double elapsed_s = (double)(deadline_ns - start_ns) / 1e9;
    const double pps = (double)total_packets / elapsed_s;
    const double mpps = pps / 1e6;
    const double gbps = pps * DP_WIRE_BITS / 1e9;
    const double mean = (double)total_packets / threads_requested;
    for (unsigned i = 0; i < threads_requested; ++i) {
        const double delta = (double)workers[i].processed - mean;
        variance += delta * delta;
    }
    variance /= threads_requested;
    const double thread_cv = mean > 0.0 ? sqrt(variance) / mean : 0.0;
    const double effective_cores = (double)total_cpu_ns / (double)(deadline_ns - start_ns);
    const double finish_lag_ms = latest_end_ns > deadline_ns
        ? (double)(latest_end_ns - deadline_ns) / 1e6 : 0.0;
    const char *backend = dp_cpu_has_avx512() ? "batch32-avx512" :
                          dp_cpu_has_avx2() ? "batch32-avx2-fallback" :
                          dp_cpu_has_sha_ni() ? "sha-ni-fallback" : "scalar-fallback";

    printf("DualSwitch cpu_accelerated Batch32 isolated scaling\n");
    printf("threads=%u backend=%s duration=%.6f packets=%" PRIu64
           " mpps=%.6f wire_gbps=%.6f per_thread_mpps=%.6f effective_cores=%.3f "
           "thread_cv=%.6f thread_min=%" PRIu64 " thread_max=%" PRIu64
           " finish_lag_ms=%.3f sink=%" PRIu64 "\n",
           threads_requested, backend, elapsed_s, total_packets, mpps, gbps,
           mpps / threads_requested, effective_cores, thread_cv,
           min_packets, max_packets, finish_lag_ms, sink);

    if (json_path) {
        FILE *json = fopen(json_path, "w");
        if (!json) return 1;
        fprintf(json, "{\n");
        fprintf(json, "  \"format\": \"doublepulse-cpu-standard-scale-v1\",\n");
        fprintf(json, "  \"profile\": \"cpu_accelerated\",\n");
        fprintf(json, "  \"threads\": %u,\n", threads_requested);
        fprintf(json, "  \"allowed_cpus\": %zu,\n", allowed_count);
        fprintf(json, "  \"backend\": \"%s\",\n", backend);
        fprintf(json, "  \"duration_seconds\": %.9f,\n", elapsed_s);
        fprintf(json, "  \"packets\": %" PRIu64 ",\n", total_packets);
        fprintf(json, "  \"mpps\": %.9f,\n", mpps);
        fprintf(json, "  \"wire_gbps\": %.9f,\n", gbps);
        fprintf(json, "  \"per_thread_mpps\": %.9f,\n", mpps / threads_requested);
        fprintf(json, "  \"effective_cores\": %.9f,\n", effective_cores);
        fprintf(json, "  \"thread_cv\": %.9f,\n", thread_cv);
        fprintf(json, "  \"finish_lag_ms\": %.9f\n", finish_lag_ms);
        fprintf(json, "}\n");
        fclose(json);
    }

    pthread_barrier_destroy(&barrier);
    free(workers);
    free(threads);
    free(cpu_ids);
    return 0;
}
