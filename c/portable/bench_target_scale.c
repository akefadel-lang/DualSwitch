#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "dp_portable_verify.h"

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
#include <unistd.h>

#define DEFAULT_PACKET_PATH "../interop/block240_v6_packet.bin"
#define DEFAULT_DURATION_MS 1000u
#define DEFAULT_WARMUP_MS 200u
#define DEFAULT_BATCH 64u
#define DP_WIRE_BITS ((double)DP_PACKET_LEN * 8.0)

typedef struct {
    pthread_barrier_t *ready_barrier;
    uint64_t start_ns;
    uint64_t deadline_ns;
    unsigned batch;
    int cpu_id;
    uint8_t packet[DP_PACKET_LEN];
    uint8_t key_a[32];
    uint8_t key_b[32];
    uint64_t packets;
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

static uint64_t process_cpu_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint64_t thread_cpu_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int load_packet(const char *path, uint8_t packet[DP_PACKET_LEN]) {
    FILE *file = fopen(path, "rb");
    size_t count;
    int extra;
    if (!file) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }
    count = fread(packet, 1, DP_PACKET_LEN, file);
    extra = fgetc(file);
    fclose(file);
    if (count != DP_PACKET_LEN || extra != EOF) {
        fprintf(stderr, "%s: expected exactly %u bytes\n", path,
                (unsigned)DP_PACKET_LEN);
        return -1;
    }
    return 0;
}

static void init_keys(uint8_t key_a[32], uint8_t key_b[32]) {
    for (unsigned i = 0; i < 32u; ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x40u + i);
    }
}

static unsigned parse_u32(const char *text, const char *name) {
    char *end = NULL;
    unsigned long value;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || !end || *end != '\0' || value == 0u ||
        value > UINT32_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (unsigned)value;
}

static int get_allowed_cpus(int **out_ids, size_t *out_count) {
    cpu_set_t allowed;
    int *ids;
    size_t count = 0u;
    if (!out_ids || !out_count) return -1;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return -1;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) ++count;
    if (count == 0u) return -1;
    ids = calloc(count, sizeof(*ids));
    if (!ids) return -1;
    count = 0u;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed)) ids[count++] = cpu;
    *out_ids = ids;
    *out_count = count;
    return 0;
}

static void wait_until(uint64_t target_ns) {
    struct timespec deadline;
    int rc;
    deadline.tv_sec = (time_t)(target_ns / UINT64_C(1000000000));
    deadline.tv_nsec = (long)(target_ns % UINT64_C(1000000000));
    do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
    } while (rc == EINTR);
}

static void *worker_main(void *arg) {
    worker_t *worker = (worker_t *)arg;
    dp_portable_verifier_t verifier;
    cpu_set_t set;
    uint64_t count = 0u;
    uint64_t sink = 0u;
    uint64_t cpu_start = 0u, cpu_end = 0u;
    int rc;

    CPU_ZERO(&set);
    CPU_SET(worker->cpu_id, &set);
    rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (rc != 0) {
        worker->error = rc;
        pthread_barrier_wait(worker->ready_barrier);
        pthread_barrier_wait(worker->ready_barrier);
        return NULL;
    }
    if (dp_portable_verifier_init(&verifier,
                                  worker->key_a, sizeof(worker->key_a),
                                  worker->key_b, sizeof(worker->key_b),
                                  NULL, 0u) != 0) {
        worker->error = EINVAL;
        pthread_barrier_wait(worker->ready_barrier);
        pthread_barrier_wait(worker->ready_barrier);
        return NULL;
    }

    /* Warm this thread's private verifier and packet before synchronized start. */
    for (unsigned i = 0; i < 1024u; ++i) {
        dp_portable_verify_outcome_t outcome = dp_portable_verify_packet(
            &verifier, worker->packet, sizeof(worker->packet), NULL);
        sink += (uint64_t)outcome;
        if (outcome != DP_PORTABLE_VERIFY_VALID) worker->error = EPROTO;
    }

    /* Phase 1: all workers have pinned, initialized and warmed. */
    pthread_barrier_wait(worker->ready_barrier);
    /* Phase 2: main has installed a common future start/deadline. */
    pthread_barrier_wait(worker->ready_barrier);
    if (worker->error != 0) {
        dp_portable_verifier_clear(&verifier);
        return NULL;
    }
    wait_until(worker->start_ns);
    cpu_start = thread_cpu_ns();

    for (;;) {
        if (now_ns() >= worker->deadline_ns) break;
        for (unsigned i = 0; i < worker->batch; ++i) {
            dp_portable_verify_outcome_t outcome = dp_portable_verify_packet(
                &verifier, worker->packet, sizeof(worker->packet), NULL);
            sink += (uint64_t)outcome;
            if (outcome != DP_PORTABLE_VERIFY_VALID) {
                worker->error = EPROTO;
                goto done;
            }
        }
        count += worker->batch;
        if (now_ns() >= worker->deadline_ns) break;
    }

done:
    cpu_end = thread_cpu_ns();
    worker->packets = count;
    worker->end_ns = now_ns();
    worker->cpu_ns = cpu_end >= cpu_start ? cpu_end - cpu_start : 0u;
    worker->sink = sink;
    dp_portable_verifier_clear(&verifier);
    return NULL;
}

int main(int argc, char **argv) {
    const char *packet_path = DEFAULT_PACKET_PATH;
    const char *json_path = NULL;
    unsigned threads_requested = 1u;
    unsigned duration_ms = DEFAULT_DURATION_MS;
    unsigned warmup_ms = DEFAULT_WARMUP_MS;
    unsigned batch = DEFAULT_BATCH;
    uint8_t golden[DP_PACKET_LEN];
    uint8_t key_a[32], key_b[32];
    int *cpu_ids = NULL;
    size_t allowed_count = 0u;
    worker_t *workers = NULL;
    pthread_t *threads = NULL;
    pthread_barrier_t barrier;
    uint64_t start_ns = 0u, deadline_ns = 0u, cpu_start_ns = 0u, cpu_end_ns = 0u;
    uint64_t total_packets = 0u, latest_end_ns = 0u, sink = 0u;
    uint64_t total_thread_cpu_ns = 0u;
    unsigned zero_packet_threads = 0u;
    uint64_t min_packets = UINT64_MAX, max_packets = 0u;
    double mean_packets = 0.0, variance = 0.0;
    int exit_code = 1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--packet") == 0 && i + 1 < argc)
            packet_path = argv[++i];
        else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc)
            json_path = argv[++i];
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc)
            threads_requested = parse_u32(argv[++i], "threads");
        else if (strcmp(argv[i], "--duration-ms") == 0 && i + 1 < argc)
            duration_ms = parse_u32(argv[++i], "duration-ms");
        else if (strcmp(argv[i], "--warmup-ms") == 0 && i + 1 < argc)
            warmup_ms = parse_u32(argv[++i], "warmup-ms");
        else if (strcmp(argv[i], "--batch") == 0 && i + 1 < argc)
            batch = parse_u32(argv[++i], "batch");
        else {
            fprintf(stderr,
                    "usage: %s [--packet FILE] [--json FILE] [--threads N] "
                    "[--duration-ms N] [--warmup-ms N] [--batch N]\n",
                    argv[0]);
            return 2;
        }
    }

    if (load_packet(packet_path, golden) != 0) goto cleanup;
    init_keys(key_a, key_b);
    if (get_allowed_cpus(&cpu_ids, &allowed_count) != 0) {
        fprintf(stderr, "cannot read allowed CPU set: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((size_t)threads_requested > allowed_count) {
        fprintf(stderr, "requested %u threads but only %zu CPUs are allowed\n",
                threads_requested, allowed_count);
        goto cleanup;
    }

    workers = calloc(threads_requested, sizeof(*workers));
    threads = calloc(threads_requested, sizeof(*threads));
    if (!workers || !threads) {
        fprintf(stderr, "allocation failed\n");
        goto cleanup;
    }
    if (pthread_barrier_init(&barrier, NULL, threads_requested + 1u) != 0) {
        fprintf(stderr, "barrier init failed\n");
        goto cleanup;
    }

    for (unsigned i = 0; i < threads_requested; ++i) {
        workers[i].ready_barrier = &barrier;
        workers[i].start_ns = 0u;
        workers[i].deadline_ns = 0u;
        workers[i].batch = batch;
        workers[i].cpu_id = cpu_ids[i];
        memcpy(workers[i].packet, golden, sizeof(golden));
        memcpy(workers[i].key_a, key_a, sizeof(key_a));
        memcpy(workers[i].key_b, key_b, sizeof(key_b));
        if (pthread_create(&threads[i], NULL, worker_main, &workers[i]) != 0) {
            fprintf(stderr, "pthread_create failed at worker %u\n", i);
            /* The barrier cannot be completed safely after partial creation. */
            _Exit(1);
        }
    }

    /* Phase 1: wait until every worker is ready, then install a common
     * future start time. This avoids consuming the warmup window while
     * creating dozens of threads. */
    pthread_barrier_wait(&barrier);
    start_ns = now_ns() + (uint64_t)warmup_ms * UINT64_C(1000000);
    deadline_ns = start_ns + (uint64_t)duration_ms * UINT64_C(1000000);
    for (unsigned i = 0; i < threads_requested; ++i) {
        workers[i].start_ns = start_ns;
        workers[i].deadline_ns = deadline_ns;
    }
    cpu_start_ns = process_cpu_ns();
    pthread_barrier_wait(&barrier);

    for (unsigned i = 0; i < threads_requested; ++i)
        pthread_join(threads[i], NULL);
    cpu_end_ns = process_cpu_ns();

    for (unsigned i = 0; i < threads_requested; ++i) {
        if (workers[i].error != 0) {
            fprintf(stderr, "worker %u failed: %s\n", i,
                    strerror(workers[i].error));
            goto destroy_barrier;
        }
        total_packets += workers[i].packets;
        total_thread_cpu_ns += workers[i].cpu_ns;
        sink += workers[i].sink;
        if (workers[i].end_ns > latest_end_ns) latest_end_ns = workers[i].end_ns;
        if (workers[i].packets < min_packets) min_packets = workers[i].packets;
        if (workers[i].packets > max_packets) max_packets = workers[i].packets;
        if (workers[i].packets == 0u) ++zero_packet_threads;
    }
    mean_packets = (double)total_packets / (double)threads_requested;
    for (unsigned i = 0; i < threads_requested; ++i) {
        const double delta = (double)workers[i].packets - mean_packets;
        variance += delta * delta;
    }
    variance /= (double)threads_requested;

    {
        const uint64_t elapsed_ns = deadline_ns > start_ns
            ? deadline_ns - start_ns : 1u;
        const double elapsed_s = (double)elapsed_ns / 1e9;
        const double finish_lag_ms = latest_end_ns > deadline_ns
            ? (double)(latest_end_ns - deadline_ns) / 1e6 : 0.0;
        const double packets_per_second = (double)total_packets / elapsed_s;
        const double gbps = packets_per_second * DP_WIRE_BITS / 1e9;
        const double per_thread_pps = packets_per_second / (double)threads_requested;
        const double thread_cv = mean_packets > 0.0
            ? sqrt(variance) / mean_packets : 0.0;
        const double cpu_seconds = cpu_end_ns >= cpu_start_ns
            ? (double)(cpu_end_ns - cpu_start_ns) / 1e9 : 0.0;
        const double summed_thread_cpu_seconds = (double)total_thread_cpu_ns / 1e9;
        const double effective_cores = elapsed_s > 0.0
            ? summed_thread_cpu_seconds / elapsed_s : 0.0;
        const double cpu_ns_per_packet = total_packets != 0u
            ? (double)total_thread_cpu_ns / (double)total_packets : 0.0;

        printf("DualSwitch portable isolated scaling\n");
        printf("threads=%u duration=%.6f s packets=%" PRIu64
               " aggregate=%.0f pkt/s per_thread=%.0f pkt/s wire=%.6f Gbps\n",
               threads_requested, elapsed_s, total_packets,
               packets_per_second, per_thread_pps, gbps);
        printf("thread_min=%" PRIu64 " thread_max=%" PRIu64
               " thread_cv=%.6f zero_threads=%u finish_lag=%.3f ms "
               "process_cpu=%.6f s thread_cpu=%.6f s effective_cores=%.3f "
               "cpu_ns_per_packet=%.2f sink=%" PRIu64 "\n",
               min_packets, max_packets, thread_cv, zero_packet_threads,
               finish_lag_ms, cpu_seconds, summed_thread_cpu_seconds,
               effective_cores, cpu_ns_per_packet, sink);

        if (json_path) {
            FILE *json = fopen(json_path, "w");
            if (!json) {
                fprintf(stderr, "%s: %s\n", json_path, strerror(errno));
                goto destroy_barrier;
            }
            fprintf(json, "{\n");
            fprintf(json, "  \"format\": \"doublepulse-portable-scale-v1\",\n");
            fprintf(json, "  \"threads\": %u,\n", threads_requested);
            fprintf(json, "  \"allowed_cpus\": %zu,\n", allowed_count);
            fprintf(json, "  \"wire_bytes\": %u,\n", (unsigned)DP_PACKET_LEN);
            fprintf(json, "  \"duration_seconds\": %.9f,\n", elapsed_s);
            fprintf(json, "  \"total_packets\": %" PRIu64 ",\n", total_packets);
            fprintf(json, "  \"aggregate_packets_per_second\": %.6f,\n",
                    packets_per_second);
            fprintf(json, "  \"per_thread_packets_per_second\": %.6f,\n",
                    per_thread_pps);
            fprintf(json, "  \"wire_gbps\": %.9f,\n", gbps);
            fprintf(json, "  \"process_cpu_seconds\": %.9f,\n", cpu_seconds);
            fprintf(json, "  \"summed_thread_cpu_seconds\": %.9f,\n",
                    summed_thread_cpu_seconds);
            fprintf(json, "  \"effective_cores\": %.9f,\n", effective_cores);
            fprintf(json, "  \"cpu_ns_per_packet\": %.9f,\n", cpu_ns_per_packet);
            fprintf(json, "  \"thread_packet_min\": %" PRIu64 ",\n", min_packets);
            fprintf(json, "  \"thread_packet_max\": %" PRIu64 ",\n", max_packets);
            fprintf(json, "  \"thread_packet_cv\": %.9f,\n", thread_cv);
            fprintf(json, "  \"zero_packet_threads\": %u,\n", zero_packet_threads);
            fprintf(json, "  \"finish_lag_ms\": %.9f,\n", finish_lag_ms);
            fprintf(json, "  \"cpu_ids\": [");
            for (unsigned i = 0; i < threads_requested; ++i)
                fprintf(json, "%s%d", i == 0u ? "" : ", ", cpu_ids[i]);
            fprintf(json, "]\n}\n");
            fclose(json);
        }
    }
    exit_code = 0;

destroy_barrier:
    pthread_barrier_destroy(&barrier);
cleanup:
    free(workers);
    free(threads);
    free(cpu_ids);
    return exit_code;
}
