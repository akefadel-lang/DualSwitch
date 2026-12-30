#define _GNU_SOURCE
/* Staged prefilter benchmark: compares legacy packed/shared packet storage with
 * an aligned worker-local packet pool, and batch16 with the batch16x2 prefetch
 * integration width.  Packet construction and pool allocation are outside the
 * timed region; HMAC verification and signature comparison remain inside. */
#include "dp_fast_verify_batch.h"
#include "dp_packet_pool.h"
#include "dp_sha256_core.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst[i] = (uint8_t)(v >> (8 * i));
}

static void build_pulse_msg(uint8_t out[DP_PULSE_MESSAGE_LEN], const char domain[6],
                            const uint8_t commitment[32], uint64_t pulse_id) {
    memcpy(out, domain, 6);
    memcpy(out + 6, commitment, 32);
    put_u64_le(out + 38, pulse_id);
}

static void build_packet_local(uint64_t nonce, uint64_t timestamp,
                               const dp_hmac_key_t *key_a, const dp_hmac_key_t *key_b,
                               uint8_t out_pkt[DP_PACKET_LEN]) {
    uint8_t commitment[32];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    put_u64_le(out_pkt, nonce);
    put_u64_le(out_pkt + 8, timestamp);
    out_pkt[16] = DP_VERSION;
    out_pkt[17] = DP_ALGO_SUITE;
    memset(out_pkt + 18, 0x42, DP_CIPHERTEXT_FIELD_LEN);
    dp_sha256(out_pkt, 18 + DP_CIPHERTEXT_FIELD_LEN, commitment);
    build_pulse_msg(msg_a, DP_DOMAIN_A, commitment, 0);
    build_pulse_msg(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a),
                              out_pkt + 18 + DP_CIPHERTEXT_FIELD_LEN) != 0 ||
        dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b),
                              out_pkt + 18 + DP_CIPHERTEXT_FIELD_LEN + 32) != 0) {
        abort();
    }
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void pin_to_cpu(int cpu) {
    if (cpu < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

typedef struct {
    const uint8_t (*shared_pkts)[DP_PACKET_LEN];
    size_t count;
    uint8_t key_a[24];
    uint8_t key_b[24];
    int cpu;
    int worker_local;
    unsigned batch;
    pthread_barrier_t *start_barrier;
    pthread_barrier_t *finish_barrier;
    double elapsed;
    int checks_ok;
} worker_arg_t;

static const uint8_t *pool_packet(const dp_packet_pool_t *pool, size_t index) {
    return dp_packet_pool_slot_const(pool, index);
}

static void *worker(void *arg_) {
    worker_arg_t *arg = (worker_arg_t *)arg_;
    pin_to_cpu(arg->cpu);

    dp_hmac_key_t key_a_scalar, key_b_scalar;
    dp_hmac_key_init(&key_a_scalar, arg->key_a, sizeof(arg->key_a));
    dp_hmac_key_init(&key_b_scalar, arg->key_b, sizeof(arg->key_b));

    dp_packet_pool_t local_pool;
    memset(&local_pool, 0, sizeof(local_pool));
    if (arg->worker_local) {
        if (dp_packet_pool_init(&local_pool, arg->count) != 0) abort();
        for (size_t i = 0; i < arg->count; ++i) {
            uint8_t *slot = dp_packet_pool_slot(&local_pool, i);
            build_packet_local((uint64_t)i + 1u, 1700000000000ULL + (uint64_t)i,
                               &key_a_scalar, &key_b_scalar, slot);
        }
    }

    dp_fast_verifier_batch_t verifier;
    if (dp_fast_verifier_batch_init(&verifier,
                                    arg->key_a, sizeof(arg->key_a),
                                    arg->key_b, sizeof(arg->key_b)) != 0) abort();

    const uint8_t *ptrs[32];
    uint64_t nonces[32];
    const size_t width = arg->batch;
    for (size_t k = 0; k < width; ++k) {
        ptrs[k] = arg->worker_local
            ? pool_packet(&local_pool, k)
            : arg->shared_pkts[k];
    }
    uint32_t pre_mask = width == 32u
        ? dp_fast_verify_batch32_mask(&verifier, ptrs, DP_PACKET_LEN, nonces)
        : (uint32_t)dp_fast_verify_batch16_mask(&verifier, ptrs, DP_PACKET_LEN, nonces);
    const uint32_t expected_mask = width == 32u ? 0xffffffffu : 0xffffu;
    arg->checks_ok = pre_mask == expected_mask;

    pthread_barrier_wait(arg->start_barrier);
    const double t0 = now_sec();
    uint32_t last_mask = 0u;
    for (size_t i = 0; i + width <= arg->count; i += width) {
        for (size_t k = 0; k < width; ++k) {
            ptrs[k] = arg->worker_local
                ? pool_packet(&local_pool, i + k)
                : arg->shared_pkts[i + k];
        }
        last_mask = width == 32u
            ? dp_fast_verify_batch32_mask(&verifier, ptrs, DP_PACKET_LEN, nonces)
            : (uint32_t)dp_fast_verify_batch16_mask(&verifier, ptrs, DP_PACKET_LEN, nonces);
    }
    arg->elapsed = now_sec() - t0;
    if (last_mask != expected_mask) arg->checks_ok = 0;

    /* Publish timed completion before secure pool destruction.  The worker-
     * local pool deliberately zeros packet bytes on destroy; that security
     * cleanup must not be misreported as prefilter work. */
    pthread_barrier_wait(arg->finish_barrier);

    dp_fast_verifier_batch_free(&verifier);
    if (arg->worker_local) dp_packet_pool_destroy(&local_pool);
    return NULL;
}

static size_t parse_thread_list(const char *text, int out[64]) {
    char *copy = strdup(text);
    if (!copy) return 0u;
    size_t count = 0u;
    for (char *tok = strtok(copy, ","); tok && count < 64u; tok = strtok(NULL, ",")) {
        char *end = NULL;
        long value = strtol(tok, &end, 10);
        if (!end || *end != '\0' || value < 1 || value > 4096) {
            free(copy);
            return 0u;
        }
        out[count++] = (int)value;
    }
    free(copy);
    return count;
}

static void run_point(int n_threads, size_t n_per_thread, unsigned batch,
                      int worker_local, int pin) {
    const uint8_t key_a_bytes[24] = "sequential-bench-key-a-1";
    const uint8_t key_b_bytes[24] = "sequential-bench-key-b-2";
    dp_hmac_key_t key_a_scalar, key_b_scalar;
    dp_hmac_key_init(&key_a_scalar, key_a_bytes, 24);
    dp_hmac_key_init(&key_b_scalar, key_b_bytes, 24);

    const size_t total = (n_per_thread / batch) * batch;
    uint8_t (*shared_pkts)[DP_PACKET_LEN] = NULL;
    if (!worker_local) {
        shared_pkts = malloc(total * DP_PACKET_LEN);
        if (!shared_pkts) abort();
        for (size_t i = 0; i < total; ++i)
            build_packet_local((uint64_t)i + 1u, 1700000000000ULL + (uint64_t)i,
                               &key_a_scalar, &key_b_scalar, shared_pkts[i]);
    }

    pthread_t *threads = calloc((size_t)n_threads, sizeof(*threads));
    worker_arg_t *args = calloc((size_t)n_threads, sizeof(*args));
    if (!threads || !args) abort();
    pthread_barrier_t start_barrier, finish_barrier;
    pthread_barrier_init(&start_barrier, NULL, (unsigned)n_threads + 1u);
    pthread_barrier_init(&finish_barrier, NULL, (unsigned)n_threads + 1u);
    const long ncpu = pin ? sysconf(_SC_NPROCESSORS_ONLN) : -1;

    for (int i = 0; i < n_threads; ++i) {
        args[i].shared_pkts = (const uint8_t (*)[DP_PACKET_LEN])shared_pkts;
        args[i].count = total;
        memcpy(args[i].key_a, key_a_bytes, 24);
        memcpy(args[i].key_b, key_b_bytes, 24);
        args[i].cpu = ncpu > 0 ? i % (int)ncpu : -1;
        args[i].worker_local = worker_local;
        args[i].batch = batch;
        args[i].start_barrier = &start_barrier;
        args[i].finish_barrier = &finish_barrier;
    }

    for (int i = 0; i < n_threads; ++i)
        if (pthread_create(&threads[i], NULL, worker, &args[i]) != 0) abort();
    pthread_barrier_wait(&start_barrier);
    const double t0 = now_sec();
    pthread_barrier_wait(&finish_barrier);
    const double wall = now_sec() - t0;
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);

    int checks_ok = 1;
    double elapsed_sum = 0.0;
    double max_elapsed = 0.0;
    for (int i = 0; i < n_threads; ++i) {
        checks_ok &= args[i].checks_ok;
        elapsed_sum += args[i].elapsed;
        if (args[i].elapsed > max_elapsed) max_elapsed = args[i].elapsed;
    }

    /* The main thread can be descheduled immediately after the start barrier
     * and resume only after workers have already consumed part of the input.
     * Using the main-thread barrier wall time as the headline denominator can
     * therefore overstate throughput on a VM.  The slowest worker's complete
     * timed interval is conservative and represents when the whole batch is
     * actually finished.  Keep barrier_wall_ops/s only as a diagnostic. */
    const double ops_s = ((double)total * n_threads) / max_elapsed;
    const double gbps = ops_s * DP_PACKET_LEN * 8.0 / 1e9;
    const double avg_thread_ops = (double)total / (elapsed_sum / n_threads);
    const double barrier_wall_ops = ((double)total * n_threads) / wall;
    printf("threads=%-2d batch=%-2u pool=%-12s ops/s=%-12.0f wire_gbps=%-8.3f avg_thread_ops/s=%-10.0f barrier_wall_ops/s=%-12.0f checks=%s\n",
           n_threads, batch, worker_local ? "worker-local" : "shared-packed",
           ops_s, gbps, avg_thread_ops, barrier_wall_ops, checks_ok ? "PASS" : "FAIL");
    if (!checks_ok) abort();

    pthread_barrier_destroy(&start_barrier);
    pthread_barrier_destroy(&finish_barrier);
    free(shared_pkts);
    free(threads);
    free(args);
}

int main(int argc, char **argv) {
    int counts[64] = {1, 4, 6, 7, 8};
    size_t count_len = 5u;
    size_t packets = 100000u;
    unsigned batch = 32u;
    int worker_local = 1;
    int pin = 1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            count_len = parse_thread_list(argv[++i], counts);
            if (count_len == 0u) return 2;
        } else if (strcmp(argv[i], "--packets") == 0 && i + 1 < argc) {
            packets = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--batch") == 0 && i + 1 < argc) {
            batch = (unsigned)strtoul(argv[++i], NULL, 10);
            if (batch != 16u && batch != 32u) return 2;
        } else if (strcmp(argv[i], "--shared") == 0) {
            worker_local = 0;
        } else if (strcmp(argv[i], "--worker-local") == 0) {
            worker_local = 1;
        } else if (strcmp(argv[i], "--no-pin") == 0) {
            pin = 0;
        } else {
            fprintf(stderr, "usage: %s [--threads list] [--packets N] [--batch 16|32] [--shared|--worker-local] [--no-pin]\n", argv[0]);
            return 2;
        }
    }
    if (packets < batch) return 2;

    printf("staged prefilter: batch=%u pool=%s packets/thread=%zu pin=%s\n",
           batch, worker_local ? "worker-local" : "shared-packed", packets,
           pin ? "on" : "off");
    for (size_t i = 0; i < count_len; ++i)
        run_point(counts[i], packets, batch, worker_local, pin);
    return 0;
}
