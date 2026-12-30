#define _GNU_SOURCE
#include "dp_fast_verify_batch.h"
#include "dp_packet_pool.h"
#include "dp_sha256_core.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    BACKEND_SHANI = 0,
    BACKEND_BATCH16,
    BACKEND_BATCH32,
} backend_t;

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

static int pin_to_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static const char *backend_name(backend_t backend) {
    switch (backend) {
        case BACKEND_SHANI: return "sha-ni";
        case BACKEND_BATCH16: return "batch16";
        case BACKEND_BATCH32: return "batch32";
    }
    return "unknown";
}

static size_t backend_width(backend_t backend) {
    return backend == BACKEND_BATCH32 ? 32u : backend == BACKEND_BATCH16 ? 16u : 1u;
}

typedef struct {
    size_t count;
    size_t repeats;
    int cpu;
    backend_t backend;
    pthread_barrier_t *start_barrier;
    pthread_barrier_t *finish_barrier;
    double elapsed;
    int checks_ok;
    int affinity_rc;
} worker_arg_t;

static void *worker(void *arg_) {
    worker_arg_t *arg = (worker_arg_t *)arg_;
    arg->affinity_rc = pin_to_cpu(arg->cpu);

    static const uint8_t key_a_bytes[24] = "sequential-bench-key-a-1";
    static const uint8_t key_b_bytes[24] = "sequential-bench-key-b-2";
    dp_hmac_key_t key_a_scalar, key_b_scalar;
    dp_hmac_key_init(&key_a_scalar, key_a_bytes, sizeof(key_a_bytes));
    dp_hmac_key_init(&key_b_scalar, key_b_bytes, sizeof(key_b_bytes));

    dp_packet_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    if (dp_packet_pool_init(&pool, arg->count) != 0) abort();
    for (size_t i = 0; i < arg->count; ++i) {
        build_packet_local((uint64_t)i + 1u, 1700000000000ULL + (uint64_t)i,
                           &key_a_scalar, &key_b_scalar,
                           dp_packet_pool_slot(&pool, i));
    }

    dp_fast_verifier_batch_t verifier;
    if (dp_fast_verifier_batch_init(&verifier,
                                    key_a_bytes, sizeof(key_a_bytes),
                                    key_b_bytes, sizeof(key_b_bytes)) != 0) abort();

    const size_t width = backend_width(arg->backend);
    const uint8_t *ptrs[32];
    uint64_t nonces[32];
    dp_batch_verify_outcome_t outcome = DP_BVERIFY_BAD_LENGTH;
    uint64_t nonce = 0u;
    arg->checks_ok = 1;

    if (arg->backend == BACKEND_SHANI) {
        dp_fast_verify_single_shani(&verifier, dp_packet_pool_slot_const(&pool, 0),
                                    DP_PACKET_LEN, &outcome, &nonce);
        arg->checks_ok = outcome == DP_BVERIFY_PREFILTER_VALID && nonce == 1u;
    } else {
        for (size_t k = 0; k < width; ++k)
            ptrs[k] = dp_packet_pool_slot_const(&pool, k);
        const uint32_t mask = arg->backend == BACKEND_BATCH32
            ? dp_fast_verify_batch32_mask(&verifier, ptrs, DP_PACKET_LEN, nonces)
            : (uint32_t)dp_fast_verify_batch16_mask(&verifier, ptrs, DP_PACKET_LEN, nonces);
        const uint32_t expected = width == 32u ? UINT32_MAX : UINT16_MAX;
        arg->checks_ok = mask == expected;
    }

    pthread_barrier_wait(arg->start_barrier);
    const double t0 = now_sec();
    for (size_t repeat = 0; repeat < arg->repeats; ++repeat) {
        if (arg->backend == BACKEND_SHANI) {
            for (size_t i = 0; i < arg->count; ++i) {
                dp_fast_verify_single_shani(&verifier, dp_packet_pool_slot_const(&pool, i),
                                            DP_PACKET_LEN, &outcome, &nonce);
                if (outcome != DP_BVERIFY_PREFILTER_VALID) arg->checks_ok = 0;
            }
        } else {
            for (size_t i = 0; i + width <= arg->count; i += width) {
                for (size_t k = 0; k < width; ++k)
                    ptrs[k] = dp_packet_pool_slot_const(&pool, i + k);
                const uint32_t mask = arg->backend == BACKEND_BATCH32
                    ? dp_fast_verify_batch32_mask(&verifier, ptrs, DP_PACKET_LEN, nonces)
                    : (uint32_t)dp_fast_verify_batch16_mask(&verifier, ptrs, DP_PACKET_LEN, nonces);
                const uint32_t expected = width == 32u ? UINT32_MAX : UINT16_MAX;
                if (mask != expected) arg->checks_ok = 0;
            }
        }
    }
    arg->elapsed = now_sec() - t0;
    pthread_barrier_wait(arg->finish_barrier);

    dp_fast_verifier_batch_free(&verifier);
    dp_packet_pool_destroy(&pool);
    return NULL;
}

static backend_t parse_backend(const char *text) {
    if (strcmp(text, "sha-ni") == 0 || strcmp(text, "shani") == 0) return BACKEND_SHANI;
    if (strcmp(text, "batch16") == 0) return BACKEND_BATCH16;
    if (strcmp(text, "batch32") == 0) return BACKEND_BATCH32;
    fprintf(stderr, "invalid backend: %s\n", text);
    exit(2);
}

int main(int argc, char **argv) {
    int threads = 8;
    size_t packets = 65536u;
    size_t repeats = 64u;
    backend_t backend = BACKEND_BATCH32;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--packets") == 0 && i + 1 < argc) {
            packets = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--repeats") == 0 && i + 1 < argc) {
            repeats = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
            backend = parse_backend(argv[++i]);
        } else {
            fprintf(stderr, "usage: %s [--threads N] [--packets N] [--repeats N] [--backend sha-ni|batch16|batch32]\n", argv[0]);
            return 2;
        }
    }
    if (threads < 1 || threads > 256 || packets < backend_width(backend)) return 2;
    const size_t width = backend_width(backend);
    packets = (packets / width) * width;

    pthread_t *tids = calloc((size_t)threads, sizeof(*tids));
    worker_arg_t *args = calloc((size_t)threads, sizeof(*args));
    if (!tids || !args) abort();
    pthread_barrier_t start_barrier, finish_barrier;
    pthread_barrier_init(&start_barrier, NULL, (unsigned)threads + 1u);
    pthread_barrier_init(&finish_barrier, NULL, (unsigned)threads + 1u);

    for (int i = 0; i < threads; ++i) {
        args[i].count = packets;
        args[i].repeats = repeats;
        args[i].cpu = i;
        args[i].backend = backend;
        args[i].start_barrier = &start_barrier;
        args[i].finish_barrier = &finish_barrier;
        if (pthread_create(&tids[i], NULL, worker, &args[i]) != 0) abort();
    }
    pthread_barrier_wait(&start_barrier);
    pthread_barrier_wait(&finish_barrier);
    for (int i = 0; i < threads; ++i) pthread_join(tids[i], NULL);

    double max_elapsed = 0.0;
    int checks_ok = 1;
    int affinity_ok = 1;
    for (int i = 0; i < threads; ++i) {
        if (args[i].elapsed > max_elapsed) max_elapsed = args[i].elapsed;
        checks_ok &= args[i].checks_ok;
        affinity_ok &= args[i].affinity_rc == 0;
    }
    const double ops_s = (double)(packets * repeats * (size_t)threads) / max_elapsed;
    const double gbps = ops_s * DP_PACKET_LEN * 8.0 / 1e9;
    printf("backend=%-7s threads=%d packets/thread=%zu repeats=%zu ops/s=%.0f wire_gbps=%.3f slowest_worker_s=%.6f checks=%s affinity=%s\n",
           backend_name(backend), threads, packets, repeats, ops_s, gbps, max_elapsed,
           checks_ok ? "PASS" : "FAIL", affinity_ok ? "PASS" : "FAIL");

    pthread_barrier_destroy(&start_barrier);
    pthread_barrier_destroy(&finish_barrier);
    free(tids);
    free(args);
    return checks_ok && affinity_ok ? 0 : 1;
}
