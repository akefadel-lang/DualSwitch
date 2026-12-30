#define _GNU_SOURCE
/* Measures the synchronous virtual-cache path including the exact 338-byte
 * stage copy and HMAC verification.  Packet generation is outside timing. */
#include "dp_prefilter_cache.h"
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
static void build_msg(uint8_t out[DP_PULSE_MESSAGE_LEN], const char domain[6],
                      const uint8_t commitment[32], uint64_t id) {
    memcpy(out, domain, 6); memcpy(out + 6, commitment, 32); put_u64_le(out + 38, id);
}
static void build_packet(uint64_t nonce, const dp_hmac_key_t *ka,
                         const dp_hmac_key_t *kb, uint8_t out[DP_PACKET_LEN]) {
    uint8_t c[32], a[DP_PULSE_MESSAGE_LEN], b[DP_PULSE_MESSAGE_LEN];
    put_u64_le(out, nonce); put_u64_le(out + 8, 1700000000000ULL + nonce);
    out[16] = DP_VERSION; out[17] = DP_ALGO_SUITE;
    memset(out + 18, 0x42, DP_CIPHERTEXT_FIELD_LEN);
    dp_sha256(out, 18 + DP_CIPHERTEXT_FIELD_LEN, c);
    build_msg(a, DP_DOMAIN_A, c, 0); build_msg(b, DP_DOMAIN_B, c, 1);
    if (dp_hmac_sha256_scalar(ka, a, sizeof(a), out + 18 + DP_CIPHERTEXT_FIELD_LEN) != 0 ||
        dp_hmac_sha256_scalar(kb, b, sizeof(b), out + 18 + DP_CIPHERTEXT_FIELD_LEN + 32) != 0) abort();
}
static double now_sec(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}
static void pin_cpu(int cpu) {
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

typedef struct {
    const uint8_t (*source)[DP_PACKET_LEN];
    size_t count;
    uint8_t ka[24], kb[24];
    int cpu;
    pthread_barrier_t *start, *finish;
    double elapsed;
    int ok;
} arg_t;

static void *worker(void *ptr) {
    arg_t *a = ptr; pin_cpu(a->cpu);
    dp_prefilter_cache_t cache;
    dp_fast_verifier_batch_t verifier;
    if (dp_prefilter_cache_init(&cache) != 0 ||
        dp_fast_verifier_batch_init(&verifier, a->ka, 24, a->kb, 24) != 0) abort();
    const uint8_t *ptrs[32]; uint64_t nonces[32];
    for (int k = 0; k < 32; ++k) ptrs[k] = a->source[k];
    a->ok = dp_prefilter_cache_stage_verify32_mask(&cache, &verifier, ptrs, nonces) == 0xffffffffu;
    pthread_barrier_wait(a->start);
    double t0 = now_sec(); uint32_t mask = 0;
    for (size_t i = 0; i + 32 <= a->count; i += 32) {
        for (int k = 0; k < 32; ++k) ptrs[k] = a->source[i + (size_t)k];
        mask = dp_prefilter_cache_stage_verify32_mask(&cache, &verifier, ptrs, nonces);
    }
    a->elapsed = now_sec() - t0;
    if (mask != 0xffffffffu) a->ok = 0;
    pthread_barrier_wait(a->finish);
    dp_fast_verifier_batch_free(&verifier); dp_prefilter_cache_destroy(&cache);
    return NULL;
}

static size_t parse_list(const char *s, int out[64]) {
    char *copy = strdup(s); if (!copy) return 0; size_t n = 0;
    for (char *t = strtok(copy, ","); t && n < 64; t = strtok(NULL, ",")) out[n++] = atoi(t);
    free(copy); return n;
}

static void run(int threads, size_t count, const uint8_t (*source)[DP_PACKET_LEN]) {
    pthread_t *ids = calloc((size_t)threads, sizeof(*ids));
    arg_t *args = calloc((size_t)threads, sizeof(*args));
    pthread_barrier_t start, finish;
    pthread_barrier_init(&start, NULL, (unsigned)threads + 1u);
    pthread_barrier_init(&finish, NULL, (unsigned)threads + 1u);
    const uint8_t ka[24] = "sequential-bench-key-a-1";
    const uint8_t kb[24] = "sequential-bench-key-b-2";
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    for (int i = 0; i < threads; ++i) {
        args[i].source = source; args[i].count = count;
        memcpy(args[i].ka, ka, 24); memcpy(args[i].kb, kb, 24);
        args[i].cpu = ncpu > 0 ? i % (int)ncpu : 0;
        args[i].start = &start; args[i].finish = &finish;
        if (pthread_create(&ids[i], NULL, worker, &args[i]) != 0) abort();
    }
    pthread_barrier_wait(&start); double t0 = now_sec();
    pthread_barrier_wait(&finish); double wall = now_sec() - t0;
    int ok = 1; double sum = 0;
    for (int i = 0; i < threads; ++i) { pthread_join(ids[i], NULL); ok &= args[i].ok; sum += args[i].elapsed; }
    double ops = (double)count * threads / wall;
    printf("threads=%-2d cache_copy+verify ops/s=%-12.0f wire_gbps=%-8.3f avg_thread_ops/s=%-10.0f checks=%s\n",
           threads, ops, ops * DP_PACKET_LEN * 8.0 / 1e9,
           (double)count / (sum / threads), ok ? "PASS" : "FAIL");
    pthread_barrier_destroy(&start); pthread_barrier_destroy(&finish); free(ids); free(args);
}

int main(int argc, char **argv) {
    int counts[64] = {1,4,6,7,8,9}; size_t ncounts = 6; size_t count = 100000;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) ncounts = parse_list(argv[++i], counts);
        else if (!strcmp(argv[i], "--packets") && i + 1 < argc) count = (size_t)strtoull(argv[++i], NULL, 10);
        else return 2;
    }
    count = (count / 32u) * 32u; if (count < 32u) return 2;
    const uint8_t ka_bytes[24] = "sequential-bench-key-a-1";
    const uint8_t kb_bytes[24] = "sequential-bench-key-b-2";
    dp_hmac_key_t ka, kb; dp_hmac_key_init(&ka, ka_bytes, 24); dp_hmac_key_init(&kb, kb_bytes, 24);
    uint8_t (*source)[DP_PACKET_LEN] = malloc(count * DP_PACKET_LEN); if (!source) return 1;
    for (size_t i = 0; i < count; ++i) build_packet(i + 1, &ka, &kb, source[i]);
    printf("virtual cache benchmark includes 338-byte stage copy; packets/thread=%zu\n", count);
    for (size_t i = 0; i < ncounts; ++i) run(counts[i], count, (const uint8_t (*)[DP_PACKET_LEN])source);
    free(source); return 0;
}
