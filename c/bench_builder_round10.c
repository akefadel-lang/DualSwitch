#define _GNU_SOURCE
#include "dp_block240.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
static int pin_cpu(int cpu) {
#ifdef __linux__
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
    (void)cpu; return 1;
#endif
}
static void make_config(dp_b240_session_config_t *c, uint64_t shard) {
    memset(c, 0, sizeof(*c));
    c->sender_id = 0x1000u + shard; c->receiver_id = 0x2000u + shard;
    c->session_id = 0x3000u + shard; c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1; c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = (uint8_t)shard; c->nonce_prefix[3] = (uint8_t)(shard >> 8);
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(i + shard);
        c->hmac_key_a[i] = (uint8_t)(0x20 + i + shard);
        c->hmac_key_b[i] = (uint8_t)(0x40 + i + shard);
    }
}
typedef struct {
    int cpu; size_t batches; dp_b240_signature_backend_t signature;
    uint64_t packets; double elapsed; int affinity_ok; pthread_barrier_t *barrier;
} arg_t;
static void *worker(void *vp) {
    arg_t *a = vp;
    dp_b240_session_config_t config; dp_b240_builder_t builder;
    uint8_t payload[32][DP_B240_PAYLOAD_LEN]; const uint8_t *payloads[32];
    uint8_t packets[32][DP_PACKET_LEN]; uint8_t *outs[32];
    uint64_t seq[32], ts[32];
    a->affinity_ok = pin_cpu(a->cpu);
    make_config(&config, (uint64_t)a->cpu + 1u);
    if (dp_b240_builder_init(&builder, &config) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_builder_set_signature_backend(&builder, a->signature) != 0) abort();
    for (size_t lane = 0; lane < 32; ++lane) {
        payloads[lane] = payload[lane]; outs[lane] = packets[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)((i * 17u + lane * 5u + a->cpu) & 0xffu);
    }
    pthread_barrier_wait(a->barrier);
    const double start = now_sec();
    const uint64_t base = ((uint64_t)a->cpu + 1u) << 44;
    for (size_t batch = 0; batch < a->batches; ++batch) {
        for (size_t lane = 0; lane < 32; ++lane) {
            seq[lane] = base + batch * 32u + lane + 1u;
            ts[lane] = UINT64_C(1000000) + batch * 32u + lane;
        }
        if (dp_b240_builder_build_batch32(&builder, seq, ts, payloads, outs) != 0) abort();
        a->packets += 32;
    }
    a->elapsed = now_sec() - start;
    dp_b240_builder_free(&builder);
    return NULL;
}
static dp_b240_signature_backend_t parse_sig(const char *s) {
    if (!s || strcmp(s, "auto") == 0) return DP_B240_SIGNATURE_AUTO;
    if (strcmp(s, "legacy") == 0) return DP_B240_SIGNATURE_LEGACY_BYTES;
    if (strcmp(s, "fused") == 0) return DP_B240_SIGNATURE_FUSED_AVX512_STATE;
    fprintf(stderr, "signature backend must be legacy|fused|auto\n"); exit(2);
}
int main(int argc, char **argv) {
    int threads = argc > 1 ? atoi(argv[1]) : 8;
    size_t batches = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 8192u;
    dp_b240_signature_backend_t sig = parse_sig(argc > 3 ? argv[3] : "auto");
    int cpu_base = argc > 4 ? atoi(argv[4]) : 0;
    pthread_t *t = calloc((size_t)threads, sizeof(*t));
    arg_t *a = calloc((size_t)threads, sizeof(*a));
    pthread_barrier_t barrier; pthread_barrier_init(&barrier, NULL, (unsigned)threads + 1u);
    for (int i = 0; i < threads; ++i) {
        a[i].cpu = cpu_base + i; a[i].batches = batches; a[i].signature = sig; a[i].barrier = &barrier;
        pthread_create(&t[i], NULL, worker, &a[i]);
    }
    pthread_barrier_wait(&barrier);
    uint64_t packets = 0; double wall = 0.0; int affinity = 1;
    for (int i = 0; i < threads; ++i) {
        pthread_join(t[i], NULL); packets += a[i].packets;
        if (a[i].elapsed > wall) wall = a[i].elapsed;
        if (!a[i].affinity_ok) affinity = 0;
    }
    const double pps = (double)packets / wall;
    const double gbps = pps * DP_PACKET_LEN * 8.0 / 1e9;
    printf("mode=batch32_build gcm=vaes-vpclmul-mb16 signature=%s threads=%d affinity=%s packets=%llu seconds=%.6f ops_s=%.0f gbps=%.3f\n",
           dp_b240_signature_backend_name(sig), threads, affinity ? "PASS" : "FAIL",
           (unsigned long long)packets, wall, pps, gbps);
    pthread_barrier_destroy(&barrier); free(t); free(a); return 0;
}
