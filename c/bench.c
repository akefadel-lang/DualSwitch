/* Benchmark: DualSwitch C port.
 * Measures handshake, PBKDF2 key derivation, packet build, fast verify,
 * and full AES-GCM verify throughput/latency. Mirrors python/benchmark.py
 * so the numbers are directly comparable. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dp_packet.h"
#include "dp_engine.h"
#include "dp_fast_verify.h"
#include "dp_handshake.h"

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void bench(const char *name, void (*fn)(void *), void *ctx, int iterations, int warmup) {
    for (int i = 0; i < warmup; i++) fn(ctx);
    double t0 = now_sec();
    for (int i = 0; i < iterations; i++) fn(ctx);
    double elapsed = now_sec() - t0;
    double ops_per_sec = iterations / elapsed;
    double avg_us = (elapsed / iterations) * 1e6;
    printf("%-32s %12.0f ops/s   %8.2f us/op   (%d iters, %.3fs)\n",
           name, ops_per_sec, avg_us, iterations, elapsed);
}

/* --- 1. Handshake --- */
static void do_handshake(void *ctx) {
    (void)ctx;
    dp_handshake_keys_t client, server;
    dp_perform_handshake(&client, &server);
}

/* --- 2. PBKDF2 --- */
typedef struct { uint8_t salt[16]; } pbkdf2_ctx_t;
static void do_pbkdf2(void *ctx) {
    pbkdf2_ctx_t *c = (pbkdf2_ctx_t *)ctx;
    uint8_t out_key[32];
    dp_derive_encryption_key("CorrectHorseBatteryStaple", strlen("CorrectHorseBatteryStaple"), c->salt, out_key);
}

/* --- 3. Build packet --- */
typedef struct {
    dp_engine_t engine;
    dp_handshake_keys_t keys;
} build_ctx_t;
static void do_build(void *ctx) {
    build_ctx_t *c = (build_ctx_t *)ctx;
    uint64_t nonce = dp_engine_challenge(&c->engine);
    const char *password = "CorrectHorseBatteryStaple";
    const char *aad = "adel";
    uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
    size_t ciphertext_len = 0;
    uint8_t pkt[DP_PACKET_LEN];
    dp_engine_build(nonce, (const uint8_t *)password, strlen(password),
                     (const uint8_t *)aad, strlen(aad),
                     c->keys.enc_key, c->keys.hmac_key_a, 32, c->keys.hmac_key_b, 32,
                     ciphertext, &ciphertext_len, pkt);
}

/* --- 4/5. Pre-generated packets for fast/full verify --- */
#define N 20000
typedef struct {
    uint64_t nonce;
    uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
    size_t ciphertext_len;
    uint8_t pkt[DP_PACKET_LEN];
} pregen_packet_t;

typedef struct {
    pregen_packet_t *packets;
    dp_fast_verifier_t *fv;
    int idx;
} fast_ctx_t;
static void do_fast_verify(void *ctx) {
    fast_ctx_t *c = (fast_ctx_t *)ctx;
    pregen_packet_t *p = &c->packets[c->idx % N];
    c->idx++;
    uint64_t out_nonce = 0;
    dp_fast_verify_packet(c->fv, p->pkt, DP_PACKET_LEN, &out_nonce);
}

typedef struct {
    pregen_packet_t *packets;
    dp_engine_t engine;
    dp_handshake_keys_t keys;
    int idx;
} full_ctx_t;
static void do_full_verify(void *ctx) {
    full_ctx_t *c = (full_ctx_t *)ctx;
    pregen_packet_t *p = &c->packets[c->idx % N];
    c->idx++;
    uint8_t out_plain[64];
    size_t out_plain_len = 0;
    const char *aad = "adel";
    dp_engine_verify(&c->engine, p->nonce, p->nonce,
                      p->ciphertext, p->ciphertext_len,
                      (const uint8_t *)aad, strlen(aad),
                      c->keys.enc_key, out_plain, &out_plain_len);
}

int main(void) {
    printf("=== DualSwitch C benchmark ===\n\n");

    bench("Handshake (full, both sides)", do_handshake, NULL, 2000, 100);

    pbkdf2_ctx_t pctx;
    memset(pctx.salt, 0x42, 16);
    bench("PBKDF2 key derivation (480k iter)", do_pbkdf2, &pctx, 20, 2);

    dp_handshake_keys_t client_keys, server_keys;
    dp_perform_handshake(&client_keys, &server_keys);

    build_ctx_t bctx;
    dp_engine_init(&bctx.engine);
    bctx.keys = client_keys;
    bench("Build packet (encrypt+2xHMAC)", do_build, &bctx, 20000, 100);

    /* Pre-generate packets for verify benchmarks (avoid replay-rejection skew) */
    pregen_packet_t *packets = malloc(sizeof(pregen_packet_t) * N);
    dp_engine_t gen_engine;
    dp_engine_init(&gen_engine);
    const char *password = "CorrectHorseBatteryStaple";
    const char *aad = "adel";
    for (int i = 0; i < N; i++) {
        packets[i].nonce = dp_engine_challenge(&gen_engine);
        dp_engine_build(packets[i].nonce, (const uint8_t *)password, strlen(password),
                         (const uint8_t *)aad, strlen(aad),
                         client_keys.enc_key, client_keys.hmac_key_a, 32, client_keys.hmac_key_b, 32,
                         packets[i].ciphertext, &packets[i].ciphertext_len, packets[i].pkt);
    }

    fast_ctx_t fctx;
    fctx.packets = packets;
    fctx.fv = dp_fast_verifier_new(client_keys.hmac_key_a, 32, client_keys.hmac_key_b, 32);
    fctx.idx = 0;
    bench("Fast verify (HMAC only)", do_fast_verify, &fctx, N, 0);

    full_ctx_t fullctx;
    fullctx.packets = packets;
    dp_engine_init(&fullctx.engine);
    fullctx.keys = client_keys;
    fullctx.idx = 0;
    bench("Full verify (AES-GCM decrypt)", do_full_verify, &fullctx, N, 0);

    printf("\nNote: PBKDF2 (480k iterations) is intentionally slow -- it's a\n");
    printf("security parameter (password stretching), not a perf bug.\n");

    free(packets);
    return 0;
}

