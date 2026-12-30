/* Isolates HMAC-A-only and HMAC-B-only verification cost using the
 * plain OpenSSL one-shot HMAC() path (dp_crypto.c's
 * dp_verify_packet_hmac_a/b -- the "monitor" path used by
 * dp_monitor_process(), distinct from dp_fast_verify.c's precomputed
 * HMAC_CTX-copy path benchmarked as "Fast verify (HMAC only)" in
 * bench.c). Existing benchmarks always measure A and B together; this
 * fills that gap. Mirrors bench.c's structure and packet pre-generation
 * so the numbers are directly comparable. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dp_packet.h"
#include "dp_engine.h"
#include "dp_crypto.h"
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

#define N 20000

typedef struct {
    dp_packet_t pkt;
} unpacked_ctx_t;

typedef struct {
    unpacked_ctx_t *packets;
    uint8_t key_a[32];
    uint8_t key_b[32];
    int idx;
} hmac_ctx_t;

static void do_hmac_a(void *vc) {
    hmac_ctx_t *c = (hmac_ctx_t *)vc;
    dp_packet_t *pkt = &c->packets[c->idx % N].pkt;
    c->idx++;
    if (!dp_verify_packet_hmac_a(pkt, c->key_a, 32)) abort();
}

static void do_hmac_b(void *vc) {
    hmac_ctx_t *c = (hmac_ctx_t *)vc;
    dp_packet_t *pkt = &c->packets[c->idx % N].pkt;
    c->idx++;
    if (!dp_verify_packet_hmac_b(pkt, c->key_b, 32)) abort();
}

static void do_hmac_a_then_b(void *vc) {
    hmac_ctx_t *c = (hmac_ctx_t *)vc;
    dp_packet_t *pkt = &c->packets[c->idx % N].pkt;
    c->idx++;
    if (!dp_verify_packet_hmac_a(pkt, c->key_a, 32)) abort();
    if (!dp_verify_packet_hmac_b(pkt, c->key_b, 32)) abort();
}

int main(void) {
    printf("=== DualSwitch C benchmark: HMAC-A / HMAC-B component breakdown ===\n");
    printf("(dp_crypto.c one-shot OpenSSL HMAC() path -- the \"monitor\" path,\n");
    printf(" not the precomputed HMAC_CTX-copy \"fast verify\" path in bench.c)\n\n");

    dp_handshake_keys_t client_keys, server_keys;
    if (dp_perform_handshake(&client_keys, &server_keys) != 0) { fprintf(stderr, "handshake failed\n"); return 1; }

    dp_engine_t gen_engine;
    dp_engine_init(&gen_engine);
    const char *password = "CorrectHorseBatteryStaple";
    const char *aad = "adel";

    unpacked_ctx_t *packets = malloc(sizeof(unpacked_ctx_t) * N);
    if (!packets) { fprintf(stderr, "OOM\n"); return 1; }

    for (int i = 0; i < N; i++) {
        uint64_t nonce = dp_engine_challenge(&gen_engine);
        uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
        size_t ciphertext_len = 0;
        uint8_t raw_pkt[DP_PACKET_LEN];
        if (dp_engine_build(nonce, (const uint8_t *)password, strlen(password),
                             (const uint8_t *)aad, strlen(aad),
                             client_keys.enc_key, client_keys.hmac_key_a, 32, client_keys.hmac_key_b, 32,
                             ciphertext, &ciphertext_len, raw_pkt) != 0) {
            fprintf(stderr, "build failed at %d\n", i);
            return 1;
        }
        if (dp_unpack_packet(raw_pkt, DP_PACKET_LEN, &packets[i].pkt) != 0) {
            fprintf(stderr, "unpack failed at %d\n", i);
            return 1;
        }
    }

    hmac_ctx_t hctx;
    hctx.packets = packets;
    memcpy(hctx.key_a, client_keys.hmac_key_a, 32);
    memcpy(hctx.key_b, client_keys.hmac_key_b, 32);
    hctx.idx = 0;
    bench("HMAC-A only (commitment+verify)", do_hmac_a, &hctx, N, 200);

    hctx.idx = 0;
    bench("HMAC-B only (commitment+verify)", do_hmac_b, &hctx, N, 200);

    hctx.idx = 0;
    bench("HMAC-A + HMAC-B sequential", do_hmac_a_then_b, &hctx, N, 200);

    printf("\nNote: each call recomputes the SHA-256 commitment independently\n");
    printf("(dp_verify_packet_hmac_a/b are self-contained, no shared\n");
    printf("precomputed state) -- that's why A-then-B costs noticeably more\n");
    printf("than 2x either one alone would suggest if commitments were shared;\n");
    printf("dp_fast_verify.c's HMAC_CTX-copy path and this project's AVX2/\n");
    printf("AVX-512 batch verifiers (bench_multibuf) both avoid that by\n");
    printf("computing the commitment once and reusing it for both domains.\n");

    free(packets);
    return 0;
}
