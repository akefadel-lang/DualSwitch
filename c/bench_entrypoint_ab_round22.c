/* Round 22 diagnostic: direct, same-process, same-data A/B between the
 * pointer-array entry point (dp_fast_verify_batch32_mask, what
 * bench_multibuf measures at ~12.7 Gbps/core) and the strided/packed entry
 * point (dp_fast_verify_packed32_mask, what the real receive path and
 * bench_stage_split_round19 measure at ~10.6 Gbps/core). Both reach the
 * same underlying 16-way AVX-512 state kernel (dp_sha256_block240_
 * commitment_state_16way_mode vs ..._strided_mode); this isolates whether
 * the ~16-19% gap seen across separate benchmarks is real and attributable
 * to the entry point itself, or an artifact of comparing two different
 * benchmark harnesses.
 *
 * No production file is touched. This only calls existing public API.
 */
#include "dp_fast_verify_batch.h"
#include "dp_packet.h"
#include "dp_sha256_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)(v >> (8 * i));
}

static void build_pulse_msg(uint8_t out[DP_PULSE_MESSAGE_LEN],
                            const char domain[6], const uint8_t commitment[32],
                            uint64_t pulse_id) {
    memcpy(out, domain, 6);
    memcpy(out + 6, commitment, 32);
    put_u64_le(out + 38, pulse_id);
}

static void build_packet_local(uint64_t nonce, uint64_t timestamp,
                               const dp_hmac_key_t *key_a, const dp_hmac_key_t *key_b,
                               uint8_t out_pkt[DP_PACKET_LEN]) {
    uint8_t commitment[32];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    size_t off = 0;
    put_u64_le(out_pkt + off, nonce); off += 8;
    put_u64_le(out_pkt + off, timestamp); off += 8;
    out_pkt[off++] = DP_VERSION;
    out_pkt[off++] = DP_ALGO_SUITE;
    memset(out_pkt + off, 0x42, DP_CIPHERTEXT_FIELD_LEN);
    off += DP_CIPHERTEXT_FIELD_LEN;
    dp_sha256(out_pkt, 18 + DP_CIPHERTEXT_FIELD_LEN, commitment);
    build_pulse_msg(msg_a, DP_DOMAIN_A, commitment, 0);
    build_pulse_msg(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a), out_pkt + off) != 0) abort();
    off += 32;
    if (dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b), out_pkt + off) != 0) abort();
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

#define N_PACKETS 400000

int main(void) {
    uint8_t key_a_bytes[24] = "sequential-bench-key-a-1";
    uint8_t key_b_bytes[24] = "sequential-bench-key-b-2";
    dp_hmac_key_t key_a_scalar, key_b_scalar;
    dp_hmac_key_init(&key_a_scalar, key_a_bytes, 24);
    dp_hmac_key_init(&key_b_scalar, key_b_bytes, 24);

    dp_fast_verifier_batch_t bv;
    if (dp_fast_verifier_batch_init(&bv, key_a_bytes, 24, key_b_bytes, 24) != 0) {
        fprintf(stderr, "init failed\n");
        return 1;
    }

    /* Single contiguous buffer -- this IS the packed32 layout already
     * (fixed stride == DP_PACKET_LEN). Build the pointer array as a view
     * over the exact same bytes, so both paths verify identical packets
     * with identical memory behind them; only the entry point differs. */
    uint8_t (*pkts)[DP_PACKET_LEN] = malloc((size_t)N_PACKETS * DP_PACKET_LEN);
    if (!pkts) { fprintf(stderr, "OOM\n"); return 1; }
    for (int i = 0; i < N_PACKETS; i++) {
        build_packet_local((uint64_t)i + 1, 1700000000000ULL + (uint64_t)i,
                           &key_a_scalar, &key_b_scalar, pkts[i]);
    }
    const uint8_t **ptrs = malloc((size_t)N_PACKETS * sizeof(*ptrs));
    for (int i = 0; i < N_PACKETS; i++) ptrs[i] = pkts[i];

    uint64_t out_nonce[32];
    const int total_batches = N_PACKETS / 32;

    /* ---- packed32_mask (strided; production receive-path entry point) ---- */
    {
        int accepted = 0;
        double t0 = now_sec();
        for (int b = 0; b < total_batches; b++) {
            const uint8_t *base = pkts[(size_t)b * 32];
            uint32_t mask = dp_fast_verify_packed32_mask(
                &bv, base, DP_PACKET_LEN, DP_PACKET_LEN, out_nonce);
            accepted += __builtin_popcount(mask);
        }
        double dt = now_sec() - t0;
        const double packets_done = (double)total_batches * 32.0;
        const double gbps = packets_done * DP_PACKET_LEN * 8.0 / dt / 1e9;
        printf("packed32_mask (strided, production RX entry): %d ops in %.4fs -> %10.0f ops/s -> %.3f Gbps  accepted=%d\n",
               (int)packets_done, dt, packets_done / dt, gbps, accepted);
    }

    /* ---- batch32_mask (pointer array; bench_multibuf-style entry point) ---- */
    {
        int accepted = 0;
        double t0 = now_sec();
        for (int b = 0; b < total_batches; b++) {
            uint32_t mask = dp_fast_verify_batch32_mask(
                &bv, ptrs + (size_t)b * 32, DP_PACKET_LEN, out_nonce);
            accepted += __builtin_popcount(mask);
        }
        double dt = now_sec() - t0;
        const double packets_done = (double)total_batches * 32.0;
        const double gbps = packets_done * DP_PACKET_LEN * 8.0 / dt / 1e9;
        printf("batch32_mask  (pointer array, bench_multibuf entry): %d ops in %.4fs -> %10.0f ops/s -> %.3f Gbps  accepted=%d\n",
               (int)packets_done, dt, packets_done / dt, gbps, accepted);
    }

    /* Repeat both once more, reversed order, to rule out a warm/cold-cache
     * ordering artifact (first-run-is-slower effects). */
    {
        int accepted = 0;
        double t0 = now_sec();
        for (int b = 0; b < total_batches; b++) {
            uint32_t mask = dp_fast_verify_batch32_mask(
                &bv, ptrs + (size_t)b * 32, DP_PACKET_LEN, out_nonce);
            accepted += __builtin_popcount(mask);
        }
        double dt = now_sec() - t0;
        const double packets_done = (double)total_batches * 32.0;
        const double gbps = packets_done * DP_PACKET_LEN * 8.0 / dt / 1e9;
        printf("batch32_mask  (2nd pass, order-check):               -> %.3f Gbps  accepted=%d\n", gbps, accepted);
    }
    {
        int accepted = 0;
        double t0 = now_sec();
        for (int b = 0; b < total_batches; b++) {
            const uint8_t *base = pkts[(size_t)b * 32];
            uint32_t mask = dp_fast_verify_packed32_mask(
                &bv, base, DP_PACKET_LEN, DP_PACKET_LEN, out_nonce);
            accepted += __builtin_popcount(mask);
        }
        double dt = now_sec() - t0;
        const double packets_done = (double)total_batches * 32.0;
        const double gbps = packets_done * DP_PACKET_LEN * 8.0 / dt / 1e9;
        printf("packed32_mask (2nd pass, order-check):               -> %.3f Gbps  accepted=%d\n", gbps, accepted);
    }

    dp_fast_verifier_batch_free(&bv);
    free(ptrs);
    free(pkts);
    return 0;
}
