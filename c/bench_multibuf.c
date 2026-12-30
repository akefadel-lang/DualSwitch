/* Compares sequential scalar-HMAC per-packet verification, sequential
 * SHA-NI per-packet verification, and the AVX2/AVX-512 batched paths.
 * Not a comparison against dp_fast_verify.c's OpenSSL HMAC_CTX path --
 * this project's OpenSSL-free multi-buffer module vs itself, so the
 * ratios isolate the actual effect of each backend on this CPU, without
 * OpenSSL's own (also-optimized, and separately SHA-NI-accelerated)
 * HMAC implementation as a confound. */
#include "dp_fast_verify_batch.h"
#include "dp_packet.h"
#include "dp_sha256_core.h"
#include "dp_sha256_shani.h"
#include "dp_sha256_avx512.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)(v >> (8*i));
}

static void build_pulse_msg(uint8_t out[DP_PULSE_MESSAGE_LEN],
                            const char domain[6],
                            const uint8_t commitment[32],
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

    /* Pre-build N_PACKETS valid, distinct-nonce packets once so both
     * benchmarked paths do the identical verify work (no packet-build
     * cost inside the timed region). */
    uint8_t (*pkts)[DP_PACKET_LEN] = malloc((size_t)N_PACKETS * DP_PACKET_LEN);
    if (!pkts) { fprintf(stderr, "OOM\n"); return 1; }
    for (int i = 0; i < N_PACKETS; i++) {
        build_packet_local((uint64_t)i + 1, 1700000000000ULL + (uint64_t)i,
                            &key_a_scalar, &key_b_scalar, pkts[i]);
    }

    /* ---- Sequential scalar verify ---- */
    {
        dp_nonce_set_t nonces;
        dp_nonce_set_init(&nonces, 1 << 20);
        int accepted = 0;

        double t0 = now_sec();
        for (int i = 0; i < N_PACKETS; i++) {
            const uint8_t *pkt = pkts[i];
            uint64_t nonce = 0, timestamp = 0;
            for (int b = 0; b < 8; b++) nonce |= ((uint64_t)pkt[b]) << (8*b);
            for (int b = 0; b < 8; b++) timestamp |= ((uint64_t)pkt[8+b]) << (8*b);
            const uint8_t *sig_a = pkt + 18 + DP_CIPHERTEXT_FIELD_LEN;
            const uint8_t *sig_b = sig_a + 32;

            uint8_t commitment[32];
            uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
            uint8_t digest_a[32], digest_b[32];
            (void)timestamp;
            dp_sha256(pkt, 18 + DP_CIPHERTEXT_FIELD_LEN, commitment);
            build_pulse_msg(msg_a, DP_DOMAIN_A, commitment, 0);
            build_pulse_msg(msg_b, DP_DOMAIN_B, commitment, 1);
            if (dp_hmac_sha256_scalar(&key_a_scalar, msg_a, sizeof(msg_a), digest_a) != 0) abort();
            if (dp_hmac_sha256_scalar(&key_b_scalar, msg_b, sizeof(msg_b), digest_b) != 0) abort();

            if (memcmp(digest_a, sig_a, 32) == 0 && memcmp(digest_b, sig_b, 32) == 0) {
                if (dp_nonce_set_contains_and_add(&nonces, nonce) == 0) accepted++;
            }
        }
        double dt = now_sec() - t0;
        printf("sequential (scalar HMAC per packet):   %d ops in %.4fs -> %10.0f ops/s (%.3f us/op)  accepted=%d\n",
               N_PACKETS, dt, N_PACKETS / dt, dt / N_PACKETS * 1e6, accepted);
        dp_nonce_set_free(&nonces);
    }

    /* ---- Sequential SHA-NI verify (single packet at a time, no SIMD
     * batching -- dp_fast_verify_single_shani() self-gates on
     * dp_cpu_has_sha_ni() and falls back to the scalar path if the
     * host lacks it, so this row is always safe to run and reports
     * which backend it actually used). ---- */
    {
        dp_fast_verifier_batch_t bv;
        dp_fast_verifier_batch_init(&bv, key_a_bytes, 24, key_b_bytes, 24);
        int accepted = 0;

        double t0 = now_sec();
        for (int i = 0; i < N_PACKETS; i++) {
            dp_batch_verify_outcome_t out;
            uint64_t out_nonce;
            dp_fast_verify_single_shani(&bv, pkts[i], DP_PACKET_LEN, &out, &out_nonce);
            if (out == DP_BVERIFY_PREFILTER_VALID) accepted++;
        }
        double dt = now_sec() - t0;
        printf("sequential (%-22s): %d ops in %.4fs -> %10.0f ops/s (%.3f us/op)  accepted=%d\n",
               dp_cpu_has_sha_ni() ? "SHA-NI single-packet" : "SHA-NI unavail., scalar fallback",
               N_PACKETS, dt, N_PACKETS / dt, dt / N_PACKETS * 1e6, accepted);
        dp_fast_verifier_batch_free(&bv);
    }

    /* ---- Batched x4 (AVX2 8-way) verify ---- */
    {
        dp_fast_verifier_batch_t bv;
        dp_fast_verifier_batch_init(&bv, key_a_bytes, 24, key_b_bytes, 24);
        int accepted = 0;

        double t0 = now_sec();
        for (int i = 0; i + 4 <= N_PACKETS; i += 4) {
            const uint8_t *pktptrs[4] = { pkts[i], pkts[i+1], pkts[i+2], pkts[i+3] };
            dp_batch_verify_outcome_t out[4];
            uint64_t out_nonce[4];
            dp_fast_verify_batch4(&bv, pktptrs, DP_PACKET_LEN, out, out_nonce);
            for (int p = 0; p < 4; p++) if (out[p] == DP_BVERIFY_PREFILTER_VALID) accepted++;
        }
        double dt = now_sec() - t0;
        printf("batched x4  (AVX2 8-way multi-buffer): %d ops in %.4fs -> %10.0f ops/s (%.3f us/op)  accepted=%d\n",
               N_PACKETS, dt, N_PACKETS / dt, dt / N_PACKETS * 1e6, accepted);
        dp_fast_verifier_batch_free(&bv);
    }

    /* ---- Batched x8 (AVX-512 16-way, or AVX2 8-way-fallback on hosts
     * without AVX512F) verify ---- */
    {
        dp_fast_verifier_batch_t bv;
        dp_fast_verifier_batch_init(&bv, key_a_bytes, 24, key_b_bytes, 24);
        int accepted = 0;

        double t0 = now_sec();
        for (int i = 0; i + 8 <= N_PACKETS; i += 8) {
            const uint8_t *pktptrs[8] = {
                pkts[i], pkts[i+1], pkts[i+2], pkts[i+3],
                pkts[i+4], pkts[i+5], pkts[i+6], pkts[i+7],
            };
            dp_batch_verify_outcome_t out[8];
            uint64_t out_nonce[8];
            dp_fast_verify_batch8(&bv, pktptrs, DP_PACKET_LEN, out, out_nonce);
            for (int p = 0; p < 8; p++) if (out[p] == DP_BVERIFY_PREFILTER_VALID) accepted++;
        }
        double dt = now_sec() - t0;
        printf("batched x8  (%-22s): %d ops in %.4fs -> %10.0f ops/s (%.3f us/op)  accepted=%d\n",
               dp_cpu_has_avx512() ? "AVX-512 16-way multi-buffer" : "AVX2 8-way fallback, no AVX512F",
               N_PACKETS, dt, N_PACKETS / dt, dt / N_PACKETS * 1e6, accepted);
        dp_fast_verifier_batch_free(&bv);
    }

    /* ---- Batched x16 (native AVX-512 16-way commitment hashing, or its
     * internal AVX2 8-way fallback) verify ---- */
    {
        dp_fast_verifier_batch_t bv;
        dp_fast_verifier_batch_init(&bv, key_a_bytes, 24, key_b_bytes, 24);
        int accepted = 0;

        double t0 = now_sec();
        for (int i = 0; i + 16 <= N_PACKETS; i += 16) {
            const uint8_t *pktptrs[16];
            for (int k = 0; k < 16; k++) pktptrs[k] = pkts[i + k];
            dp_batch_verify_outcome_t out[16];
            uint64_t out_nonce[16];
            dp_fast_verify_batch16(&bv, pktptrs, DP_PACKET_LEN, out, out_nonce);
            for (int p = 0; p < 16; p++) if (out[p] == DP_BVERIFY_PREFILTER_VALID) accepted++;
        }
        double dt = now_sec() - t0;
        printf("batched x16 (%-22s): %d ops in %.4fs -> %10.0f ops/s (%.3f us/op)  accepted=%d\n",
               dp_cpu_has_avx512() ? "AVX-512 native 16-way commit" : "AVX2 fallback, no AVX512F",
               N_PACKETS, dt, N_PACKETS / dt, dt / N_PACKETS * 1e6, accepted);
        dp_fast_verifier_batch_free(&bv);
    }

    free(pkts);
    return 0;
}
