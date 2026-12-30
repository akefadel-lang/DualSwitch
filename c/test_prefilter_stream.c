#include "dp_prefilter_stream.h"
#include "dp_packet_pool.h"
#include "dp_sha256_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst[i] = (uint8_t)(v >> (8 * i));
}

static void build_message(uint8_t msg[DP_PULSE_MESSAGE_LEN],
                          const char domain[6],
                          const uint8_t commitment[32],
                          uint64_t pulse_id) {
    memcpy(msg, domain, 6);
    memcpy(msg + 6, commitment, 32);
    put_u64_le(msg + 38, pulse_id);
}

static void build_packet(uint64_t nonce, uint64_t timestamp,
                         const dp_hmac_key_t *key_a,
                         const dp_hmac_key_t *key_b,
                         uint8_t out[DP_PACKET_LEN]) {
    uint8_t commitment[32], msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    put_u64_le(out, nonce);
    put_u64_le(out + 8, timestamp);
    out[16] = DP_VERSION;
    out[17] = DP_ALGO_SUITE;
    for (size_t i = 0; i < DP_CIPHERTEXT_FIELD_LEN; ++i)
        out[18 + i] = (uint8_t)(nonce + i * 17u);
    dp_sha256(out, 18 + DP_CIPHERTEXT_FIELD_LEN, commitment);
    build_message(msg_a, DP_DOMAIN_A, commitment, 0);
    build_message(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a),
                              out + 18 + DP_CIPHERTEXT_FIELD_LEN) != 0 ||
        dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b),
                              out + 18 + DP_CIPHERTEXT_FIELD_LEN + 32) != 0) {
        abort();
    }
}

static int run_width(unsigned width,
                     const uint8_t key_a_bytes[24],
                     const uint8_t key_b_bytes[24],
                     const uint8_t *const packet_ptrs[73],
                     const dp_batch_verify_outcome_t reference[73],
                     const uint64_t reference_nonces[73]) {
    dp_prefilter_stream_t stream;
    if (dp_prefilter_stream_init(&stream,
                                 key_a_bytes, 24, key_b_bytes, 24,
                                 4u, width) != 0) {
        fprintf(stderr, "stream init failed width=%u\n", width);
        return 0;
    }
    dp_batch_verify_outcome_t outcomes[73];
    uint64_t nonces[73];
    const size_t done = dp_prefilter_stream_verify(
        &stream, packet_ptrs, 73u, outcomes, nonces);
    int ok = done == 73u;
    for (size_t i = 0; i < 73u; ++i) {
        if (outcomes[i] != reference[i] || nonces[i] != reference_nonces[i]) {
            fprintf(stderr, "stream mismatch width=%u lane=%zu got=(%d,%llu) ref=(%d,%llu)\n",
                    width, i, outcomes[i], (unsigned long long)nonces[i],
                    reference[i], (unsigned long long)reference_nonces[i]);
            ok = 0;
            break;
        }
    }
    dp_prefilter_stream_free(&stream);
    return ok;
}

int main(void) {
    const uint8_t key_a_bytes[24] = "stream-test-key-a-00001";
    const uint8_t key_b_bytes[24] = "stream-test-key-b-00002";
    dp_hmac_key_t key_a, key_b;
    dp_hmac_key_init(&key_a, key_a_bytes, 24);
    dp_hmac_key_init(&key_b, key_b_bytes, 24);

    dp_packet_pool_t pool;
    if (dp_packet_pool_init(&pool, 73u) != 0) return 1;
    const uint8_t *packet_ptrs[73];
    for (size_t i = 0; i < 73u; ++i) {
        uint8_t *slot = dp_packet_pool_slot(&pool, i);
        build_packet(1000u + i, 1700000000000ULL + i, &key_a, &key_b, slot);
        packet_ptrs[i] = slot;
    }

    /* Exercise detailed error ordering and remainder paths. */
    dp_packet_pool_slot(&pool, 2)[18 + 9] ^= 0x40;
    dp_packet_pool_slot(&pool, 17)[16] = 9;
    dp_packet_pool_slot(&pool, 31)[17] = 7;
    dp_packet_pool_slot(&pool, 48)[18 + DP_CIPHERTEXT_FIELD_LEN + 32 + 5] ^= 0x01;
    dp_packet_pool_slot(&pool, 72)[18 + 1] ^= 0x80;

    dp_fast_verifier_batch_t reference_verifier;
    if (dp_fast_verifier_batch_init(&reference_verifier,
                                    key_a_bytes, 24, key_b_bytes, 24) != 0) {
        dp_packet_pool_destroy(&pool);
        return 1;
    }
    dp_batch_verify_outcome_t reference[73];
    uint64_t reference_nonces[73];
    for (size_t i = 0; i < 73u; ++i)
        dp_fast_verify_single_shani(&reference_verifier, packet_ptrs[i], DP_PACKET_LEN,
                                    &reference[i], &reference_nonces[i]);
    dp_fast_verifier_batch_free(&reference_verifier);

    const unsigned widths[] = {1u, 4u, 8u, 16u, 32u};
    int ok = 1;
    for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i)
        ok &= run_width(widths[i], key_a_bytes, key_b_bytes,
                        packet_ptrs, reference, reference_nonces);

    /* Direct mask APIs: restore all-valid packets first. */
    for (size_t i = 0; i < 73u; ++i)
        build_packet(1000u + i, 1700000000000ULL + i, &key_a, &key_b,
                     dp_packet_pool_slot(&pool, i));
    dp_fast_verifier_batch_t masks_verifier;
    if (dp_fast_verifier_batch_init(&masks_verifier,
                                    key_a_bytes, 24, key_b_bytes, 24) != 0) {
        dp_packet_pool_destroy(&pool);
        return 1;
    }
    uint64_t nonces16[16], nonces32[32];
    uint16_t mask16 = dp_fast_verify_batch16_mask(
        &masks_verifier, packet_ptrs, DP_PACKET_LEN, nonces16);
    uint32_t mask32 = dp_fast_verify_batch32_mask(
        &masks_verifier, packet_ptrs, DP_PACKET_LEN, nonces32);
    if (mask16 != 0xffffu || mask32 != 0xffffffffu) {
        fprintf(stderr, "all-valid mask mismatch: %04x %08x\n",
                (unsigned)mask16, (unsigned)mask32);
        ok = 0;
    }
    dp_packet_pool_slot(&pool, 5)[18 + 3] ^= 0x20;
    dp_packet_pool_slot(&pool, 20)[18 + DP_CIPHERTEXT_FIELD_LEN + 1] ^= 0x10;
    mask16 = dp_fast_verify_batch16_mask(
        &masks_verifier, packet_ptrs, DP_PACKET_LEN, nonces16);
    mask32 = dp_fast_verify_batch32_mask(
        &masks_verifier, packet_ptrs, DP_PACKET_LEN, nonces32);
    if ((mask16 & (1u << 5)) != 0u || (mask32 & (1u << 5)) != 0u ||
        (mask32 & (1u << 20)) != 0u) {
        fprintf(stderr, "tampered lane remained set in mask\n");
        ok = 0;
    }
    dp_fast_verifier_batch_free(&masks_verifier);

    dp_packet_pool_destroy(&pool);
    printf("adaptive prefilter stream + batch masks: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
