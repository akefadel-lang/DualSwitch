#include "dp_prefilter_cache.h"
#include "dp_sha256_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst[i] = (uint8_t)(v >> (8 * i));
}

static void build_message(uint8_t msg[DP_PULSE_MESSAGE_LEN], const char domain[6],
                          const uint8_t commitment[32], uint64_t pulse_id) {
    memcpy(msg, domain, 6);
    memcpy(msg + 6, commitment, 32);
    put_u64_le(msg + 38, pulse_id);
}

static void build_packet(uint64_t nonce, const dp_hmac_key_t *key_a,
                         const dp_hmac_key_t *key_b, uint8_t out[DP_PACKET_LEN]) {
    uint8_t commitment[32], msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    put_u64_le(out, nonce);
    put_u64_le(out + 8, 1700000000000ULL + nonce);
    out[16] = DP_VERSION;
    out[17] = DP_ALGO_SUITE;
    for (size_t i = 0; i < DP_CIPHERTEXT_FIELD_LEN; ++i)
        out[18 + i] = (uint8_t)(nonce * 3u + i);
    dp_sha256(out, 18 + DP_CIPHERTEXT_FIELD_LEN, commitment);
    build_message(msg_a, DP_DOMAIN_A, commitment, 0);
    build_message(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a),
                              out + 18 + DP_CIPHERTEXT_FIELD_LEN) != 0 ||
        dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b),
                              out + 18 + DP_CIPHERTEXT_FIELD_LEN + 32) != 0) abort();
}

int main(void) {
    const uint8_t key_a_bytes[24] = "cache-test-key-a-000001";
    const uint8_t key_b_bytes[24] = "cache-test-key-b-000002";
    dp_hmac_key_t key_a, key_b;
    dp_hmac_key_init(&key_a, key_a_bytes, 24);
    dp_hmac_key_init(&key_b, key_b_bytes, 24);

    uint8_t packets[32][DP_PACKET_LEN];
    const uint8_t *ptrs[32];
    for (unsigned lane = 0; lane < 32u; ++lane) {
        build_packet(5000u + lane, &key_a, &key_b, packets[lane]);
        ptrs[lane] = packets[lane];
    }

    dp_prefilter_cache_t cache;
    dp_fast_verifier_batch_t verifier;
    if (dp_prefilter_cache_init(&cache) != 0 ||
        dp_fast_verifier_batch_init(&verifier,
                                    key_a_bytes, 24, key_b_bytes, 24) != 0) {
        return 1;
    }

    if (dp_prefilter_cache_stage(&cache, 0u, ptrs, 32u) != 0) return 1;
    for (unsigned lane = 0; lane < 32u; ++lane) {
        const uint8_t *slot = dp_prefilter_cache_slot_const(&cache, 0u, lane);
        if (!slot || memcmp(slot, packets[lane], DP_PACKET_LEN) != 0) {
            fprintf(stderr, "cached wire bytes changed lane=%u\n", lane);
            return 1;
        }
    }

    uint64_t nonces[32];
    if (dp_prefilter_cache_verify32_mask(&cache, &verifier, 0u, nonces) !=
        0xffffffffu) {
        fprintf(stderr, "all-valid cache mask failed\n");
        return 1;
    }
    dp_prefilter_cache_writable_slot(&cache, 0u, 11u)[18 + 7] ^= 0x40;
    if ((dp_prefilter_cache_verify32_mask(&cache, &verifier, 0u, nonces) &
         (1u << 11)) != 0u) {
        fprintf(stderr, "tampered cache lane accepted\n");
        return 1;
    }

    /* Convenience call alternates banks and must still return exact results. */
    if (dp_prefilter_cache_stage_verify32_mask(&cache, &verifier, ptrs, nonces) !=
        0xffffffffu ||
        dp_prefilter_cache_stage_verify32_mask(&cache, &verifier, ptrs, nonces) !=
        0xffffffffu) {
        fprintf(stderr, "double-bank stage/verify failed\n");
        return 1;
    }

    dp_fast_verifier_batch_free(&verifier);
    dp_prefilter_cache_destroy(&cache);
    puts("double-buffered virtual prefilter cache: PASS");
    return 0;
}
