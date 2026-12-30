#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x1020304050607080);
    c->receiver_id = UINT64_C(0x8877665544332211);
    c->session_id = UINT64_C(0xabcdef0123456789);
    c->aad_flags = 0x1203u;
    c->nonce_prefix[0] = 0x11;
    c->nonce_prefix[1] = 0x22;
    c->nonce_prefix[2] = 0x33;
    c->nonce_prefix[3] = 0x44;
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(0x10 + i);
        c->hmac_key_a[i] = (uint8_t)(0x40 + i);
        c->hmac_key_b[i] = (uint8_t)(0x80 + i);
    }
}

static int init_receiver(dp_b240_receiver_t *rx,
                         const dp_b240_session_config_t *cfg,
                         dp_b240_prefilter_backend_t prefilter,
                         dp_b240_gcm_backend_t gcm) {
    if (dp_b240_receiver_init(rx, cfg) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(rx, prefilter) != 0 ||
        dp_b240_receiver_set_gcm_backend(rx, gcm) != 0) {
        dp_b240_receiver_free(rx);
        return -1;
    }
    if (dp_b240_receiver_get_prefilter_backend(rx) != prefilter ||
        dp_b240_receiver_get_gcm_backend(rx) != gcm) {
        dp_b240_receiver_free(rx);
        return -1;
    }
    return 0;
}

static int is_zero(const uint8_t *p, size_t n) {
    uint8_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= p[i];
    return v == 0;
}

int main(void) {
    dp_b240_session_config_t cfg, wrong_aes;
    dp_b240_builder_t builder;
    dp_b240_packed_batch32_t packed;
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[32];
    uint8_t *packet_out[32];
    const uint8_t *packet_in[32];
    uint8_t reference_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t packed_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t *reference_out[32];
    uint64_t seq[32], ts[32];

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available()) {
        puts("Round15 SKIP: VAES/VPCLMUL MB16 unavailable");
        return 0;
    }

    make_config(&cfg);
    wrong_aes = cfg;
    wrong_aes.encryption_key[0] ^= 0x5au;
    dp_b240_packed_batch32_bind(&packed, packet_out, packet_in);
    for (size_t lane = 0; lane < 32; ++lane) {
        payload_ptrs[lane] = payload[lane];
        reference_out[lane] = reference_plain[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 13u + i * 7u);
    }

    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder,
                                        DP_B240_GCM_VAES_MB16) != 0)
        return 1;
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(
            &builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        return 2;

    const dp_b240_prefilter_backend_t backends[2] = {
        DP_B240_PREFILTER_BATCH16, DP_B240_PREFILTER_BATCH32};
    for (size_t b = 0; b < 2; ++b) {
        dp_b240_receiver_t reference_rx, packed_rx;
        if (init_receiver(&reference_rx, &cfg, backends[b],
                          DP_B240_GCM_VAES_MB16) != 0 ||
            init_receiver(&packed_rx, &cfg, backends[b],
                          DP_B240_GCM_VAES_MB16) != 0)
            return 3;

        for (size_t round = 0; round < 64; ++round) {
            for (size_t lane = 0; lane < 32; ++lane) {
                seq[lane] = UINT64_C(0x100000) + round * 32u + lane + 1u;
                ts[lane] = UINT64_C(1700000000000) + round * 32u + lane;
                memset(reference_plain[lane], 0xa5, DP_B240_PAYLOAD_LEN);
                memset(packed_plain[lane], 0x5a, DP_B240_PAYLOAD_LEN);
            }
            if (dp_b240_builder_build_batch32(&builder, seq, ts, payload_ptrs,
                                              packet_out) != 0)
                return 4;
            dp_b240_prefetch_packed32(NULL);
            dp_b240_prefetch_packed32(&packed);
            if (dp_b240_receive_batch32_owned_count(
                    &reference_rx, packet_in, reference_out) != 32 ||
                dp_b240_receive_packed32_owned_count(
                    &packed_rx, &packed, packed_plain) != 32)
                return 5;
            for (size_t lane = 0; lane < 32; ++lane) {
                if (memcmp(reference_plain[lane], payload[lane],
                           DP_B240_PAYLOAD_LEN) != 0 ||
                    memcmp(packed_plain[lane], payload[lane],
                           DP_B240_PAYLOAD_LEN) != 0 ||
                    memcmp(reference_plain[lane], packed_plain[lane],
                           DP_B240_PAYLOAD_LEN) != 0)
                    return 6;
            }
        }
        dp_b240_receiver_free(&packed_rx);
        dp_b240_receiver_free(&reference_rx);
    }

    /* Replay remains post-authentication and rejected lanes are cleansed. */
    {
        dp_b240_receiver_t rx;
        if (init_receiver(&rx, &cfg, DP_B240_PREFILTER_BATCH32,
                          DP_B240_GCM_VAES_MB16) != 0)
            return 7;
        for (size_t lane = 0; lane < 32; ++lane) {
            seq[lane] = UINT64_C(0x400000) + lane + 1u;
            ts[lane] = UINT64_C(1700001000000) + lane;
        }
        if (dp_b240_builder_build_batch32(&builder, seq, ts, payload_ptrs,
                                          packet_out) != 0 ||
            dp_b240_receive_packed32_owned_count(
                &rx, &packed, packed_plain) != 32)
            return 8;
        memset(packed_plain, 0xa5, sizeof(packed_plain));
        if (dp_b240_receive_packed32_owned_count(
                &rx, &packed, packed_plain) != 0)
            return 9;
        for (size_t lane = 0; lane < 32; ++lane)
            if (!is_zero(packed_plain[lane], DP_B240_PAYLOAD_LEN)) return 10;
        dp_b240_receiver_free(&rx);
    }

    /* Same HMAC keys but wrong AES key reaches the GCM check and fails closed. */
    {
        dp_b240_receiver_t rx;
        if (init_receiver(&rx, &wrong_aes, DP_B240_PREFILTER_BATCH32,
                          DP_B240_GCM_VAES_MB16) != 0)
            return 11;
        memset(packed_plain, 0xa5, sizeof(packed_plain));
        if (dp_b240_receive_packed32_owned_count(
                &rx, &packed, packed_plain) != 0)
            return 12;
        for (size_t lane = 0; lane < 32; ++lane)
            if (!is_zero(packed_plain[lane], DP_B240_PAYLOAD_LEN)) return 13;
        dp_b240_receiver_free(&rx);
    }

    /* Non-VAES configuration delegates to the diagnostic path unchanged. */
    {
        dp_b240_receiver_t rx;
        for (size_t lane = 0; lane < 32; ++lane) {
            seq[lane] = UINT64_C(0x500000) + lane + 1u;
            ts[lane] = UINT64_C(1700002000000) + lane;
        }
        if (dp_b240_builder_build_batch32(&builder, seq, ts, payload_ptrs,
                                          packet_out) != 0 ||
            init_receiver(&rx, &cfg, DP_B240_PREFILTER_BATCH32,
                          DP_B240_GCM_OPENSSL_EVP) != 0)
            return 14;
        if (dp_b240_receive_packed32_owned_count(
                &rx, &packed, packed_plain) != 32)
            return 15;
        for (size_t lane = 0; lane < 32; ++lane)
            if (memcmp(packed_plain[lane], payload[lane],
                       DP_B240_PAYLOAD_LEN) != 0)
                return 16;
        dp_b240_receiver_free(&rx);
    }

    dp_b240_builder_free(&builder);
    puts("Round15 PASS: packed direct RX matches generic count-only, replay and fail-closed semantics");
    return 0;
}
