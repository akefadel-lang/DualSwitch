#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x1111222233334444);
    c->receiver_id = UINT64_C(0x5555666677778888);
    c->session_id = UINT64_C(0x9999aaaabbbbcccc);
    c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1;
    c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = 0xc3;
    c->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(0x10 + i);
        c->hmac_key_a[i] = (uint8_t)(0x30 + i);
        c->hmac_key_b[i] = (uint8_t)(0x50 + i);
    }
}

int main(void) {
    dp_b240_session_config_t cfg;
    dp_b240_builder_t legacy_builder, fused_builder, after_disable;
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t packed;
    uint64_t seq[DP_B240_BATCH_WIDTH], ts[DP_B240_BATCH_WIDTH];
    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[DP_B240_BATCH_WIDTH];
    uint8_t legacy_packets[DP_B240_BATCH_WIDTH][DP_PACKET_LEN];
    uint8_t *legacy_out[DP_B240_BATCH_WIDTH];
    uint8_t *fused_out[DP_B240_BATCH_WIDTH];
    const uint8_t *packet_in[DP_B240_BATCH_WIDTH];
    uint8_t plain[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];

    make_config(&cfg);
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        seq[lane] = UINT64_C(0x700000) + lane + 1u;
        ts[lane] = UINT64_C(1700000000000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 13u + i * 7u);
        payloads[lane] = payload[lane];
        legacy_out[lane] = legacy_packets[lane];
    }
    dp_b240_packed_batch32_bind(&packed, fused_out, packet_in);

    /* A context created with opt-in disabled is permanently legacy. */
    dp_avx512bw_shuffle_transpose_set_opt_in(0);
    dp_gcm_mb16_set_opt_in(0);
    if (dp_b240_builder_init(&legacy_builder, &cfg) != 0) return 1;
    if (legacy_builder.dispatch.avx512bw_shuffle_ready != 0 ||
        dp_b240_builder_get_signature_backend(&legacy_builder) !=
            DP_B240_SIGNATURE_LEGACY_BYTES)
        return 2;

    /* Enabling the global policy later affects only newly created contexts. */
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    dp_gcm_mb16_set_opt_in(1);
    if (dp_b240_builder_get_signature_backend(&legacy_builder) !=
            DP_B240_SIGNATURE_LEGACY_BYTES ||
        dp_b240_builder_set_signature_backend(
            &legacy_builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) == 0)
        return 3;

    if (dp_b240_builder_init(&fused_builder, &cfg) != 0 ||
        dp_b240_receiver_init(&receiver, &cfg) != 0)
        return 4;

    const int fused_ready = fused_builder.dispatch.avx512bw_shuffle_ready != 0;
    const int vaes_ready = fused_builder.dispatch.vaes_vpclmul_mb16_ready != 0;
    if (fused_ready &&
        dp_b240_builder_set_signature_backend(
            &fused_builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        return 5;
    if (vaes_ready &&
        (dp_b240_builder_set_gcm_backend(
             &fused_builder, DP_B240_GCM_VAES_MB16) != 0 ||
         dp_b240_receiver_set_gcm_backend(
             &receiver, DP_B240_GCM_VAES_MB16) != 0))
        return 6;
    if (dp_b240_receiver_set_prefilter_backend(
            &receiver, DP_B240_PREFILTER_BATCH32) != 0)
        return 7;

    /* Revoking global opt-in does not mutate an already published worker. */
    dp_avx512bw_shuffle_transpose_set_opt_in(0);
    dp_gcm_mb16_set_opt_in(0);
    if ((fused_ready &&
         dp_b240_builder_get_signature_backend(&fused_builder) !=
             DP_B240_SIGNATURE_FUSED_AVX512_STATE) ||
        (vaes_ready &&
         (dp_b240_builder_get_gcm_backend(&fused_builder) !=
              DP_B240_GCM_VAES_MB16 ||
          dp_b240_receiver_get_gcm_backend(&receiver) !=
              DP_B240_GCM_VAES_MB16)))
        return 8;

    if (dp_b240_builder_build_batch32(
            &legacy_builder, seq, ts, payloads, legacy_out) != 0 ||
        dp_b240_builder_build_batch32(
            &fused_builder, seq, ts, payloads, fused_out) != 0)
        return 9;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (memcmp(legacy_packets[lane], fused_out[lane], DP_PACKET_LEN) != 0)
            return 10;

    if (dp_b240_receive_packed32_owned_count(
            &receiver, &packed, plain) != DP_B240_BATCH_WIDTH)
        return 11;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (memcmp(plain[lane], payload[lane], DP_B240_PAYLOAD_LEN) != 0)
            return 12;

    /* Replay state changes only after both HMACs and GCM have succeeded. */
    memset(plain, 0xa5, sizeof(plain));
    if (dp_b240_receive_packed32_owned_count(&receiver, &packed, plain) != 0)
        return 13;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        uint8_t acc = 0;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i) acc |= plain[lane][i];
        if (acc != 0) return 14;
    }

    /* A new context after revocation must fall back and forced SIMD fails. */
    if (dp_b240_builder_init(&after_disable, &cfg) != 0) return 15;
    if (dp_b240_builder_get_signature_backend(&after_disable) !=
            DP_B240_SIGNATURE_LEGACY_BYTES ||
        dp_b240_builder_set_signature_backend(
            &after_disable, DP_B240_SIGNATURE_FUSED_AVX512_STATE) == 0)
        return 16;

    dp_b240_builder_free(&after_disable);
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&fused_builder);
    dp_b240_builder_free(&legacy_builder);
    puts("Round17 PASS: Round11 exact-probe safety + immutable cached dispatch + Round16 batch32 identity/replay");
    return 0;
}
