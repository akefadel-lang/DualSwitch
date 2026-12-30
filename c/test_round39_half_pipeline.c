#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x3900112233445566);
    cfg->receiver_id = UINT64_C(0x3977665544332211);
    cfg->session_id = UINT64_C(0x39abcdef01234567);
    cfg->aad_flags = 0x3901u;
    cfg->nonce_prefix[0] = 0x39u;
    cfg->nonce_prefix[1] = 0x4au;
    cfg->nonce_prefix[2] = 0x5bu;
    cfg->nonce_prefix[3] = 0x6cu;
    for (size_t i = 0u; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t folded = 0u;
    for (size_t i = 0u; i < n; ++i) folded |= p[i];
    return folded == 0u;
}

static int init_native_receiver(dp_b240_receiver_t *receiver,
                                const dp_b240_session_config_t *cfg) {
    if (dp_b240_receiver_init(receiver, cfg) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(
            receiver, DP_B240_PREFILTER_BATCH32) != 0 ||
        dp_b240_receiver_set_gcm_backend(
            receiver, DP_B240_GCM_VAES_MB16) != 0) {
        dp_b240_receiver_free(receiver);
        return -1;
    }
    if (dp_b240_receiver_get_prefilter_backend(receiver) !=
            DP_B240_PREFILTER_BATCH32 ||
        dp_b240_receiver_get_gcm_backend(receiver) !=
            DP_B240_GCM_VAES_MB16) {
        dp_b240_receiver_free(receiver);
        return -1;
    }
    return 0;
}

static int build_batch(dp_b240_builder_t *builder,
                       dp_b240_packed_batch32_t *batch,
                       uint8_t payload[DP_B240_BATCH_WIDTH]
                                      [DP_B240_PAYLOAD_LEN],
                       uint64_t sequence_base) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = sequence_base + lane + 1u;
        timestamps[lane] = UINT64_C(1700000000000) + sequence_base + lane;
        for (size_t i = 0u; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 23u + i * 11u + 7u);
        payload_ptrs[lane] = payload[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    return dp_b240_builder_build_batch32(
        builder, sequences, timestamps, payload_ptrs, packet_ptrs);
}

static int check_outputs(
    const uint8_t actual[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    const uint8_t expected[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    size_t rejected_lane) {
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (lane == rejected_lane) {
            if (!all_zero(actual[lane], DP_B240_PAYLOAD_LEN)) return -1;
        } else if (memcmp(actual[lane], expected[lane],
                          DP_B240_PAYLOAD_LEN) != 0) {
            return -1;
        }
    }
    return 0;
}

static int run_single_reject_case(
    dp_b240_builder_t *builder,
    const dp_b240_session_config_t *cfg,
    uint64_t sequence_base,
    size_t rejected_lane,
    size_t byte_offset,
    uint8_t xor_value) {
    dp_b240_packed_batch32_t batch;
    dp_b240_receiver_t receiver;
    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    if (build_batch(builder, &batch, payload, sequence_base) != 0) return -1;
    batch.wire[rejected_lane][byte_offset] ^= xor_value;
    if (init_native_receiver(&receiver, cfg) != 0) return -1;
    memset(plaintext, 0xa5, sizeof(plaintext));
    const size_t accepted = dp_b240_receive_packed32_owned_count(
        &receiver, &batch, plaintext);
    const int ok = accepted == DP_B240_BATCH_WIDTH - 1u &&
                   check_outputs(plaintext, payload, rejected_lane) == 0;
    dp_b240_receiver_free(&receiver);
    return ok ? 0 : -1;
}

int main(void) {
    const size_t sig_a = 18u + DP_CIPHERTEXT_FIELD_LEN;
    const size_t sig_b = sig_a + 32u;
    const size_t tag = 18u + DP_B240_PAYLOAD_LEN;
    dp_b240_session_config_t cfg, wrong_aes;
    dp_b240_builder_t builder;
    dp_b240_packed_batch32_t batch;
    dp_b240_receiver_t receiver;
    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available() ||
        !dp_avx512bw_shuffle_transpose_enabled()) {
        puts("Round39 SKIP: native AVX-512/VAES unavailable");
        return 0;
    }

    make_config(&cfg);
    wrong_aes = cfg;
    wrong_aes.encryption_key[0] ^= 0x5au;
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(
            &builder, DP_B240_GCM_VAES_MB16) != 0)
        return 1;

    /* All-valid fast path and replay cleansing. */
    if (build_batch(&builder, &batch, payload, UINT64_C(0x39000000)) != 0 ||
        init_native_receiver(&receiver, &cfg) != 0)
        return 2;
    memset(plaintext, 0xa5, sizeof(plaintext));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &batch, plaintext) != DP_B240_BATCH_WIDTH)
        return 3;
    if (check_outputs(plaintext, payload, SIZE_MAX) != 0) return 4;
    memset(plaintext, 0xa5, sizeof(plaintext));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &batch, plaintext) != 0u)
        return 5;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (!all_zero(plaintext[lane], DP_B240_PAYLOAD_LEN)) return 6;
    dp_b240_receiver_free(&receiver);

    /* Low-half HMAC reject: cold fallback occurs before provisional GCM. */
    if (run_single_reject_case(&builder, &cfg, UINT64_C(0x39100000),
                               2u, sig_b, 0x01u) != 0)
        return 7;

    /* High-half HMAC/header rejects: low plaintext has already been computed
     * provisionally and must be cleansed before the detailed fallback. */
    if (run_single_reject_case(&builder, &cfg, UINT64_C(0x39200000),
                               20u, sig_a, 0x02u) != 0)
        return 8;
    if (run_single_reject_case(&builder, &cfg, UINT64_C(0x39300000),
                               17u, 16u, 0x01u) != 0)
        return 9;

    /* High-half GCM reject stays in the native half-pipeline and is cleansed
     * after the single final replay commit. */
    if (run_single_reject_case(&builder, &cfg, UINT64_C(0x39400000),
                               30u, tag, 0x04u) != 0)
        return 10;

    /* Correct HMACs with the wrong AES key must reject and cleanse all lanes. */
    if (build_batch(&builder, &batch, payload, UINT64_C(0x39500000)) != 0 ||
        init_native_receiver(&receiver, &wrong_aes) != 0)
        return 11;
    memset(plaintext, 0xa5, sizeof(plaintext));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &batch, plaintext) != 0u)
        return 12;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (!all_zero(plaintext[lane], DP_B240_PAYLOAD_LEN)) return 13;
    dp_b240_receiver_free(&receiver);

    dp_b240_builder_free(&builder);
    puts("Round39 PASS: native half-pipeline, provisional plaintext, mixed rejects, replay and cleansing");
    return 0;
}
