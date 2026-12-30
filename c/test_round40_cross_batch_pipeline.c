#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x4000112233445566);
    cfg->receiver_id = UINT64_C(0x4077665544332211);
    cfg->session_id = UINT64_C(0x40abcdef01234567);
    cfg->aad_flags = 0x4001u;
    cfg->nonce_prefix[0] = 0x40u;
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
    return dp_b240_receiver_get_prefilter_backend(receiver) ==
                   DP_B240_PREFILTER_BATCH32 &&
               dp_b240_receiver_get_gcm_backend(receiver) ==
                   DP_B240_GCM_VAES_MB16
           ? 0 : -1;
}

static int build_batch(dp_b240_builder_t *builder,
                       dp_b240_packed_batch32_t *batch,
                       uint8_t payload[DP_B240_BATCH_WIDTH]
                                      [DP_B240_PAYLOAD_LEN],
                       uint64_t sequence_base, uint8_t salt) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = sequence_base + lane + 1u;
        timestamps[lane] = UINT64_C(1700000000000) + sequence_base + lane;
        for (size_t i = 0u; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(salt + lane * 23u + i * 11u + 7u);
        payload_ptrs[lane] = payload[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    return dp_b240_builder_build_batch32(
        builder, sequences, timestamps, payload_ptrs, packet_ptrs);
}

static int check_payloads(
    const uint8_t actual[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    const uint8_t expected[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (memcmp(actual[lane], expected[lane], DP_B240_PAYLOAD_LEN) != 0)
            return -1;
    return 0;
}

int main(void) {
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t first, second, tampered;
    uint8_t first_payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t second_payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available() ||
        !dp_avx512bw_shuffle_transpose_enabled()) {
        puts("Round40 SKIP: native AVX-512/VAES unavailable");
        return 0;
    }

    make_config(&cfg);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0)
        return 1;
    if (build_batch(&builder, &first, first_payload,
                    UINT64_C(0x40000000), 0x11u) != 0 ||
        build_batch(&builder, &second, second_payload,
                    UINT64_C(0x40100000), 0x55u) != 0 ||
        init_native_receiver(&receiver, &cfg) != 0)
        return 2;

    /* The hint processes only the current batch. The next batch must remain
     * outside replay state and be accepted normally by its own call. */
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count_prefetch_next(
            &receiver, &first, &second, out) != DP_B240_BATCH_WIDTH ||
        check_payloads(out, first_payload) != 0)
        return 3;
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &second, out) != DP_B240_BATCH_WIDTH ||
        check_payloads(out, second_payload) != 0)
        return 4;

    /* Both batches are now replayed and must cleanse every lane. */
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count_prefetch_next(
            &receiver, &first, &second, out) != 0u)
        return 5;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (!all_zero(out[lane], DP_B240_PAYLOAD_LEN)) return 6;
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &second, out) != 0u)
        return 7;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (!all_zero(out[lane], DP_B240_PAYLOAD_LEN)) return 8;
    dp_b240_receiver_free(&receiver);

    /* A current-batch reject remains lane-local; the hinted next batch is
     * still untouched and accepted later. */
    if (init_native_receiver(&receiver, &cfg) != 0) return 9;
    tampered = first;
    tampered.wire[21][18u + DP_CIPHERTEXT_FIELD_LEN] ^= 0x01u;
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count_prefetch_next(
            &receiver, &tampered, &second, out) != DP_B240_BATCH_WIDTH - 1u)
        return 10;
    if (!all_zero(out[21], DP_B240_PAYLOAD_LEN)) return 11;
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count_prefetch_next(
            &receiver, &second, NULL, out) != DP_B240_BATCH_WIDTH ||
        check_payloads(out, second_payload) != 0)
        return 12;
    dp_b240_receiver_free(&receiver);

    /* The optional hint must be semantically inert on non-native fallbacks. */
    if (dp_b240_receiver_init(&receiver, &cfg) != 0 ||
        dp_b240_receiver_set_prefilter_backend(
            &receiver, DP_B240_PREFILTER_BATCH16) != 0 ||
        dp_b240_receiver_set_gcm_backend(
            &receiver, DP_B240_GCM_OPENSSL_EVP) != 0)
        return 13;
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count_prefetch_next(
            &receiver, &first, &second, out) != DP_B240_BATCH_WIDTH ||
        check_payloads(out, first_payload) != 0)
        return 14;
    memset(out, 0xa5, sizeof(out));
    if (dp_b240_receive_packed32_owned_count_prefetch_next(
            &receiver, &second, NULL, out) != DP_B240_BATCH_WIDTH ||
        check_payloads(out, second_payload) != 0)
        return 15;
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);

    puts("Round40 PASS: next-batch hint is prefetch-only, ordered replay, fallback and lane-local reject semantics preserved");
    return 0;
}
