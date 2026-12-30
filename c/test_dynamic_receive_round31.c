#include "dp_block240.h"

#include <stdio.h>
#include <string.h>

static void fill_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = 0x1111222233334444ULL;
    cfg->receiver_id = 0x5555666677778888ULL;
    cfg->session_id = 0x9999aaaabbbbccccULL;
    cfg->aad_flags = 0x1234u;
    cfg->nonce_prefix[0] = 0x10u;
    cfg->nonce_prefix[1] = 0x20u;
    cfg->nonce_prefix[2] = 0x30u;
    cfg->nonce_prefix[3] = 0x40u;
    for (size_t i = 0; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x11u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x41u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x81u + i);
    }
}

static int build_prefix(dp_b240_builder_t *builder,
                        dp_b240_packed_batch32_t *batch,
                        size_t count, uint64_t sequence_base) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = sequence_base + lane;
        timestamps[lane] = 1700000000000ULL + sequence_base + lane;
        memset(payloads[lane], (int)(lane + 1u), sizeof(payloads[lane]));
        payload_ptrs[lane] = payloads[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    if (dp_b240_builder_build_batch32(builder, sequences, timestamps,
                                      payload_ptrs, packet_ptrs) != 0)
        return -1;
    for (size_t lane = count; lane < DP_B240_BATCH_WIDTH; ++lane)
        memset(batch->wire[lane], 0, DP_PACKET_LEN);
    return 0;
}

static int verify_payloads(
    const uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    size_t count) {
    for (size_t lane = 0u; lane < count; ++lane) {
        for (size_t i = 0u; i < DP_B240_PAYLOAD_LEN; ++i) {
            if (plaintext[lane][i] != (uint8_t)(lane + 1u)) return -1;
        }
    }
    return 0;
}

static int run_all_counts(dp_b240_builder_t *builder,
                          const dp_b240_session_config_t *cfg,
                          dp_b240_prefilter_backend_t prefilter,
                          dp_b240_gcm_backend_t gcm,
                          uint64_t sequence_base) {
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t batch;
    uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];

    if (dp_b240_receiver_init(&receiver, cfg) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(&receiver, prefilter) != 0 ||
        dp_b240_receiver_set_gcm_backend(&receiver, gcm) != 0) {
        dp_b240_receiver_free(&receiver);
        return -2;
    }

    for (size_t count = 1u; count <= DP_B240_BATCH_WIDTH; ++count) {
        const uint64_t base = sequence_base + (uint64_t)count * 64u;
        if (build_prefix(builder, &batch, count, base) != 0) {
            dp_b240_receiver_free(&receiver);
            return -3;
        }
        memset(plaintext, 0, sizeof(plaintext));
        const size_t accepted = dp_b240_receive_packed_owned_count_n(
            &receiver, &batch, count, plaintext);
        if (accepted != count || verify_payloads(plaintext, count) != 0) {
            fprintf(stderr,
                    "backend=%d gcm=%d count=%zu accepted=%zu\n",
                    (int)prefilter, (int)gcm, count, accepted);
            dp_b240_receiver_free(&receiver);
            return -4;
        }
    }

    dp_b240_receiver_free(&receiver);
    return 0;
}

int main(void) {
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t batch;
    uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];

    fill_config(&cfg);
    if (dp_b240_builder_init(&builder, &cfg) != 0) return 1;

    /* Exercise every exact prefix length with the explicit scalar/EVP
     * fallback and with runtime AUTO dispatch. This catches inactive-lane,
     * partial-mask and tail-count regressions across all scheduler widths. */
    if (run_all_counts(&builder, &cfg, DP_B240_PREFILTER_SCALAR,
                       DP_B240_GCM_OPENSSL_EVP, 1u) != 0)
        return 2;
    if (run_all_counts(&builder, &cfg, DP_B240_PREFILTER_AUTO,
                       DP_B240_GCM_AUTO, 100000u) != 0)
        return 3;

    if (dp_b240_receiver_init(&receiver, &cfg) != 0) return 4;
    if (dp_b240_receiver_set_prefilter_backend(
            &receiver, DP_B240_PREFILTER_AUTO) != 0 ||
        dp_b240_receiver_set_gcm_backend(&receiver, DP_B240_GCM_AUTO) != 0)
        return 5;

    if (build_prefix(&builder, &batch, 8u, 200000u) != 0) return 6;
    batch.wire[3][306u] ^= 0x80u; /* HMAC A mutation. */
    memset(plaintext, 0, sizeof(plaintext));
    if (dp_b240_receive_packed_owned_count_n(
            &receiver, &batch, 8u, plaintext) != 7u)
        return 7;
    /* Replay of the seven previously accepted lanes must now reject all. */
    if (dp_b240_receive_packed_owned_count_n(
            &receiver, &batch, 8u, plaintext) != 0u)
        return 8;

    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    puts("Round 31 variable-width full receiver: PASS");
    return 0;
}
