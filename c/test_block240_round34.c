#include "dp_block240.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x3411223344556677);
    cfg->receiver_id = UINT64_C(0x3488776655443322);
    cfg->session_id = UINT64_C(0x34abcdef01234567);
    cfg->aad_flags = 0x3401u;
    cfg->nonce_prefix[0] = 0x34u;
    cfg->nonce_prefix[1] = 0x45u;
    cfg->nonce_prefix[2] = 0x56u;
    cfg->nonce_prefix[3] = 0x67u;
    for (size_t i = 0u; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int is_zero(const uint8_t *p, size_t n) {
    uint8_t folded = 0u;
    for (size_t i = 0u; i < n; ++i) folded |= p[i];
    return folded == 0u;
}

static int init_openssl_receiver(
    dp_b240_receiver_t *receiver,
    const dp_b240_session_config_t *cfg,
    dp_b240_prefilter_backend_t prefilter) {
    if (dp_b240_receiver_init(receiver, cfg) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(receiver, prefilter) != 0 ||
        dp_b240_receiver_set_gcm_backend(
            receiver, DP_B240_GCM_OPENSSL_EVP) != 0) {
        dp_b240_receiver_free(receiver);
        return -1;
    }
    if (dp_b240_receiver_get_gcm_backend(receiver) !=
        DP_B240_GCM_OPENSSL_EVP) {
        dp_b240_receiver_free(receiver);
        return -1;
    }
    return 0;
}

static int build_batch(
    dp_b240_builder_t *builder,
    dp_b240_packed_batch32_t *batch,
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    uint64_t sequence_base) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];

    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = sequence_base + lane + 1u;
        timestamps[lane] = UINT64_C(1700000000000) + sequence_base + lane;
        for (size_t i = 0u; i < DP_B240_PAYLOAD_LEN; ++i)
            payloads[lane][i] = (uint8_t)(lane * 19u + i * 7u + 3u);
        payload_ptrs[lane] = payloads[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    return dp_b240_builder_build_batch32(
        builder, sequences, timestamps, payload_ptrs, packet_ptrs);
}

static int run_valid_parity(
    dp_b240_builder_t *builder,
    const dp_b240_session_config_t *cfg,
    dp_b240_prefilter_backend_t prefilter,
    uint64_t sequence_base) {
    dp_b240_packed_batch32_t batch;
    dp_b240_receiver_t diagnostic_receiver, packed_receiver;
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t diagnostic_plain[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t packed_plain[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *output_ptrs[DP_B240_BATCH_WIDTH];
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH];

    if (build_batch(builder, &batch, payloads, sequence_base) != 0) return -1;
    if (init_openssl_receiver(&diagnostic_receiver, cfg, prefilter) != 0 ||
        init_openssl_receiver(&packed_receiver, cfg, prefilter) != 0)
        return -2;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        packet_ptrs[lane] = batch.wire[lane];
        output_ptrs[lane] = diagnostic_plain[lane];
    }
    memset(diagnostic_plain, 0xa5, sizeof(diagnostic_plain));
    memset(packed_plain, 0x5a, sizeof(packed_plain));
    const size_t diagnostic_accepted = dp_b240_receive_batch32_owned(
        &diagnostic_receiver, packet_ptrs, output_ptrs, results);
    const size_t packed_accepted = dp_b240_receive_packed32_owned_count(
        &packed_receiver, &batch, packed_plain);
    if (diagnostic_accepted != DP_B240_BATCH_WIDTH ||
        packed_accepted != DP_B240_BATCH_WIDTH) {
        dp_b240_receiver_free(&packed_receiver);
        dp_b240_receiver_free(&diagnostic_receiver);
        return -3;
    }
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (results[lane].status != DP_B240_RECEIVE_ACCEPTED ||
            memcmp(diagnostic_plain[lane], payloads[lane],
                   DP_B240_PAYLOAD_LEN) != 0 ||
            memcmp(packed_plain[lane], payloads[lane],
                   DP_B240_PAYLOAD_LEN) != 0 ||
            memcmp(diagnostic_plain[lane], packed_plain[lane],
                   DP_B240_PAYLOAD_LEN) != 0) {
            dp_b240_receiver_free(&packed_receiver);
            dp_b240_receiver_free(&diagnostic_receiver);
            return -4;
        }
    }
    dp_b240_receiver_free(&packed_receiver);
    dp_b240_receiver_free(&diagnostic_receiver);
    return 0;
}

int main(void) {
    const size_t sig_a_offset = 18u + DP_CIPHERTEXT_FIELD_LEN;
    const size_t sig_b_offset = sig_a_offset + 32u;
    const size_t tag_offset = 18u + DP_B240_PAYLOAD_LEN;
    dp_b240_session_config_t cfg, wrong_aes;
    dp_b240_builder_t builder;
    dp_b240_packed_batch32_t batch;
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];

    make_config(&cfg);
    wrong_aes = cfg;
    wrong_aes.encryption_key[0] ^= 0x5au;
    if (dp_b240_builder_init(&builder, &cfg) != 0) return 1;

    if (run_valid_parity(&builder, &cfg, DP_B240_PREFILTER_SCALAR,
                         UINT64_C(0x100000)) != 0)
        return 2;
    if (run_valid_parity(&builder, &cfg, DP_B240_PREFILTER_AUTO,
                         UINT64_C(0x200000)) != 0)
        return 3;

    /* Four independent failures: HMAC A, HMAC B, GCM tag and fixed header.
     * The remaining 28 lanes must authenticate, commit and preserve payloads. */
    if (build_batch(&builder, &batch, payloads, UINT64_C(0x300000)) != 0)
        return 4;
    batch.wire[0][sig_a_offset] ^= 0x01u;
    batch.wire[1][sig_b_offset] ^= 0x02u;
    batch.wire[2][tag_offset] ^= 0x04u;
    batch.wire[3][16u] ^= 0x01u;
    {
        dp_b240_receiver_t receiver;
        if (init_openssl_receiver(&receiver, &cfg,
                                  DP_B240_PREFILTER_AUTO) != 0)
            return 5;
        memset(plaintext, 0xa5, sizeof(plaintext));
        if (dp_b240_receive_packed32_owned_count(
                &receiver, &batch, plaintext) != 28u)
            return 6;
        for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
            if (lane < 4u) {
                if (!is_zero(plaintext[lane], DP_B240_PAYLOAD_LEN)) return 7;
            } else if (memcmp(plaintext[lane], payloads[lane],
                              DP_B240_PAYLOAD_LEN) != 0) {
                return 8;
            }
        }
        memset(plaintext, 0xa5, sizeof(plaintext));
        if (dp_b240_receive_packed32_owned_count(
                &receiver, &batch, plaintext) != 0u)
            return 9;
        for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
            if (!is_zero(plaintext[lane], DP_B240_PAYLOAD_LEN)) return 10;
        dp_b240_receiver_free(&receiver);
    }

    /* Same HMAC keys and wire bytes but the wrong AES key must fail every
     * GCM authentication and cleanse every output lane. */
    if (build_batch(&builder, &batch, payloads, UINT64_C(0x400000)) != 0)
        return 11;
    {
        dp_b240_receiver_t receiver;
        if (init_openssl_receiver(&receiver, &wrong_aes,
                                  DP_B240_PREFILTER_AUTO) != 0)
            return 12;
        memset(plaintext, 0xa5, sizeof(plaintext));
        if (dp_b240_receive_packed32_owned_count(
                &receiver, &batch, plaintext) != 0u)
            return 13;
        for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
            if (!is_zero(plaintext[lane], DP_B240_PAYLOAD_LEN)) return 14;
        dp_b240_receiver_free(&receiver);
    }

    dp_b240_builder_free(&builder);
    puts("Round34 PASS: OpenSSL packed32 count-only parity, mixed rejects, replay and wrong-key cleansing");
    return 0;
}
