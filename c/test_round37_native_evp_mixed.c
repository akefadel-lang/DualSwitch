#include "dp_block240.h"
#include "dp_avx512_transpose.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x3700112233445566);
    cfg->receiver_id = UINT64_C(0x3777665544332211);
    cfg->session_id = UINT64_C(0x37abcdef01234567);
    cfg->aad_flags = 0x3701u;
    cfg->nonce_prefix[0] = 0x37u;
    cfg->nonce_prefix[1] = 0x48u;
    cfg->nonce_prefix[2] = 0x59u;
    cfg->nonce_prefix[3] = 0x6au;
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

int main(void) {
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t batch;
    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t plain[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint64_t seq[DP_B240_BATCH_WIDTH], ts[DP_B240_BATCH_WIDTH];
    const size_t sig_a = 18u + DP_CIPHERTEXT_FIELD_LEN;
    const size_t sig_b = sig_a + 32u;
    const size_t tag = 18u + DP_B240_PAYLOAD_LEN;

    make_config(&cfg);
    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_receiver_init(&receiver, &cfg) != 0)
        return 1;
    if (dp_b240_receiver_set_prefilter_backend(
            &receiver, DP_B240_PREFILTER_AUTO) != 0 ||
        dp_b240_receiver_set_gcm_backend(
            &receiver, DP_B240_GCM_OPENSSL_EVP) != 0)
        return 2;

    if (dp_b240_receiver_get_prefilter_backend(&receiver) !=
        DP_B240_PREFILTER_BATCH32) {
        dp_b240_receiver_free(&receiver);
        dp_b240_builder_free(&builder);
        puts("Round37 SKIP: native Batch32 backend unavailable");
        return 0;
    }

    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        seq[lane] = UINT64_C(0x37000000) + lane + 1u;
        ts[lane] = UINT64_C(1700000000000) + lane;
        for (size_t i = 0u; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 17u + i * 5u + 3u);
        payload_ptrs[lane] = payload[lane];
        packet_ptrs[lane] = batch.wire[lane];
    }
    if (dp_b240_builder_build_batch32(
            &builder, seq, ts, payload_ptrs, packet_ptrs) != 0)
        return 3;

    batch.wire[0][sig_a] ^= 0x01u;
    batch.wire[1][sig_b] ^= 0x02u;
    batch.wire[2][tag] ^= 0x04u;
    batch.wire[3][16u] ^= 0x01u;
    memset(plain, 0xa5, sizeof(plain));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &batch, plain) != 28u)
        return 4;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (lane < 4u) {
            if (!all_zero(plain[lane], DP_B240_PAYLOAD_LEN)) return 5;
        } else if (memcmp(plain[lane], payload[lane], DP_B240_PAYLOAD_LEN) != 0) {
            return 6;
        }
    }

    memset(plain, 0xa5, sizeof(plain));
    if (dp_b240_receive_packed32_owned_count(
            &receiver, &batch, plain) != 0u)
        return 7;
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        if (!all_zero(plain[lane], DP_B240_PAYLOAD_LEN)) return 8;

    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    puts("Round37 PASS: native Batch32 + EVP mixed-lane fallback and cleansing");
    return 0;
}
