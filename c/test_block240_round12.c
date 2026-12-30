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
    c->nonce_prefix[0] = 0x11; c->nonce_prefix[1] = 0x22;
    c->nonce_prefix[2] = 0x33; c->nonce_prefix[3] = 0x44;
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(0x10 + i);
        c->hmac_key_a[i] = (uint8_t)(0x40 + i);
        c->hmac_key_b[i] = (uint8_t)(0x80 + i);
    }
}

static int init_fast_receiver(dp_b240_receiver_t *rx,
                              const dp_b240_session_config_t *cfg) {
    if (dp_b240_receiver_init(rx, cfg) != 0) return -1;
    if (dp_b240_receiver_set_gcm_backend(rx, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_prefilter_backend(rx,
                                                DP_B240_PREFILTER_BATCH32) != 0) {
        dp_b240_receiver_free(rx);
        return -1;
    }
    return 0;
}

static int is_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

int main(void) {
    dp_b240_session_config_t cfg, wrong_key_cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t detailed_rx, compact_rx, replay_rx, bad_key_rx, null_rx;
    dp_b240_packed_batch32_t packed;
    uint64_t seq[32], ts[32];
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint8_t *packet_out[32];
    const uint8_t *packet_in[32];
    uint8_t detailed_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t compact_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t replay_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t bad_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t null_plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t *detailed_out[32], *compact_out[32], *replay_out[32];
    uint8_t *bad_out[32], *null_out[32];
    dp_b240_receive_result_t detailed_results[32];

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available()) {
        puts("Round12 SKIP: VAES/VPCLMUL MB16 unavailable");
        return 0;
    }

    make_config(&cfg);
    wrong_key_cfg = cfg;
    wrong_key_cfg.encryption_key[0] ^= 0x5au;
    dp_b240_packed_batch32_bind(&packed, packet_out, packet_in);
    for (size_t lane = 0; lane < 32; ++lane) {
        seq[lane] = UINT64_C(0x200000) + lane + 1u;
        ts[lane] = UINT64_C(1700000000000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 11u + i * 7u);
        payloads[lane] = payload[lane];
        detailed_out[lane] = detailed_plain[lane];
        compact_out[lane] = compact_plain[lane];
        replay_out[lane] = replay_plain[lane];
        bad_out[lane] = bad_plain[lane];
        null_out[lane] = null_plain[lane];
        memset(replay_plain[lane], 0xa5, DP_B240_PAYLOAD_LEN);
        memset(bad_plain[lane], 0xa5, DP_B240_PAYLOAD_LEN);
    }

    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder,
                                        DP_B240_GCM_VAES_MB16) != 0)
        return 1;
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(
            &builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        return 2;
    if (dp_b240_builder_build_batch32(&builder, seq, ts, payloads,
                                      packet_out) != 0)
        return 3;

    if (init_fast_receiver(&detailed_rx, &cfg) != 0 ||
        init_fast_receiver(&compact_rx, &cfg) != 0 ||
        init_fast_receiver(&replay_rx, &cfg) != 0 ||
        init_fast_receiver(&bad_key_rx, &wrong_key_cfg) != 0 ||
        init_fast_receiver(&null_rx, &cfg) != 0)
        return 4;

    if (dp_b240_receive_batch32_owned(&detailed_rx, packet_in, detailed_out,
                                      detailed_results) != 32 ||
        dp_b240_receive_batch32_owned_count(&compact_rx, packet_in,
                                            compact_out) != 32)
        return 5;
    for (size_t lane = 0; lane < 32; ++lane) {
        if (detailed_results[lane].status != DP_B240_RECEIVE_ACCEPTED ||
            memcmp(detailed_plain[lane], payload[lane], DP_B240_PAYLOAD_LEN) != 0 ||
            memcmp(compact_plain[lane], payload[lane], DP_B240_PAYLOAD_LEN) != 0 ||
            memcmp(detailed_plain[lane], compact_plain[lane],
                   DP_B240_PAYLOAD_LEN) != 0)
            return 6;
    }

    if (dp_b240_receive_batch32_owned_count(&replay_rx, packet_in,
                                            replay_out) != 32 ||
        dp_b240_receive_batch32_owned_count(&replay_rx, packet_in,
                                            replay_out) != 0)
        return 7;
    for (size_t lane = 0; lane < 32; ++lane)
        if (!is_zero(replay_plain[lane], DP_B240_PAYLOAD_LEN)) return 8;

    /* HMAC keys match but AES key differs: the compact path must fall back to
     * the diagnostic implementation and fail every lane at GCM. */
    if (dp_b240_receive_batch32_owned_count(&bad_key_rx, packet_in,
                                            bad_out) != 0)
        return 9;
    for (size_t lane = 0; lane < 32; ++lane)
        if (!is_zero(bad_plain[lane], DP_B240_PAYLOAD_LEN)) return 10;

    null_out[7] = NULL;
    if (dp_b240_receive_batch32_owned_count(&null_rx, packet_in,
                                            null_out) != 31)
        return 11;
    for (size_t lane = 0; lane < 32; ++lane) {
        if (lane == 7) continue;
        if (memcmp(null_plain[lane], payload[lane], DP_B240_PAYLOAD_LEN) != 0)
            return 12;
    }

    dp_b240_receiver_free(&null_rx);
    dp_b240_receiver_free(&bad_key_rx);
    dp_b240_receiver_free(&replay_rx);
    dp_b240_receiver_free(&compact_rx);
    dp_b240_receiver_free(&detailed_rx);
    dp_b240_builder_free(&builder);
    puts("Round12 PASS: packed batch32 + count-only RX match detailed fail-closed semantics");
    return 0;
}
