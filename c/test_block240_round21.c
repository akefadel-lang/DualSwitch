#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x0102030405060708);
    c->receiver_id = UINT64_C(0x1112131415161718);
    c->session_id = UINT64_C(0x2122232425262728);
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

static int init_builder(dp_b240_builder_t *b,
                        const dp_b240_session_config_t *cfg) {
    if (dp_b240_builder_init(b, cfg) != 0) return -1;
    if (dp_b240_builder_set_gcm_backend(b, DP_B240_GCM_VAES_MB16) != 0)
        return -1;
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(
            b, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        return -1;
    return 0;
}

static int init_receiver(dp_b240_receiver_t *r,
                         const dp_b240_session_config_t *cfg) {
    if (dp_b240_receiver_init(r, cfg) != 0) return -1;
    if (dp_b240_receiver_set_gcm_backend(r, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_prefilter_backend(
            r, DP_B240_PREFILTER_BATCH32) != 0)
        return -1;
    return 0;
}

static int is_zero(const uint8_t *p, size_t n) {
    uint8_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= p[i];
    return v == 0;
}

static int check_outputs(
    const uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    const uint8_t expected[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    size_t rejected_lane) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (lane == rejected_lane) {
            if (!is_zero(out[lane], DP_B240_PAYLOAD_LEN)) return -1;
        } else if (memcmp(out[lane], expected[lane],
                          DP_B240_PAYLOAD_LEN) != 0) {
            return -1;
        }
    }
    return 0;
}

static int check_only_lane(
    const uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    const uint8_t expected[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    size_t accepted_lane) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (lane == accepted_lane) {
            if (memcmp(out[lane], expected[lane],
                       DP_B240_PAYLOAD_LEN) != 0) return -1;
        } else if (!is_zero(out[lane], DP_B240_PAYLOAD_LEN)) {
            return -1;
        }
    }
    return 0;
}

int main(void) {
    dp_b240_session_config_t cfg, wrong_aes;
    dp_b240_builder_t good_builder, wrong_builder;
    dp_b240_receiver_t rx;
    dp_b240_packed_batch32_t good, bad_gcm;
    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[DP_B240_BATCH_WIDTH];
    uint8_t *good_out[DP_B240_BATCH_WIDTH];
    uint8_t *bad_out[DP_B240_BATCH_WIDTH];
    uint8_t plain[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *packet_in[DP_B240_BATCH_WIDTH];
    uint8_t *plain_ptrs[DP_B240_BATCH_WIDTH];
    uint64_t seq[DP_B240_BATCH_WIDTH], ts[DP_B240_BATCH_WIDTH];
    uint8_t saved_packet[DP_PACKET_LEN];

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available()) {
        puts("Round21 SKIP: resolved VAES/VPCLMUL MB16 backend unavailable");
        return 0;
    }

    make_config(&cfg);
    wrong_aes = cfg;
    wrong_aes.encryption_key[0] ^= 0x5au;
    dp_b240_packed_batch32_bind(&good, good_out, packet_in);
    dp_b240_packed_batch32_bind(&bad_gcm, bad_out, NULL);
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane)
        plain_ptrs[lane] = plain[lane];
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        payloads[lane] = payload[lane];
        seq[lane] = UINT64_C(0x900000) + lane + 1u;
        ts[lane] = UINT64_C(1700000000000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 19u + i * 11u);
    }
    if (init_builder(&good_builder, &cfg) != 0 ||
        init_builder(&wrong_builder, &wrong_aes) != 0)
        return 1;
    if (dp_b240_builder_build_batch32(&good_builder, seq, ts, payloads,
                                      good_out) != 0 ||
        dp_b240_builder_build_batch32(&wrong_builder, seq, ts, payloads,
                                      bad_out) != 0)
        return 2;

    /* One HMAC lane must not force the 31 valid lanes through a second full
     * verification pass. The rejected sequence remains uncommitted. */
    const size_t hmac_lane = 7u;
    memcpy(saved_packet, good.wire[hmac_lane], DP_PACKET_LEN);
    good.wire[hmac_lane][18u + DP_B240_PAYLOAD_LEN + DP_B240_GCM_TAG_LEN] ^= 1u;
    memset(plain, 0xa5, sizeof(plain));
    if (init_receiver(&rx, &cfg) != 0) return 3;
    if (dp_b240_receive_packed32_owned_count(&rx, &good, plain) != 31u ||
        check_outputs(plain, payload, hmac_lane) != 0)
        return 4;
    memcpy(good.wire[hmac_lane], saved_packet, DP_PACKET_LEN);
    memset(plain, 0xa5, sizeof(plain));
    if (dp_b240_receive_packed32_owned_count(&rx, &good, plain) != 1u ||
        check_only_lane(plain, payload, hmac_lane) != 0)
        return 5;
    dp_b240_receiver_free(&rx);

    /* A packet built with the same HMAC keys but a wrong AES key passes the
     * prefilter and fails only GCM. The other 31 lanes still commit once. */
    const size_t gcm_lane = 11u;
    memcpy(saved_packet, good.wire[gcm_lane], DP_PACKET_LEN);
    memcpy(good.wire[gcm_lane], bad_gcm.wire[gcm_lane], DP_PACKET_LEN);
    memset(plain, 0xa5, sizeof(plain));
    if (init_receiver(&rx, &cfg) != 0) return 6;
    if (dp_b240_receive_packed32_owned_count(&rx, &good, plain) != 31u ||
        check_outputs(plain, payload, gcm_lane) != 0)
        return 7;
    memcpy(good.wire[gcm_lane], saved_packet, DP_PACKET_LEN);
    memset(plain, 0xa5, sizeof(plain));
    if (dp_b240_receive_packed32_owned_count(&rx, &good, plain) != 1u ||
        check_only_lane(plain, payload, gcm_lane) != 0)
        return 8;
    dp_b240_receiver_free(&rx);

    /* The pointer-view count API uses the same masked reject contract. */
    const size_t pointer_lane = 3u;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        seq[lane] = UINT64_C(0xa00000) + lane + 1u;
        ts[lane] = UINT64_C(1700001000000) + lane;
    }
    if (dp_b240_builder_build_batch32(&good_builder, seq, ts, payloads,
                                      good_out) != 0)
        return 9;
    memcpy(saved_packet, good.wire[pointer_lane], DP_PACKET_LEN);
    good.wire[pointer_lane][18u + DP_B240_PAYLOAD_LEN +
                            DP_B240_GCM_TAG_LEN + 32u] ^= 1u;
    memset(plain, 0xa5, sizeof(plain));
    if (init_receiver(&rx, &cfg) != 0) return 10;
    if (dp_b240_receive_batch32_owned_count(
            &rx, packet_in, plain_ptrs) != 31u ||
        check_outputs(plain, payload, pointer_lane) != 0)
        return 11;
    memcpy(good.wire[pointer_lane], saved_packet, DP_PACKET_LEN);
    memset(plain, 0xa5, sizeof(plain));
    if (dp_b240_receive_batch32_owned_count(
            &rx, packet_in, plain_ptrs) != 1u ||
        check_only_lane(plain, payload, pointer_lane) != 0)
        return 12;
    dp_b240_receiver_free(&rx);

    dp_b240_builder_free(&wrong_builder);
    dp_b240_builder_free(&good_builder);
    puts("Round21 PASS: masked HMAC/GCM rejection preserves valid lanes and post-auth replay");
    return 0;
}
