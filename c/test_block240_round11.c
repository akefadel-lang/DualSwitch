#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_sha256_core.h"

#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x1111222233334444);
    c->receiver_id = UINT64_C(0x5555666677778888);
    c->session_id = UINT64_C(0x9999aaaabbbbcccc);
    c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1; c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = 0xc3; c->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(0x10 + i);
        c->hmac_key_a[i] = (uint8_t)(0x30 + i);
        c->hmac_key_b[i] = (uint8_t)(0x50 + i);
    }
}

int main(void) {
    dp_b240_session_config_t cfg;
    dp_b240_builder_t b64, b32;
    dp_b240_receiver_t rx;
    uint64_t seq[64], ts[64];
    uint8_t payload[64][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[64];
    uint8_t packets64[64][DP_PACKET_LEN];
    uint8_t packets32[64][DP_PACKET_LEN];
    uint8_t *out64[64], *out32[64];
    const uint8_t *packet_in[64];
    uint8_t plain[64][DP_B240_PAYLOAD_LEN];
    uint8_t *plain_out[64];
    dp_b240_receive_result_t results[64];
    uint8_t stage_packets[16][DP_PACKET_LEN];
    uint8_t *stage_out[16];
    uint8_t stage_plain[16][DP_B240_PAYLOAD_LEN];
    uint8_t commit_packets[16][DP_PACKET_LEN];
    uint8_t *commit_out[16];
    dp_b240_commitment_state16_t commit_state;
    int gcm_ready;
    int shuffle_ready;

    make_config(&cfg);
    for (size_t lane = 0; lane < 64; ++lane) {
        seq[lane] = UINT64_C(0x100000) + lane + 1;
        ts[lane] = UINT64_C(1700000000000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)((lane * 13u + i * 7u) & 0xffu);
        payloads[lane] = payload[lane];
        out64[lane] = packets64[lane];
        out32[lane] = packets32[lane];
        packet_in[lane] = packets64[lane];
        plain_out[lane] = plain[lane];
        if (lane < 16) {
            memset(stage_packets[lane], 0xa5, DP_PACKET_LEN);
            stage_out[lane] = stage_packets[lane];
            memset(commit_packets[lane], 0x5a, DP_PACKET_LEN);
            commit_out[lane] = commit_packets[lane];
        }
    }

    /* The new AVX-512BW shuffle store is opt-in and fail-closed. */
    dp_avx512bw_shuffle_transpose_set_opt_in(0);
    if (dp_b240_builder_init(&b64, &cfg) != 0) return 1;
    if (dp_b240_builder_get_signature_backend(&b64) !=
        DP_B240_SIGNATURE_LEGACY_BYTES) return 2;
    if (dp_b240_builder_set_signature_backend(
            &b64, DP_B240_SIGNATURE_FUSED_AVX512_STATE) == 0) return 3;
    dp_b240_builder_free(&b64);

    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    dp_gcm_mb16_set_opt_in(1);
    gcm_ready = dp_gcm_mb16_available();
    shuffle_ready = dp_avx512bw_shuffle_transpose_enabled();
    if (dp_b240_builder_init(&b64, &cfg) != 0 ||
        dp_b240_builder_init(&b32, &cfg) != 0 ||
        dp_b240_receiver_init(&rx, &cfg) != 0) return 4;
    if (gcm_ready &&
        (dp_b240_builder_set_gcm_backend(&b64, DP_B240_GCM_VAES_MB16) != 0 ||
         dp_b240_builder_set_gcm_backend(&b32, DP_B240_GCM_VAES_MB16) != 0 ||
         dp_b240_receiver_set_gcm_backend(&rx, DP_B240_GCM_VAES_MB16) != 0))
        return 5;

    if (shuffle_ready) {
        if (dp_b240_builder_set_signature_backend(
                &b64, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0 ||
            dp_b240_builder_set_signature_backend(
                &b32, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
            return 6;
    }

    if (dp_b240_builder_build_batch64(&b64, seq, ts, payloads, out64) != 0 ||
        dp_b240_builder_build_batch32(&b32, seq, ts, payloads, out32) != 0 ||
        dp_b240_builder_build_batch32(&b32, seq + 32, ts + 32,
                                      payloads + 32, out32 + 32) != 0)
        return 7;
    for (size_t lane = 0; lane < 64; ++lane)
        if (memcmp(packets64[lane], packets32[lane], DP_PACKET_LEN) != 0)
            return 8;

    if (gcm_ready) {
        /* Stage 1 must leave an unmistakably incomplete, fail-closed packet. */
        if (dp_b240_builder_encrypt_stage16(&b64, seq, ts, payloads, stage_out) != 0)
            return 13;
        for (size_t lane = 0; lane < 16; ++lane) {
            static const uint8_t zeros[64] = {0};
            if (memcmp(stage_packets[lane] + (DP_PACKET_LEN - 64u), zeros, 64u) != 0)
                return 14;
        }
        {
            dp_b240_receiver_t stage_rx;
            if (dp_b240_receiver_init(&stage_rx, &cfg) != 0 ||
                dp_b240_receiver_set_gcm_backend(&stage_rx,
                                                  DP_B240_GCM_VAES_MB16) != 0)
                return 15;
            for (size_t lane = 0; lane < 16; ++lane) {
                dp_b240_receive_result_t r = dp_b240_receive_packet_owned(
                    &stage_rx, stage_packets[lane], DP_PACKET_LEN, stage_plain[lane]);
                if (r.status == DP_B240_RECEIVE_ACCEPTED) return 16;
            }
            dp_b240_receiver_free(&stage_rx);
        }
        if (dp_b240_builder_sign_stage16(&b64, stage_out) != 0) return 17;
        for (size_t lane = 0; lane < 16; ++lane)
            if (memcmp(stage_packets[lane], packets64[lane], DP_PACKET_LEN) != 0)
                return 18;

        if (shuffle_ready) {
            if (dp_b240_builder_encrypt_commit_stage16(
                    &b64, seq, ts, payloads, commit_out, &commit_state) != 0 ||
                dp_b240_builder_sign_commitment_stage16(
                    &b64, &commit_state, commit_out) != 0)
                return 19;
            for (size_t lane = 0; lane < 16; ++lane)
                if (memcmp(commit_packets[lane], packets64[lane], DP_PACKET_LEN) != 0)
                    return 20;
        }
    }

    if (dp_b240_receive_batch64_owned(&rx, packet_in, plain_out, results) != 64)
        return 9;
    for (size_t lane = 0; lane < 64; ++lane) {
        if (results[lane].status != DP_B240_RECEIVE_ACCEPTED ||
            memcmp(plain[lane], payload[lane], DP_B240_PAYLOAD_LEN) != 0)
            return 10;
    }
    if (dp_b240_receive_batch64_owned(&rx, packet_in, plain_out, results) != 0)
        return 11;
    for (size_t lane = 0; lane < 64; ++lane)
        if (results[lane].status != DP_B240_RECEIVE_REPLAY) return 12;

    dp_b240_receiver_free(&rx);
    dp_b240_builder_free(&b32);
    dp_b240_builder_free(&b64);
    printf("Round11 PASS: fail-closed ISA gate + batch64 identity/replay "
           "(gcm=%s shuffle=%s)\n",
           gcm_ready ? "vaes-mb16" : "openssl-fallback",
           shuffle_ready ? "avx512bw" : "legacy");
    return 0;
}
