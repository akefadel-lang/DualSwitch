#include "dp_block240.h"
#include "dp_sha256_core.h"
#include "dp_avx512_transpose.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define TEST_SIG_A_OFFSET (18u + 256u)
#define TEST_SIG_B_OFFSET (TEST_SIG_A_OFFSET + 32u)

static void make_config(dp_b240_session_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x0102030405060708);
    c->receiver_id = UINT64_C(0x1112131415161718);
    c->session_id = UINT64_C(0x2122232425262728);
    c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1; c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = 0xc3; c->nonce_prefix[3] = 0xd4;
    for (size_t i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)i;
        c->hmac_key_a[i] = (uint8_t)(0x20u + i);
        c->hmac_key_b[i] = (uint8_t)(0x40u + i);
    }
}

int main(void) {
    if (!dp_avx512bw_shuffle_transpose_enabled()) {
        puts("SKIP: Round 10 fused signature backend requires AVX-512BW");
        return 0;
    }
    dp_b240_session_config_t config;
    dp_b240_builder_t legacy, fused;
    dp_b240_receiver_t receiver;
    uint64_t seq[32], ts[32];
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint8_t legacy_packets[32][DP_PACKET_LEN];
    uint8_t fused_packets[32][DP_PACKET_LEN];
    uint8_t *legacy_out[32], *fused_out[32];

    make_config(&config);
    for (size_t lane = 0; lane < 32; ++lane) {
        seq[lane] = UINT64_C(0x100000) + lane;
        ts[lane] = UINT64_C(0x200000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)((i * 29u + lane * 17u + 5u) & 0xffu);
        payloads[lane] = payload[lane];
        legacy_out[lane] = legacy_packets[lane];
        fused_out[lane] = fused_packets[lane];
    }

    assert(dp_b240_builder_init(&legacy, &config) == 0);
    assert(dp_b240_builder_init(&fused, &config) == 0);
    assert(dp_b240_builder_set_gcm_backend(&legacy, DP_B240_GCM_VAES_MB16) == 0);
    assert(dp_b240_builder_set_gcm_backend(&fused, DP_B240_GCM_VAES_MB16) == 0);
    assert(dp_b240_builder_set_signature_backend(
               &legacy, DP_B240_SIGNATURE_LEGACY_BYTES) == 0);
    assert(dp_b240_builder_set_signature_backend(
               &fused, DP_B240_SIGNATURE_FUSED_AVX512_STATE) == 0);
    assert(strcmp(dp_b240_signature_backend_name(
                      dp_b240_builder_get_signature_backend(&fused)),
                  "fused-avx512-state") == 0);

    /* Differential campaign: 200 independent batches, all 338 bytes equal. */
    for (size_t round = 0; round < 200; ++round) {
        for (size_t lane = 0; lane < 32; ++lane) {
            seq[lane] = UINT64_C(0x100000) + round * 32u + lane;
            ts[lane] = UINT64_C(0x200000) + round * 97u + lane;
            for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
                payload[lane][i] = (uint8_t)((i * 29u + lane * 17u +
                                              round * 13u + 5u) & 0xffu);
        }
        assert(dp_b240_builder_build_batch32(&legacy, seq, ts, payloads, legacy_out) == 0);
        assert(dp_b240_builder_build_batch32(&fused, seq, ts, payloads, fused_out) == 0);
        for (size_t lane = 0; lane < 32; ++lane)
            assert(memcmp(legacy_packets[lane], fused_packets[lane], DP_PACKET_LEN) == 0);
    }
    assert(dp_b240_builder_get_signature_backend(&fused) ==
           DP_B240_SIGNATURE_FUSED_AVX512_STATE);

    /* Dual verification stays independent. A-only and B-only corruption must
     * fail at the corresponding Pulse before GCM/replay acceptance. */
    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    {
        uint8_t altered[DP_PACKET_LEN], output[DP_B240_PAYLOAD_LEN];
        memcpy(altered, fused_packets[0], sizeof(altered));
        altered[TEST_SIG_A_OFFSET + 7] ^= 0x01u;
        dp_b240_receive_result_t r = dp_b240_receive_packet_owned(
            &receiver, altered, sizeof(altered), output);
        assert(r.status == DP_B240_RECEIVE_PREFILTER_REJECTED);
        assert(r.prefilter_outcome == DP_VERIFY_HMAC_A_FAILED);
    }
    {
        uint8_t altered[DP_PACKET_LEN], output[DP_B240_PAYLOAD_LEN];
        memcpy(altered, fused_packets[1], sizeof(altered));
        altered[TEST_SIG_B_OFFSET + 11] ^= 0x80u;
        dp_b240_receive_result_t r = dp_b240_receive_packet_owned(
            &receiver, altered, sizeof(altered), output);
        assert(r.status == DP_B240_RECEIVE_PREFILTER_REJECTED);
        assert(r.prefilter_outcome == DP_VERIFY_HMAC_B_FAILED);
    }
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&fused);
    dp_b240_builder_free(&legacy);
    puts("PASS: Round 10 fused state-to-wire builder is byte-identical; HMAC A/B remain independent");
    return 0;
}
