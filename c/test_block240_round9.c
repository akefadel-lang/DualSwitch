#include "dp_block240.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x0102030405060708);
    config->receiver_id = UINT64_C(0x1112131415161718);
    config->session_id = UINT64_C(0x2122232425262728);
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = 0xa1;
    config->nonce_prefix[1] = 0xb2;
    config->nonce_prefix[2] = 0xc3;
    config->nonce_prefix[3] = 0xd4;
    for (size_t i = 0; i < 32; ++i) {
        config->encryption_key[i] = (uint8_t)i;
        config->hmac_key_a[i] = (uint8_t)(0x20u + i);
        config->hmac_key_b[i] = (uint8_t)(0x40u + i);
    }
}

static void make_payload(uint8_t payload[DP_B240_PAYLOAD_LEN], size_t lane) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 29u + lane * 17u + 5u) & 0xffu);
}

static void init_batch(uint64_t sequences[32], uint64_t timestamps[32],
                       uint8_t payload_storage[32][DP_B240_PAYLOAD_LEN],
                       const uint8_t *payloads[32],
                       uint8_t packet_storage[32][DP_PACKET_LEN],
                       uint8_t *packets_out[32]) {
    for (size_t i = 0; i < 32; ++i) {
        sequences[i] = UINT64_C(0x100000) + i;
        timestamps[i] = UINT64_C(0x200000) + i;
        make_payload(payload_storage[i], i);
        payloads[i] = payload_storage[i];
        packets_out[i] = packet_storage[i];
    }
}

static void receive_and_check(dp_b240_receiver_t *receiver,
                              const uint8_t packet_storage[32][DP_PACKET_LEN],
                              const uint8_t payload_storage[32][DP_B240_PAYLOAD_LEN]) {
    const uint8_t *packets[32];
    uint8_t outputs_storage[32][DP_B240_PAYLOAD_LEN];
    uint8_t *outputs[32];
    dp_b240_receive_result_t results[32];
    for (size_t i = 0; i < 32; ++i) {
        packets[i] = packet_storage[i];
        outputs[i] = outputs_storage[i];
    }
    assert(dp_b240_receive_batch32_owned(receiver, packets, outputs, results) == 32);
    for (size_t i = 0; i < 32; ++i) {
        assert(results[i].status == DP_B240_RECEIVE_ACCEPTED);
        assert(memcmp(outputs_storage[i], payload_storage[i], DP_B240_PAYLOAD_LEN) == 0);
    }
}

int main(void) {
    dp_b240_session_config_t config, wrong_key_config;
    dp_b240_builder_t evp_builder, mb_builder, wrong_builder;
    dp_b240_receiver_t receiver;
    uint64_t sequences[32], timestamps[32];
    uint8_t payload_storage[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint8_t evp_packets[32][DP_PACKET_LEN];
    uint8_t mb_packets[32][DP_PACKET_LEN];
    uint8_t *evp_out[32], *mb_out[32];

    make_config(&config);
    init_batch(sequences, timestamps, payload_storage, payloads, evp_packets, evp_out);
    for (size_t i = 0; i < 32; ++i) mb_out[i] = mb_packets[i];

    assert(dp_b240_builder_init(&evp_builder, &config) == 0);
    assert(dp_b240_builder_set_gcm_backend(&evp_builder,
                                           DP_B240_GCM_OPENSSL_EVP) == 0);
    assert(dp_b240_builder_get_gcm_backend(&evp_builder) ==
           DP_B240_GCM_OPENSSL_EVP);
    assert(dp_b240_builder_build_batch32(&evp_builder, sequences, timestamps,
                                         payloads, evp_out) == 0);

    assert(dp_b240_builder_init(&mb_builder, &config) == 0);
    if (!dp_gcm_mb16_available()) {
        assert(dp_b240_builder_set_gcm_backend(&mb_builder,
                                               DP_B240_GCM_VAES_MB16) == -1);
        puts("SKIP: Round 9 Block240 MB16 integration unavailable on this CPU");
        dp_b240_builder_free(&mb_builder);
        dp_b240_builder_free(&evp_builder);
        return 0;
    }
    assert(dp_b240_builder_get_gcm_backend(&mb_builder) ==
           DP_B240_GCM_VAES_MB16);
    assert(dp_b240_builder_set_gcm_backend(&mb_builder,
                                           DP_B240_GCM_VAES_MB16) == 0);
    assert(dp_b240_builder_get_gcm_backend(&mb_builder) ==
           DP_B240_GCM_VAES_MB16);
    assert(strcmp(dp_b240_gcm_backend_name(DP_B240_GCM_VAES_MB16),
                  "vaes-vpclmul-mb16") == 0);
    assert(dp_b240_builder_build_batch32(&mb_builder, sequences, timestamps,
                                         payloads, mb_out) == 0);
    for (size_t i = 0; i < 32; ++i)
        assert(memcmp(evp_packets[i], mb_packets[i], DP_PACKET_LEN) == 0);

    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    assert(dp_b240_receiver_set_gcm_backend(&receiver,
                                            DP_B240_GCM_OPENSSL_EVP) == 0);
    receive_and_check(&receiver, evp_packets, payload_storage);
    dp_b240_receiver_free(&receiver);

    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    assert(dp_b240_receiver_get_gcm_backend(&receiver) ==
           DP_B240_GCM_VAES_MB16);
    assert(dp_b240_receiver_set_gcm_backend(&receiver,
                                            DP_B240_GCM_VAES_MB16) == 0);
    receive_and_check(&receiver, mb_packets, payload_storage);
    dp_b240_receiver_free(&receiver);

    /* Construct one packet with a different AES key but the same HMAC keys.
     * The prefilter must accept it, MB16 GCM must reject exactly that lane,
     * and its sequence must remain available for the later correct packet. */
    wrong_key_config = config;
    wrong_key_config.encryption_key[0] ^= 0x80u;
    assert(dp_b240_builder_init(&wrong_builder, &wrong_key_config) == 0);
    assert(dp_b240_builder_build_packet(&wrong_builder, sequences[7], timestamps[7],
                                        payload_storage[7], mb_packets[7]) == 0);
    {
        const uint8_t *packets[32];
        uint8_t output_storage[32][DP_B240_PAYLOAD_LEN];
        uint8_t *outputs[32];
        dp_b240_receive_result_t results[32];
        uint8_t correct_lane[DP_PACKET_LEN];
        memcpy(correct_lane, evp_packets[7], DP_PACKET_LEN);
        for (size_t i = 0; i < 32; ++i) {
            packets[i] = mb_packets[i];
            outputs[i] = output_storage[i];
        }
        assert(dp_b240_receiver_init(&receiver, &config) == 0);
        assert(dp_b240_receiver_set_gcm_backend(&receiver,
                                                DP_B240_GCM_VAES_MB16) == 0);
        assert(dp_b240_receive_batch32_owned(&receiver, packets, outputs, results) == 31);
        assert(results[7].prefilter_outcome == DP_VERIFY_PREFILTER_VALID);
        assert(results[7].status == DP_B240_RECEIVE_GCM_FAILED);
        memcpy(mb_packets[7], correct_lane, DP_PACKET_LEN);
        assert(dp_b240_receive_packet_owned(&receiver, mb_packets[7], DP_PACKET_LEN,
                                            output_storage[7]).status ==
               DP_B240_RECEIVE_ACCEPTED);
        assert(memcmp(output_storage[7], payload_storage[7],
                      DP_B240_PAYLOAD_LEN) == 0);
        dp_b240_receiver_free(&receiver);
    }

    dp_b240_builder_free(&wrong_builder);
    dp_b240_builder_free(&mb_builder);
    dp_b240_builder_free(&evp_builder);
    puts("PASS: Round 9 Block240 EVP/MB16 byte identity and GCM lane isolation");
    return 0;
}
