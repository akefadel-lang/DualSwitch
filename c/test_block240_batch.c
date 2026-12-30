#include "dp_block240.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = 0x0102030405060708ULL;
    config->receiver_id = 0x1112131415161718ULL;
    config->session_id = 0x2122232425262728ULL;
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = 0xa1;
    config->nonce_prefix[1] = 0xb2;
    config->nonce_prefix[2] = 0xc3;
    config->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        config->encryption_key[i] = (uint8_t)i;
        config->hmac_key_a[i] = (uint8_t)(0x20 + i);
        config->hmac_key_b[i] = (uint8_t)(0x40 + i);
    }
}

static void make_payload(uint8_t payload[DP_B240_PAYLOAD_LEN], size_t lane) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 17u + 3u + lane * 11u) & 0xffu);
}

int main(void) {
    dp_b240_session_config_t config;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    uint64_t sequences[32], timestamps[32];
    uint8_t payload_storage[32][DP_B240_PAYLOAD_LEN];
    uint8_t packet_storage[32][DP_PACKET_LEN];
    uint8_t packet_evp_storage[32][DP_PACKET_LEN];
    uint8_t scalar_packet[DP_PACKET_LEN];
    uint8_t output_storage[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint8_t *packets_out[32];
    uint8_t *packets_evp_out[32];
    const uint8_t *packets_in[32];
    uint8_t *outputs[32];
    dp_b240_receive_result_t results[32];

    make_config(&config);
    assert(dp_b240_builder_init(&builder, &config) == 0);
    for (size_t i = 0; i < 32; ++i) {
        sequences[i] = 0x1000u + i;
        timestamps[i] = 0x2000u + i;
        make_payload(payload_storage[i], i);
        payloads[i] = payload_storage[i];
        packets_out[i] = packet_storage[i];
        packets_evp_out[i] = packet_evp_storage[i];
        packets_in[i] = packet_storage[i];
        outputs[i] = output_storage[i];
    }
    assert(dp_b240_builder_get_gcm_backend(&builder) ==
           (dp_gcm_mb16_available() ? DP_B240_GCM_VAES_MB16
                                    : DP_B240_GCM_OPENSSL_EVP));
    assert(dp_b240_builder_build_batch32(&builder, sequences, timestamps,
                                         payloads, packets_out) == 0);
    assert(dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_OPENSSL_EVP) == 0);
    assert(dp_b240_builder_get_gcm_backend(&builder) == DP_B240_GCM_OPENSSL_EVP);
    assert(dp_b240_builder_build_batch32(&builder, sequences, timestamps,
                                         payloads, packets_evp_out) == 0);
    for (size_t i = 0; i < 32; ++i)
        assert(memcmp(packet_storage[i], packet_evp_storage[i], DP_PACKET_LEN) == 0);
    if (dp_gcm_mb16_available()) {
        assert(dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) == 0);
        assert(dp_b240_builder_get_gcm_backend(&builder) == DP_B240_GCM_VAES_MB16);
    } else {
        assert(dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) == -1);
    }
    for (size_t i = 0; i < 32; ++i) {
        assert(dp_b240_builder_build_packet(&builder, sequences[i], timestamps[i],
                                            payload_storage[i], scalar_packet) == 0);
        assert(memcmp(scalar_packet, packet_storage[i], DP_PACKET_LEN) == 0);
    }

    /* Every runtime-selectable prefilter backend must preserve exact batch
     * acceptance and output bytes. */
    {
        const dp_b240_prefilter_backend_t backends[] = {
            DP_B240_PREFILTER_SCALAR,
            DP_B240_PREFILTER_SHA_NI,
            DP_B240_PREFILTER_BATCH16,
            DP_B240_PREFILTER_BATCH32,
            DP_B240_PREFILTER_AUTO,
        };
        for (size_t b = 0; b < sizeof(backends) / sizeof(backends[0]); ++b) {
            assert(dp_b240_receiver_init(&receiver, &config) == 0);
            assert(dp_b240_receiver_set_prefilter_backend(&receiver, backends[b]) == 0);
            assert(dp_b240_receiver_get_prefilter_backend(&receiver) != DP_B240_PREFILTER_AUTO);
            assert(dp_b240_prefilter_backend_name(backends[b]) != NULL);
            assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 32);
            for (size_t i = 0; i < 32; ++i) {
                assert(results[i].status == DP_B240_RECEIVE_ACCEPTED);
                assert(memcmp(output_storage[i], payload_storage[i], DP_B240_PAYLOAD_LEN) == 0);
            }
            dp_b240_receiver_free(&receiver);
        }
    }

    /* Force each GCM backend independently. AUTO must not be the only tested
     * route, because dispatch bugs can otherwise hide behind CPU detection. */
    {
        const dp_b240_gcm_backend_t backends[] = {
            DP_B240_GCM_OPENSSL_EVP, DP_B240_GCM_AUTO, DP_B240_GCM_VAES_MB16
        };
        for (size_t b = 0; b < sizeof(backends) / sizeof(backends[0]); ++b) {
            assert(dp_b240_receiver_init(&receiver, &config) == 0);
            if (backends[b] == DP_B240_GCM_VAES_MB16 && !dp_gcm_mb16_available()) {
                assert(dp_b240_receiver_set_gcm_backend(&receiver, backends[b]) == -1);
                dp_b240_receiver_free(&receiver);
                continue;
            }
            assert(dp_b240_receiver_set_gcm_backend(&receiver, backends[b]) == 0);
            assert(dp_b240_gcm_backend_name(
                       dp_b240_receiver_get_gcm_backend(&receiver)) != NULL);
            assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 32);
            for (size_t i = 0; i < 32; ++i) {
                assert(results[i].status == DP_B240_RECEIVE_ACCEPTED);
                assert(memcmp(output_storage[i], payload_storage[i], DP_B240_PAYLOAD_LEN) == 0);
            }
            dp_b240_receiver_free(&receiver);
        }
    }

    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 32);
    for (size_t i = 0; i < 32; ++i) {
        assert(results[i].status == DP_B240_RECEIVE_ACCEPTED);
        assert(memcmp(output_storage[i], payload_storage[i], DP_B240_PAYLOAD_LEN) == 0);
    }

    assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 0);
    for (size_t i = 0; i < 32; ++i)
        assert(results[i].status == DP_B240_RECEIVE_REPLAY);
    dp_b240_receiver_free(&receiver);

    /* A single tampered lane must not consume its sequence. */
    packet_storage[7][100] ^= 1u;
    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 31);
    assert(results[7].status == DP_B240_RECEIVE_PREFILTER_REJECTED);
    packet_storage[7][100] ^= 1u;
    {
        dp_b240_receive_result_t one = dp_b240_receive_packet(
            &receiver, packet_storage[7], DP_PACKET_LEN, output_storage[7]);
        assert(one.status == DP_B240_RECEIVE_ACCEPTED);
        assert(memcmp(output_storage[7], payload_storage[7], DP_B240_PAYLOAD_LEN) == 0);
    }
    dp_b240_receiver_free(&receiver);

    /* One lane can pass the HMAC prefilter yet fail AES-GCM independently.
     * Build that lane with a different encryption key but identical HMAC keys,
     * then prove its sequence was not consumed by the failed authentication. */
    {
        dp_b240_session_config_t wrong_key_config = config;
        dp_b240_builder_t wrong_key_builder;
        uint8_t wrong_key_packet[DP_PACKET_LEN];
        const uint8_t *saved = packets_in[11];
        wrong_key_config.encryption_key[0] ^= 0x80u;
        assert(dp_b240_builder_init(&wrong_key_builder, &wrong_key_config) == 0);
        assert(dp_b240_builder_build_packet(&wrong_key_builder, sequences[11],
                                            timestamps[11], payload_storage[11],
                                            wrong_key_packet) == 0);
        dp_b240_builder_free(&wrong_key_builder);
        packets_in[11] = wrong_key_packet;
        assert(dp_b240_receiver_init(&receiver, &config) == 0);
        if (dp_gcm_mb16_available())
            assert(dp_b240_receiver_set_gcm_backend(
                       &receiver, DP_B240_GCM_VAES_MB16) == 0);
        assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 31);
        assert(results[11].status == DP_B240_RECEIVE_GCM_FAILED);
        packets_in[11] = saved;
        assert(dp_b240_receive_packet_owned(&receiver, packet_storage[11],
                                             DP_PACKET_LEN, output_storage[11]).status ==
               DP_B240_RECEIVE_ACCEPTED);
        dp_b240_receiver_free(&receiver);
    }

    /* Null packet/output lanes must fail closed without entering SIMD with a
     * null pointer or consuming any sequence. */
    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    {
        const uint8_t *saved_packet = packets_in[5];
        uint8_t *saved_output = outputs[6];
        packets_in[5] = NULL;
        outputs[6] = NULL;
        assert(dp_b240_receive_batch32_owned(&receiver, packets_in, outputs, results) == 30);
        assert(results[5].status == DP_B240_RECEIVE_BAD_LENGTH);
        assert(results[6].status == DP_B240_RECEIVE_BAD_LENGTH);
        packets_in[5] = saved_packet;
        outputs[6] = saved_output;
    }
    dp_b240_receiver_free(&receiver);

    assert(dp_b240_receiver_init(&receiver, &config) == 0);
    {
        dp_b240_receive_result_t owned = dp_b240_receive_packet_owned(
            &receiver, packet_storage[0], DP_PACKET_LEN, output_storage[0]);
        assert(owned.status == DP_B240_RECEIVE_ACCEPTED);
        assert(dp_b240_receive_packet_owned(
            &receiver, packet_storage[0], DP_PACKET_LEN, output_storage[0]).status ==
            DP_B240_RECEIVE_REPLAY);
    }
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    puts("block240 batch32 differential/correctness: PASS");
    return 0;
}
