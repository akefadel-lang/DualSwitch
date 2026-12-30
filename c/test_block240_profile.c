#include "dp_block240.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static const uint8_t EXPECTED_SHA256[32] = {
    0xd4,0x12,0xa1,0x60,0x2e,0xca,0x93,0x2c,
    0x15,0x14,0x8c,0x4e,0xa9,0x45,0x61,0xbb,
    0xda,0x91,0x51,0x6f,0x4c,0x12,0x4a,0x9f,
    0x5d,0xa2,0x09,0x4f,0x5c,0x68,0xdc,0xa0
};

static void init_config(dp_b240_session_config_t *config) {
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

static void init_payload(uint8_t payload[DP_B240_PAYLOAD_LEN]) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i) {
        payload[i] = (uint8_t)((i * 17u + 3u) & 0xffu);
    }
}

static int packet_sha256(const uint8_t packet[DP_PACKET_LEN], uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int out_len = 0;
    int ok = 0;
    if (!ctx) return -1;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) goto done;
    if (EVP_DigestUpdate(ctx, packet, DP_PACKET_LEN) != 1) goto done;
    if (EVP_DigestFinal_ex(ctx, out, &out_len) != 1 || out_len != 32) goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

int main(void) {
    const uint64_t sequence = 0x3132333435363738ULL;
    const uint64_t timestamp = 0x4142434445464748ULL;
    dp_b240_session_config_t config;
    dp_b240_session_config_t wrong_config;
    dp_b240_receiver_t receiver;
    dp_b240_receiver_t receiver2;
    dp_b240_receiver_t wrong_receiver;
    uint8_t payload[DP_B240_PAYLOAD_LEN];
    uint8_t output[DP_B240_PAYLOAD_LEN];
    uint8_t packet[DP_PACKET_LEN];
    uint8_t tampered[DP_PACKET_LEN];
    uint8_t digest[32];
    dp_b240_receive_result_t result;

    init_config(&config);
    init_payload(payload);

    if (dp_b240_build_packet(&config, sequence, timestamp, payload, packet) != 0) {
        fprintf(stderr, "FAIL: packet build\n");
        return 1;
    }
    if (packet_sha256(packet, digest) != 0 ||
        memcmp(digest, EXPECTED_SHA256, sizeof(digest)) != 0) {
        fprintf(stderr, "FAIL: deterministic vector hash\n");
        return 1;
    }
    if (dp_b240_build_packet(&config, 0, timestamp, payload, packet) == 0) {
        fprintf(stderr, "FAIL: sequence zero accepted\n");
        return 1;
    }

    if (dp_b240_receiver_init(&receiver, &config) != 0) return 1;
    if (dp_b240_build_packet(&config, sequence, timestamp, payload, packet) != 0) return 1;
    result = dp_b240_receive_packet(&receiver, packet, sizeof(packet), output);
    if (result.status != DP_B240_RECEIVE_ACCEPTED ||
        memcmp(output, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "FAIL: round trip: %s\n", result.reason);
        return 1;
    }
    result = dp_b240_receive_packet(&receiver, packet, sizeof(packet), output);
    if (result.status != DP_B240_RECEIVE_REPLAY) {
        fprintf(stderr, "FAIL: replay not rejected\n");
        return 1;
    }
    dp_b240_receiver_free(&receiver);

    if (dp_b240_receiver_init(&receiver2, &config) != 0) return 1;
    memcpy(tampered, packet, sizeof(tampered));
    tampered[18 + 31] ^= 0x01;
    result = dp_b240_receive_packet(&receiver2, tampered, sizeof(tampered), output);
    if (result.status != DP_B240_RECEIVE_PREFILTER_REJECTED) {
        fprintf(stderr, "FAIL: tamper was not rejected by prefilter\n");
        return 1;
    }
    result = dp_b240_receive_packet(&receiver2, packet, sizeof(packet), output);
    if (result.status != DP_B240_RECEIVE_ACCEPTED) {
        fprintf(stderr, "FAIL: tamper consumed authentic sequence\n");
        return 1;
    }
    dp_b240_receiver_free(&receiver2);

    wrong_config = config;
    wrong_config.receiver_id ^= 1;
    if (dp_b240_receiver_init(&wrong_receiver, &wrong_config) != 0) return 1;
    result = dp_b240_receive_packet(&wrong_receiver, packet, sizeof(packet), output);
    if (result.status != DP_B240_RECEIVE_GCM_FAILED) {
        fprintf(stderr, "FAIL: context mismatch was not GCM-rejected\n");
        return 1;
    }
    dp_b240_receiver_free(&wrong_receiver);

    puts("[block240] deterministic vector, round trip, replay, tamper and context binding: PASS");
    return 0;
}
