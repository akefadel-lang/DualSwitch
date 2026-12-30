/* DualSwitch v6 standalone Block240 interop tool.
 * Usage: ./interop build|verify <file>
 */
#include "dp_block240.h"
#include "dp_handshake.h"
#include <openssl/crypto.h>

#include <stdio.h>
#include <string.h>

#define VECTOR_SEQUENCE 0x3132333435363738ULL
#define VECTOR_TIMESTAMP 0x4142434445464748ULL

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

/* Pipe-only test peer for run_4x4.py. Never transmit secret material. */
static int exchange(int sender, dp_b240_session_config_t *cfg,
                    const uint8_t expected[DP_B240_PAYLOAD_LEN]) {
    dp_handshake_initiator_t *h = dp_handshake_initiator_new();
    uint8_t pub[32], peer[32], packet[DP_PACKET_LEN];
    dp_handshake_keys_t keys;
    if (dp_handshake_public_bytes(h, pub) ||
        fwrite(pub, 1, sizeof(pub), stdout) != sizeof(pub) || fflush(stdout) ||
        fread(peer, 1, sizeof(peer), stdin) != sizeof(peer)) {
        dp_handshake_initiator_free(h);
        return 1;
    }
    if (dp_handshake_complete(h, peer, &keys)) return 1;
    memcpy(cfg->encryption_key, keys.enc_key, 32);
    memcpy(cfg->hmac_key_a, keys.hmac_key_a, 32);
    memcpy(cfg->hmac_key_b, keys.hmac_key_b, 32);
    OPENSSL_cleanse(&keys, sizeof(keys));
    if (sender) {
        const uint64_t seq[] = {4097, 1, 2, UINT64_C(1) << 63, UINT64_MAX};
        for (size_t i = 0; i < sizeof(seq)/sizeof(seq[0]); ++i) {
            if (dp_b240_build_packet(cfg, seq[i], i, expected, packet) ||
                fwrite(packet, 1, sizeof(packet), stdout) != sizeof(packet)) return 1;
        }
        /* Correct Pulse keys but a different GCM context. */
        cfg->receiver_id ^= 1u;
        if (dp_b240_build_packet(cfg, 3, 5, expected, packet) ||
            fwrite(packet, 1, sizeof(packet), stdout) != sizeof(packet)) return 1;
        return fflush(stdout) != 0;
    }
    dp_b240_receiver_t rx;
    if (dp_b240_receiver_init(&rx, cfg)) return 1;
    int rc = 1;
    for (;;) {
        const size_t n = fread(packet, 1, sizeof(packet), stdin);
        if (!n && feof(stdin) && !ferror(stdin)) { rc = 0; break; }
        if (n != sizeof(packet)) break;
        uint8_t out[DP_B240_PAYLOAD_LEN] = {0};
        const uint8_t zero[DP_B240_PAYLOAD_LEN] = {0};
        dp_b240_receive_result_t r = dp_b240_receive_packet(&rx, packet, n, out);
        if (memcmp(out, r.status == DP_B240_RECEIVE_ACCEPTED ? expected : zero, sizeof(out)) ||
            putchar((int)r.status) == EOF) break;
    }
    dp_b240_receiver_free(&rx);
    return rc || fflush(stdout);
}

int main(int argc, char **argv) {
    dp_b240_session_config_t config;
    uint8_t expected[DP_B240_PAYLOAD_LEN];
    init_config(&config);
    init_payload(expected);

    if (argc == 2 && (!strcmp(argv[1], "send") || !strcmp(argv[1], "receive")))
        return exchange(!strcmp(argv[1], "send"), &config, expected);
    if (argc != 3) {
        fprintf(stderr, "usage: %s build|verify <file>\n", argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "build") == 0) {
        uint8_t packet[DP_PACKET_LEN];
        FILE *file;
        if (dp_b240_build_packet(&config, VECTOR_SEQUENCE, VECTOR_TIMESTAMP,
                                 expected, packet) != 0) {
            fprintf(stderr, "[C] build failed\n");
            return 1;
        }
        file = fopen(argv[2], "wb");
        if (!file) { perror("fopen"); return 1; }
        if (fwrite(packet, 1, sizeof(packet), file) != sizeof(packet)) {
            fclose(file);
            fprintf(stderr, "[C] write failed\n");
            return 1;
        }
        fclose(file);
        printf("[C] built byte-identical Block240 packet (%d bytes) -> %s\n",
               DP_PACKET_LEN, argv[2]);
        return 0;
    }

    if (strcmp(argv[1], "verify") == 0) {
        uint8_t packet[DP_PACKET_LEN];
        uint8_t output[DP_B240_PAYLOAD_LEN];
        dp_b240_receiver_t receiver;
        dp_b240_receive_result_t result;
        FILE *file = fopen(argv[2], "rb");
        size_t n;
        if (!file) { perror("fopen"); return 1; }
        n = fread(packet, 1, sizeof(packet), file);
        const int trailing = fgetc(file) != EOF || ferror(file);
        fclose(file);
        if (n != sizeof(packet) || trailing) {
            fprintf(stderr, "[C] bad packet size: %zu\n", n);
            return 1;
        }
        if (dp_b240_receiver_init(&receiver, &config) != 0) {
            fprintf(stderr, "[C] receiver init failed\n");
            return 1;
        }
        result = dp_b240_receive_packet(&receiver, packet, sizeof(packet), output);
        dp_b240_receiver_free(&receiver);
        if (result.status != DP_B240_RECEIVE_ACCEPTED ||
            memcmp(output, expected, sizeof(expected)) != 0) {
            fprintf(stderr, "[C] verify failed: %s\n", result.reason);
            return 1;
        }
        puts("[C] MATCH: packet and 240-byte payload verified");
        return 0;
    }

    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
