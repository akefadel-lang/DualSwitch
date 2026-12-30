
/* End-to-end demo: handshake -> build packet -> fast verify -> AES-GCM verify.
 * Build with `make` then run `./demo`. */
#include <stdio.h>
#include <string.h>

#include "dp_packet.h"
#include "dp_crypto.h"
#include "dp_fast_verify.h"
#include "dp_handshake.h"
#include "dp_engine.h"

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < (len < 8 ? len : 8); i++) printf("%02x", buf[i]);
    printf("...\n");
}

int main(void) {
    printf("=== DualSwitch C demo ===\n");

    dp_handshake_keys_t client_keys, server_keys;
    if (dp_perform_handshake(&client_keys, &server_keys) != 0) {
        fprintf(stderr, "handshake failed\n");
        return 1;
    }
    if (memcmp(client_keys.enc_key, server_keys.enc_key, 32) != 0) {
        fprintf(stderr, "enc_key mismatch\n");
        return 1;
    }
    printf("Handshake OK, derived keys match.\n");
    print_hex("enc_key", client_keys.enc_key, 32);

    dp_engine_t client, server;
    dp_engine_init(&client);
    dp_engine_init(&server);

    dp_fast_verifier_t *server_fast = dp_fast_verifier_new(
        server_keys.hmac_key_a, 32, server_keys.hmac_key_b, 32);
    if (!server_fast) { fprintf(stderr, "fast verifier init failed\n"); return 1; }

    uint64_t nonce = dp_engine_challenge(&client);

    const char *password = "CorrectHorseBatteryStaple";
    const char *aad = "adel";

    uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
    size_t ciphertext_len = 0;
    uint8_t pkt[DP_PACKET_LEN];

    if (dp_engine_build(nonce, (const uint8_t *)password, strlen(password),
                         (const uint8_t *)aad, strlen(aad),
                         client_keys.enc_key,
                         client_keys.hmac_key_a, 32, client_keys.hmac_key_b, 32,
                         ciphertext, &ciphertext_len, pkt) != 0) {
        fprintf(stderr, "build failed\n");
        return 1;
    }
    printf("Built packet: %d bytes\n", DP_PACKET_LEN);

    uint64_t out_nonce = 0;
    dp_verify_outcome_t outcome = dp_fast_verify_packet(server_fast, pkt, DP_PACKET_LEN, &out_nonce);
    printf("Fast verify: outcome=%d nonce=%#llx\n", (int)outcome, (unsigned long long)out_nonce);

    uint8_t plaintext[DP_CIPHERTEXT_FIELD_LEN];
    size_t plaintext_len = 0;
    dp_verify_result_t result = dp_engine_verify(&client, nonce, nonce,
                                                  ciphertext, ciphertext_len,
                                                  (const uint8_t *)aad, strlen(aad),
                                                  client_keys.enc_key,
                                                  plaintext, &plaintext_len);
    printf("AES-GCM verify: accepted=%d reason=%s\n", result.accepted, result.reason);
    if (result.accepted) {
        printf("Decrypted plaintext: %.*s\n", (int)plaintext_len, plaintext);
    }

    dp_verify_result_t replay = dp_engine_verify(&client, nonce, nonce,
                                                  ciphertext, ciphertext_len,
                                                  (const uint8_t *)aad, strlen(aad),
                                                  client_keys.enc_key,
                                                  plaintext, &plaintext_len);
    printf("Replay check: accepted=%d reason=%s\n", replay.accepted, replay.reason);

    dp_fast_verifier_free(server_fast);
    dp_engine_free(&client);
    dp_engine_free(&server);
    return 0;
}

