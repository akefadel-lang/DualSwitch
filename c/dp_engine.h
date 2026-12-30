
/* Core engine: AES-256-GCM build/verify path + PBKDF2 key derivation +
 * nonce replay tracking (C port of engine.py, minus the handshake
 * wiring which lives directly in dp_handshake.h/.c and dp_fast_verify.h/.c
 * -- combine them in application code as shown in demo.c). */
#ifndef DOUBLEPULSE_DP_ENGINE_H
#define DOUBLEPULSE_DP_ENGINE_H

#include "dp_nonce_set.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Derives a 32-byte AES-GCM key using PBKDF2-HMAC-SHA256, 480,000
 * iterations (NIST 2024 recommendation). salt must be 16 bytes.
 * Returns 0 on success. */
int dp_derive_encryption_key(const char *password, size_t password_len,
                              const uint8_t salt[16],
                              uint8_t out_key[32]);

typedef struct {
    dp_nonce_set_t used_nonces;
    uint16_t nonce_counter;
} dp_engine_t;

int dp_engine_init(dp_engine_t *e);
void dp_engine_free(dp_engine_t *e);

/* Generates a unique 64-bit nonce: upper 48 bits timestamp(ms), lower
 * 16 bits a per-engine counter. */
uint64_t dp_engine_challenge(dp_engine_t *e);

/* Encrypts `plaintext` with AES-256-GCM (12-byte nonce = 8-byte little-
 * endian challenge nonce, zero-padded) and builds the wire packet.
 * out_ciphertext must be at least plaintext_len + 16 bytes (GCM tag);
 * *out_ciphertext_len receives the actual length written.
 * out_pkt must be DP_PACKET_LEN bytes. Returns 0 on success. */
int dp_engine_build(uint64_t challenge_nonce,
                     const uint8_t *plaintext, size_t plaintext_len,
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t enc_key[32],
                     const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                     const uint8_t *hmac_key_b, size_t hmac_key_b_len,
                     uint8_t *out_ciphertext, size_t *out_ciphertext_len,
                     uint8_t *out_pkt);

typedef struct {
    int accepted;
    const char *reason;
} dp_verify_result_t;

/* Verifies AES-256-GCM decryption + replay protection. On success,
 * writes the decrypted plaintext into out_plaintext (must be at least
 * ciphertext_len bytes) and sets *out_plaintext_len. */
dp_verify_result_t dp_engine_verify(dp_engine_t *e,
                                     uint64_t challenge_nonce, uint64_t bundle_nonce,
                                     const uint8_t *ciphertext, size_t ciphertext_len,
                                     const uint8_t *aad, size_t aad_len,
                                     const uint8_t enc_key[32],
                                     uint8_t *out_plaintext, size_t *out_plaintext_len);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_ENGINE_H */

