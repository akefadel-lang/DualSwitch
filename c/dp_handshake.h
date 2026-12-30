
/* X25519-based handshake (C port of handshake.py), using OpenSSL's
 * EVP_PKEY X25519 and HKDF implementations. */
#ifndef DOUBLEPULSE_DP_HANDSHAKE_H
#define DOUBLEPULSE_DP_HANDSHAKE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_X25519_PUBLIC_LEN 32

typedef struct {
    uint8_t enc_key[32];
    uint8_t hmac_key_a[32];
    uint8_t hmac_key_b[32];
} dp_handshake_keys_t;

/* Opaque handle wrapping an EVP_PKEY* ephemeral X25519 keypair. */
typedef struct dp_handshake_initiator dp_handshake_initiator_t;

/* Generates a fresh ephemeral X25519 keypair. Returns NULL on failure. */
dp_handshake_initiator_t *dp_handshake_initiator_new(void);

/* Cancel an unfinished exchange. Never use a handle after complete or free. */
void dp_handshake_initiator_free(dp_handshake_initiator_t *h);

/* Writes this side's 32-byte public key into out_public. Returns 0 on
 * success, -1 on failure. */
int dp_handshake_public_bytes(const dp_handshake_initiator_t *h, uint8_t out_public[DP_X25519_PUBLIC_LEN]);

/* Completes the handshake given the peer's public key bytes, deriving
 * enc_key/hmac_key_a/hmac_key_b via HKDF-SHA256. Frees `h` regardless of
 * outcome (single-use, like the ephemeral secret it wraps). Returns 0 on
 * success, -1 on failure (including an all-zero / low-order shared
 * secret). */
int dp_handshake_complete(dp_handshake_initiator_t *h,
                           const uint8_t peer_public[DP_X25519_PUBLIC_LEN],
                           dp_handshake_keys_t *out_keys);

/* Simulates both sides of a handshake locally (tests/benchmarks only).
 * Returns 0 on success. */
int dp_perform_handshake(dp_handshake_keys_t *out_client, dp_handshake_keys_t *out_server);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_HANDSHAKE_H */

