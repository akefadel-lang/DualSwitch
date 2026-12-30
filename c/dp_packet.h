/*
 * DualSwitch v6 wire-format packet builder/parser.
 *
 * Layout remains byte-for-byte fixed at 338 bytes:
 *   nonce(8 LE) + timestamp(8 LE) + version(1) + algo_suite(1)
 *   + ciphertext_field(256) + hmac_a(32) + hmac_b(32)
 *
 * v6 security change:
 *   commitment = SHA256(nonce || timestamp || version || algo_suite || ciphertext_field)
 *   pulse A    = HMAC-SHA256(key_a, "pulseA" || commitment || uint64_le(0))
 *   pulse B    = HMAC-SHA256(key_b, "pulseB" || commitment || uint64_le(1))
 *
 * The HMAC message is exactly 46 bytes, retaining compatibility with the
 * existing single-block / AVX2 multi-buffer padding guard (<= 55 bytes).
 */
#ifndef DOUBLEPULSE_DP_PACKET_H
#define DOUBLEPULSE_DP_PACKET_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_DOMAIN_A "pulseA"
#define DP_DOMAIN_A_LEN 6
#define DP_DOMAIN_B "pulseB"
#define DP_DOMAIN_B_LEN 6

#define DP_VERSION 2
#define DP_ALGO_SUITE 2

#define DP_COMMITMENT_LEN 32
#define DP_PULSE_MESSAGE_LEN (6 + DP_COMMITMENT_LEN + 8) /* 46 */
#define DP_CIPHERTEXT_FIELD_LEN 256
#define DP_PACKET_LEN (8 + 8 + 1 + 1 + DP_CIPHERTEXT_FIELD_LEN + 32 + 32) /* 338 */

typedef struct {
    uint64_t nonce;
    uint64_t timestamp;
    uint8_t  version;
    uint8_t  algo_suite;
    uint8_t  ciphertext[DP_CIPHERTEXT_FIELD_LEN];
    uint8_t  hmac_a[32];
    uint8_t  hmac_b[32];
} dp_packet_t;

/* Computes the v6 packet commitment from already-normalized fields. */
int dp_packet_commitment_fields(uint64_t nonce,
                                uint64_t timestamp,
                                uint8_t version,
                                uint8_t algo_suite,
                                const uint8_t ciphertext_field[DP_CIPHERTEXT_FIELD_LEN],
                                uint8_t out_commitment[DP_COMMITMENT_LEN]);

/* Computes the commitment directly from a raw DP_PACKET_LEN-byte packet. */
int dp_packet_commitment_wire(const uint8_t *packet_bytes,
                              size_t packet_len,
                              uint8_t out_commitment[DP_COMMITMENT_LEN]);

/* Builds domain || commitment || uint64_le(pulse_id). */
size_t dp_build_pulse_message(uint8_t out[DP_PULSE_MESSAGE_LEN],
                              const char *domain,
                              size_t domain_len,
                              const uint8_t commitment[DP_COMMITMENT_LEN],
                              uint64_t pulse_id);

/* Explicit-timestamp builder for deterministic vectors and profiles that bind
 * packet metadata into AES-GCM AAD before serialization. */
int dp_build_packet_at(uint64_t nonce,
                       uint64_t timestamp,
                       const uint8_t *ciphertext,
                       size_t ciphertext_len,
                       const uint8_t *hmac_key_a,
                       size_t hmac_key_a_len,
                       const uint8_t *hmac_key_b,
                       size_t hmac_key_b_len,
                       uint8_t version,
                       uint8_t algo_suite,
                       uint8_t *out_pkt /* DP_PACKET_LEN */);

/* Timestamp-now convenience wrapper. */
int dp_build_packet(uint64_t nonce,
                    const uint8_t *ciphertext,
                    size_t ciphertext_len,
                    const uint8_t *hmac_key_a,
                    size_t hmac_key_a_len,
                    const uint8_t *hmac_key_b,
                    size_t hmac_key_b_len,
                    uint8_t version,
                    uint8_t algo_suite,
                    uint8_t *out_pkt /* DP_PACKET_LEN */);

int dp_build_packet_default(uint64_t nonce,
                            const uint8_t *ciphertext,
                            size_t ciphertext_len,
                            const uint8_t *hmac_key_a,
                            size_t hmac_key_a_len,
                            const uint8_t *hmac_key_b,
                            size_t hmac_key_b_len,
                            uint8_t *out_pkt /* DP_PACKET_LEN */);

int dp_unpack_packet(const uint8_t *bytes, size_t len, dp_packet_t *out);

#ifdef __cplusplus
}
#endif

#endif
