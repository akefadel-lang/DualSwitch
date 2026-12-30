#ifndef DOUBLEPULSE_DP_GCM_MB_H
#define DOUBLEPULSE_DP_GCM_MB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_GCM_MB_LANES 16u
#define DP_GCM_KEY_LEN 32u
#define DP_GCM_NONCE_LEN 12u
#define DP_GCM_TAG_LEN 16u
#define DP_GCM_MAX_AAD_LEN 64u
#define DP_GCM_MAX_TEXT_LEN 256u
#define DP_GCM_MAX_HASH_BLOCKS 21u

typedef enum {
    DP_GCM_BLOCK240_SERIAL4 = 0,
    DP_GCM_BLOCK240_PAIRWISE8 = 1,
} dp_gcm_block240_schedule_t;

/* Immutable AES-256-GCM key material. The round key representation is kept as
 * bytes so the public header remains independent of x86 intrinsic types. */
typedef struct {
    uint8_t round_keys[15][16];
    uint8_t h_reflected[16];
    /* H^1..H^21 in the internal reflected polynomial representation. */
    uint8_t h_powers_reflected[DP_GCM_MAX_HASH_BLOCKS][16];
    dp_gcm_block240_schedule_t block240_schedule;
    int initialized;
} dp_gcm_mb_key_t;

/* Runtime feature gate for the fixed-size VAES/VPCLMULQDQ implementation.
 * The backend is opt-in and requires the complete CPUID/OS feature set plus a
 * one-time exact-instruction child-process probe. Explicit opt-in never
 * overrides missing CPU/OS capability bits; unsupported hosts fail closed. */
int dp_gcm_mb16_set_opt_in(int enabled);
int dp_gcm_mb16_available(void);

/* Expand one AES-256 key and precompute H = AES_K(0) for GHASH. */
int dp_gcm_mb_key_init(dp_gcm_mb_key_t *ctx, const uint8_t key[DP_GCM_KEY_LEN]);
void dp_gcm_mb_key_clear(dp_gcm_mb_key_t *ctx);
int dp_gcm_mb_key_set_block240_schedule(
    dp_gcm_mb_key_t *ctx, dp_gcm_block240_schedule_t schedule);

/* 16 independent AES-256-GCM operations. All active lanes must have equal
 * aad_len/text_len and use 12-byte nonces plus 16-byte tags. Inactive lanes
 * are ignored. The return value is a success mask; encryption returns every
 * active bit on success, decryption returns only lanes whose tags verified.
 *
 * The implementation is deliberately bounded to the DualSwitch Block240
 * dimensions (AAD <= 64, text <= 256, both byte-granular) and fails closed for
 * unsupported sizes, null active-lane pointers, or overlapping input/output
 * ranges. Callers must provide distinct input and output storage per lane. */
uint16_t dp_gcm_mb16_encrypt(
    const dp_gcm_mb_key_t *ctx,
    uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    size_t aad_len,
    const uint8_t *const plaintexts[DP_GCM_MB_LANES],
    size_t text_len,
    uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    uint8_t *const tags[DP_GCM_MB_LANES]);

uint16_t dp_gcm_mb16_decrypt(
    const dp_gcm_mb_key_t *ctx,
    uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    size_t aad_len,
    const uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    size_t text_len,
    const uint8_t *const tags[DP_GCM_MB_LANES],
    uint8_t *const plaintexts[DP_GCM_MB_LANES]);

/* Block240-specialized fast path: fixed 56-byte AAD and 240-byte text.
 * It evaluates GHASH with precomputed H powers and one final reduction per
 * four-lane group, avoiding the generic path's block-by-block dependency. */
uint16_t dp_gcm_mb16_encrypt_block240(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const plaintexts[DP_GCM_MB_LANES],
    uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    uint8_t *const tags[DP_GCM_MB_LANES]);

uint16_t dp_gcm_mb16_decrypt_block240(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    const uint8_t *const tags[DP_GCM_MB_LANES],
    uint8_t *const plaintexts[DP_GCM_MB_LANES]);

/* Full-mask internal receive entrypoint after the caller has already resolved
 * the VAES backend and validated all lane pointers/non-overlap. It skips the
 * repeated feature-gate and 16-lane validation walk but performs the exact
 * same AES-GCM authentication and failed-lane cleansing. */
uint16_t dp_gcm_mb16_encrypt_block240_prevalidated(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const plaintexts[DP_GCM_MB_LANES],
    uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    uint8_t *const tags[DP_GCM_MB_LANES]);

uint16_t dp_gcm_mb16_decrypt_block240_prevalidated(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    const uint8_t *const tags[DP_GCM_MB_LANES],
    uint8_t *const plaintexts[DP_GCM_MB_LANES]);

/* Round 15 fixed-wire receive kernel. All 16 lanes are active and packets are
 * stored at one constant stride. The function reconstructs the 12-byte nonce
 * and exact 56-byte AAD directly from the Block240 wire header plus the
 * session templates, then reads ciphertext/tag and writes plaintext through
 * known offsets. This removes the per-batch nonce/AAD staging arrays and the
 * five 16-entry pointer arrays used by the generic MB16 wrapper.
 *
 * This is a trusted internal fast path: the caller must already have passed
 * the one-time VAES/VPCLMUL exact-instruction gate, guarantee non-overlapping
 * packet/output regions, and provide at least 16 complete packet/output
 * strides. It still authenticates every AES-GCM tag and clears failed lanes. */
uint16_t dp_gcm_mb16_decrypt_block240_packed_trusted(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t nonce_prefix[4],
    const uint8_t aad_template[56],
    const uint8_t *packet_base,
    size_t packet_stride,
    size_t ciphertext_offset,
    size_t tag_offset,
    uint8_t *plaintext_base,
    size_t plaintext_stride);

#ifdef __cplusplus
}
#endif

#endif
