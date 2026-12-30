/*
 * HMAC-SHA256 with per-key precomputation, batched 8-way across the
 * AVX2 multi-buffer SHA-256 compressor.
 *
 * HMAC(K,m) = H((K'^opad) || H((K'^ipad) || m)). The first block of
 * both the inner and outer hash depends only on the key, never the
 * per-message data, so it's computed once per key (dp_hmac_key_init)
 * and reused -- the same trick OpenSSL's HMAC_CTX_copy() path uses,
 * done here explicitly so the remaining per-message work (one inner
 * block + one outer block) can be vectorized 8-wide.
 *
 * Restricted to messages <= DP_HMAC_MAX_MSG_LEN bytes so both the
 * inner-hash-of-message step and the outer-hash-of-digest step each
 * fit in a single additional 64-byte block (msg + 0x80 + length <= 64,
 * and separately digest(32) + 0x80 + length <= 64) -- true for this
 * v6 fixed 46-byte "domain+commitment+pulse_id" HMAC message.
 */
#ifndef DOUBLEPULSE_DP_HMAC_MULTIBUF_H
#define DOUBLEPULSE_DP_HMAC_MULTIBUF_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_HMAC_MAX_MSG_LEN 55

typedef struct {
    uint32_t inner_state[8]; /* SHA-256 state after absorbing (key^ipad) block */
    uint32_t outer_state[8]; /* SHA-256 state after absorbing (key^opad) block */
} dp_hmac_key_t;

/* One-time per-key setup. key may be any length per HMAC/RFC 2104 (keys
 * longer than 64 bytes are hashed down to 32 first). */
void dp_hmac_key_init(dp_hmac_key_t *hk, const uint8_t *key, size_t key_len);

/* Batched HMAC-SHA256 for 8 independent (key, message) pairs, using two
 * vectorized AVX2 8-way single-block compressions total (one for all 8
 * lanes' inner-hash finish, one for all 8 lanes' outer-hash finish) --
 * equivalent work to 16 scalar single-block compressions. out[lane]
 * receives that lane's 32-byte HMAC.
 *
 * Returns 0 on success, -1 if any msg_lens[lane] > DP_HMAC_MAX_MSG_LEN.
 * All 8 lanes are validated before any padding/compression happens, so
 * on -1, out[] is left entirely untouched (no partial results). Callers
 * MUST check the return value -- padding this single-block path assumes
 * msg+0x80+length fits in one 64-byte block, and an unchecked over-long
 * message silently corrupts the digest (length <= 63) or writes past
 * the 64-byte stack block buffer (length >= 64). */
int dp_hmac_sha256_8way(const dp_hmac_key_t *const keys[8],
                         const uint8_t *const msgs[8], const size_t msg_lens[8],
                         uint8_t out[8][32]);

/* Batched HMAC-SHA256 for 16 independent (key, message) pairs. Same two-
 * compression-per-lane shape as dp_hmac_sha256_8way(), just twice the
 * lane count, using AVX-512F 16-way SHA-256 (dp_sha256_avx512.h).
 *
 * Self-gating: checks dp_cpu_has_avx512() internally and, if the host
 * doesn't have it, falls back to two dp_hmac_sha256_8way() calls (lanes
 * 0-7, then 8-15) so this function is always safe to call regardless of
 * hardware -- unlike the raw dp_sha256_compress_avx512_16way() entry
 * point in dp_sha256_avx512.h, which the caller must gate itself.
 *
 * Returns 0 on success, -1 if any msg_lens[lane] > DP_HMAC_MAX_MSG_LEN,
 * with the same all-or-nothing out[] guarantee as the 8-way function. */
int dp_hmac_sha256_16way(const dp_hmac_key_t *const keys[16],
                          const uint8_t *const msgs[16], const size_t msg_lens[16],
                          uint8_t out[16][32]);

/* Single-message scalar HMAC-SHA256, same precomputed-key structure and
 * same "2 compressions beyond the precomputed key state" shape as the
 * 8-way function above, just one lane instead of eight. Used as the
 * apples-to-apples sequential baseline when benchmarking/testing the
 * AVX2 batched path against non-vectorized code that isn't OpenSSL.
 *
 * Returns 0 on success, -1 if msg_len > DP_HMAC_MAX_MSG_LEN (out is left
 * untouched in that case). See dp_hmac_sha256_8way()'s comment above for
 * why this check is mandatory, not just a documented precondition. */
int dp_hmac_sha256_scalar(const dp_hmac_key_t *hk, const uint8_t *msg, size_t msg_len,
                           uint8_t out[32]);

/* Single-message HMAC-SHA256 using dp_sha256_compress_shani() for the
 * two per-message compressions (inner-hash finish, outer-hash finish),
 * instead of dp_sha256_compress_scalar(). Same precomputed dp_hmac_key_t
 * as every other backend here -- dp_hmac_key_init()'s ipad/opad state is
 * backend-agnostic, since a scalar and a SHA-NI compression of the same
 * block produce bit-identical state (validated in test_sha256_core.c).
 *
 * ONLY call this if dp_cpu_has_sha_ni() (dp_sha256_core.h) returned
 * true -- same contract as dp_sha256_compress_shani() itself, this
 * function does not check CPU support on its own.
 *
 * Returns 0 on success, -1 if msg_len > DP_HMAC_MAX_MSG_LEN (out is left
 * untouched in that case), same guarantee as dp_hmac_sha256_scalar(). */
int dp_hmac_sha256_shani(const dp_hmac_key_t *hk, const uint8_t *msg, size_t msg_len,
                          uint8_t out[32]);

/* Block240 Pulse A/B fast path. Each Pulse message has the fixed 46-byte
 * layout domain(6)||commitment(32)||pulse_id_le(8), and every lane uses the
 * same A key or B key. The function constructs the already-padded inner
 * blocks directly from commitments, eliminating the intermediate 46-byte
 * message arrays and the second copy performed by the generic HMAC API. */
int dp_hmac_block240_pulse_pair_16way(const dp_hmac_key_t *key_a,
                                      const dp_hmac_key_t *key_b,
                                      const uint8_t commitments[16][32],
                                      uint8_t out_a[16][32],
                                      uint8_t out_b[16][32]);

/* AVX-512-only state-to-state variant used by the hottest batch16 path.
 * Commitment and HMAC outputs remain in state[word][lane] form.  No security
 * decision is cached and no protocol bytes are changed.  The caller must gate
 * this raw entry point with dp_cpu_has_avx512(). */
int dp_hmac_block240_pulse_pair_state_avx512_16way(
        const dp_hmac_key_t *key_a,
        const dp_hmac_key_t *key_b,
        const uint32_t commitment_state[8][16],
        uint32_t out_a_state[8][16],
        uint32_t out_b_state[8][16]);

/* Worker/verifier variant after AVX-512 capability has already been resolved
 * once. Pointer validation is retained; the repeated CPU feature query is not. */
int dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
        const dp_hmac_key_t *key_a,
        const dp_hmac_key_t *key_b,
        const uint32_t commitment_state[8][16],
        uint32_t out_a_state[8][16],
        uint32_t out_b_state[8][16]);

/* Round 10 direct state-to-wire store. The eight Pulse A state columns and
 * eight Pulse B state columns are transposed together into sixteen contiguous
 * 64-byte packet rows, byte-swapped once, and written directly to sig_offset.
 * This removes the intermediate sig_a[16][32]/sig_b[16][32] arrays and the
 * following per-lane memcpy operations. Call only after AVX-512BW gating. */
int dp_hmac_block240_store_pair_states_avx512_16way(
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        uint8_t *const packets[16],
        size_t sig_offset);

/* Internal builder entrypoint after the Round 11 AVX-512BW exact-probe has
 * already been captured in an immutable context. Pointer checks remain, but
 * the global opt-in/probe gate is not re-read on every batch. */
int dp_hmac_block240_store_pair_states_avx512_16way_prevalidated(
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        uint8_t *const packets[16],
        size_t sig_offset);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_HMAC_MULTIBUF_H */
