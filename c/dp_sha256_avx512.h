/*
 * AVX-512F 16-way multi-buffer SHA-256: computes 16 independent
 * single-block SHA-256 compressions in parallel, one 32-bit lane per
 * message, using a transposed state layout (state[word][lane]).
 *
 * Same restriction and same rationale as dp_sha256_avx2.h: single-block
 * (<=55 byte) messages only, which is exactly this project's fixed
 * 46-byte Pulse message and 32-byte inner-digest re-hash. Structurally
 * this file is dp_sha256_avx2.c widened from __m256i/8 lanes to
 * __m512i/16 lanes -- same transpose, same per-round SIMD schedule,
 * just twice the lane count. Every instruction used here (shift/or/xor/
 * and/andnot/add on __m512i) is baseline AVX512F; no VBMI, VAES, or
 * other AVX-512 extension is required.
 *
 * Call dp_cpu_has_avx512() (dp_sha256_core.h) before calling
 * dp_sha256_compress_avx512_16way()/dp_sha256_16way() directly.
 * dp_hmac_sha256_16way() (dp_hmac_multibuf.h) and
 * dp_fast_verify_batch8() (dp_fast_verify_batch.h) do that check
 * internally and fall back automatically, so those two entry points
 * are safe to call unconditionally on any host.
 */
#ifndef DOUBLEPULSE_DP_SHA256_AVX512_H
#define DOUBLEPULSE_DP_SHA256_AVX512_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* state[i][lane] is SHA-256 state word i (A..H) for lane `lane`.
 * blocks[lane] must point to that lane's 64-byte block; all 16
 * pointers must be valid (use a dummy zero block for unused lanes and
 * discard that lane's output). state is updated in place, one full
 * round schedule shared across all 16 lanes via SIMD. */
void dp_sha256_compress_avx512_16way(uint32_t state[8][16], const uint8_t *blocks[16]);

/* Same compression with an already resolved AVX-512BW transpose decision.
 * Worker/verifier hot paths use this after the one-time exact-instruction
 * probe so no atomic gate is re-read for every SHA block. */
void dp_sha256_compress_avx512_16way_mode(
    uint32_t state[8][16], const uint8_t *blocks[16],
    int use_avx512bw_transpose);

/* Fixed-stride equivalent that derives each lane address from base+stride and
 * therefore avoids constructing a temporary pointer array for every SHA
 * block. */
void dp_sha256_compress_avx512_16way_strided_mode(
    uint32_t state[8][16], const uint8_t *base, size_t stride,
    size_t block_offset, int use_avx512bw_transpose);

/* Specialized fifth/final block for the fixed 274-byte Block240 commitment.
 * Reads only packet bytes 256..273 and creates SHA padding directly in SIMD
 * words, avoiding sixteen 64-byte tail buffers. */
void dp_sha256_compress_avx512_block240_tail_16way(
        uint32_t state[8][16], const uint8_t *const msgs[16]);

void dp_sha256_compress_avx512_block240_tail_16way_strided(
    uint32_t state[8][16], const uint8_t *base, size_t stride);


/* Fixed-layout HMAC helpers used by the Block240 prefilter. Call only after
 * dp_cpu_has_avx512() succeeds. They preserve the exact SHA-256/HMAC bytes
 * while avoiding block-buffer copies and a serialize-then-retranspose round
 * trip for the outer HMAC digest. */
void dp_sha256_compress_avx512_pulse_inner_16way(
        uint32_t state[8][16], const uint8_t commitments[16][32],
        uint8_t domain_suffix, uint64_t pulse_id);

/* Variant for the Block240 fast path where the commitment digest is already
 * available as transposed SHA words.  This avoids serializing the commitment
 * to bytes and immediately parsing/transposing it again for the Pulse HMAC.
 * Call only after dp_cpu_has_avx512() succeeds. */
void dp_sha256_compress_avx512_pulse_inner_state_16way(
        uint32_t state[8][16], const uint32_t commitment_state[8][16],
        uint8_t domain_suffix, uint64_t pulse_id);
void dp_sha256_compress_avx512_hmac_outer_16way(
        uint32_t outer_state[8][16], const uint32_t inner_digest_state[8][16]);


/* Convenience: hashes 16 independent single-block messages in parallel
 * from the standard SHA-256 IV. out[lane] receives that lane's 32-byte
 * digest.
 *
 * Returns 0 on success, -1 if any msg_lens[lane] > 55 (out is left
 * entirely untouched in that case, validated before any lane's padding
 * is written), matching dp_sha256_8way()'s contract. */
int dp_sha256_16way(const uint8_t *msgs[16], const size_t msg_lens[16], uint8_t out[16][32]);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_SHA256_AVX512_H */
