/*
 * AVX2 8-way multi-buffer SHA-256: computes 8 independent single-block
 * SHA-256 compressions in parallel, one 32-bit lane per message, using
 * a transposed state layout (state[word][lane]).
 *
 * Restricted to single-block (<=55 byte) messages -- sufficient for
 * this project's fixed 30-byte HMAC message and 32-byte HMAC-digest
 * re-hash (see dp_hmac_multibuf.c), and it keeps the transpose/compress
 * logic simple enough to actually validate against the scalar reference
 * on this sandbox's AVX2-but-no-SHA-NI hardware, rather than adding
 * unverified multi-block/variable-length lane-masking logic on top.
 */
#ifndef DOUBLEPULSE_DP_SHA256_AVX2_H
#define DOUBLEPULSE_DP_SHA256_AVX2_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* state[i][lane] is SHA-256 state word i (A..H) for lane `lane`.
 * blocks[lane] must point to that lane's 64-byte block; all 8 pointers
 * must be valid (use a dummy zero block for unused lanes and discard
 * that lane's output). state is updated in place, one full round
 * schedule shared across all 8 lanes via SIMD. */
void dp_sha256_compress_avx2_8way(uint32_t state[8][8], const uint8_t *blocks[8]);

/* Convenience: hashes 8 independent single-block messages in parallel
 * from the standard SHA-256 IV. out[lane] receives that lane's 32-byte
 * digest.
 *
 * Returns 0 on success, -1 if any msg_lens[lane] > 55 (out is left
 * entirely untouched in that case, validated before any lane's padding
 * is written). An unchecked longer message would silently corrupt the
 * digest (56-63 bytes) or write past the 64-byte stack block buffer
 * (>= 64 bytes) -- callers MUST check the return value. */
int dp_sha256_8way(const uint8_t *msgs[8], const size_t msg_lens[8], uint8_t out[8][32]);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_SHA256_AVX2_H */
