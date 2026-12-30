/*
 * Equal-length multi-block multi-buffer SHA-256: hashes N independent
 * messages that all share the same length, in parallel, using the
 * existing AVX2 8-way / AVX-512 16-way single-block transposed
 * compressors as the per-block engine.
 *
 * Why this exists: dp_sha256_8way()/dp_sha256_16way() (dp_sha256_avx2.h /
 * dp_sha256_avx512.h) only vectorize a SINGLE 64-byte block, which is
 * exactly the Pulse A/B HMAC finish (46-byte message, one block) but
 * NOT the v6 commitment hash, whose input is
 * COMMIT_INPUT_LEN = 8+8+1+1+256 = 274 bytes -> 5 blocks after padding.
 * Before this file, dp_fast_verify_batch4()/dp_fast_verify_batch8()
 * computed that 5-block commitment hash with a plain scalar dp_sha256()
 * call, once per packet, regardless of batch width -- so widening the
 * HMAC lane count from 8 to 16 barely moved end-to-end throughput: the
 * unvectorized commitment hash dominated. This file closes that gap by
 * batching the commitment hash itself, block-by-block, across all
 * lanes: block 0 of every lane's message is compressed together (one
 * vector instruction sequence), then block 1 of every lane, etc.
 *
 * Restricted to equal msg_len across all lanes in one call -- exactly
 * what a batch of fixed-width Block240 packets needs (every commitment
 * input is the same 274 bytes), and it keeps the block/padding layout
 * identical for every lane, so there's no per-lane branching inside the
 * hot per-block loop (unlike a general variable-length multi-buffer
 * hasher, which needs lane-disable masking once shorter lanes finish --
 * deliberately not built here, same "keep it simple enough to actually
 * validate" tradeoff as the rest of this project's SIMD code).
 */
#ifndef DOUBLEPULSE_DP_SHA256_MULTIBLOCK_H
#define DOUBLEPULSE_DP_SHA256_MULTIBLOCK_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Generous bound on padded block count (16 blocks = 1024 raw bytes of
 * capacity). This project's own use (274-byte commitment input, 5
 * blocks) fits with wide headroom; the cap exists to keep the per-lane
 * stack buffer bounded and to reject unexpectedly huge msg_len instead
 * of silently growing stack usage. */
#define DP_SHA256_MULTIBLOCK_MAX_BLOCKS 16

/* Hashes 8 independent messages of the same msg_len in parallel.
 * out[lane] receives that lane's 32-byte digest.
 * Returns 0 on success, -1 if the padded message needs more than
 * DP_SHA256_MULTIBLOCK_MAX_BLOCKS blocks (out is left untouched). */
int dp_sha256_multiblock_avx2_8way(const uint8_t *const msgs[8], size_t msg_len,
                                    uint8_t out[8][32]);

/* Same as above, 16 lanes, using AVX-512 16-way when available
 * (dp_cpu_has_avx512(), dp_sha256_core.h) and falling back internally
 * to two AVX2 8-way passes otherwise -- always safe to call. */
int dp_sha256_multiblock_avx512_16way(const uint8_t *const msgs[16], size_t msg_len,
                                       uint8_t out[16][32]);

/* Block240-specialized equal-length commitment hash. The commitment input is
 * exactly 274 bytes: four complete SHA-256 blocks plus an 18-byte tail.
 * These entry points hash the first four blocks directly from the packet
 * buffers and allocate padding storage only for the final block, avoiding the
 * generic path's full-message copy. Wire/hash semantics are identical. */
int dp_sha256_block240_commitment_avx2_8way(const uint8_t *const msgs[8],
                                             uint8_t out[8][32]);
int dp_sha256_block240_commitment_avx512_16way(const uint8_t *const msgs[16],
                                                uint8_t out[16][32]);

/* Same Block240 commitment computation, but leaves the digest in the native
 * transposed SHA state layout instead of serializing 16 x 32 bytes.  This is
 * the preferred hand-off to the fixed Pulse HMAC fast path: the digest words
 * can be consumed directly by AVX-512 without a store + scalar reload +
 * re-transpose round trip.  The function is self-gating and remains safe on
 * non-AVX-512 hosts (the fallback converts the two AVX2 results back to state
 * words). */
int dp_sha256_block240_commitment_state_16way(const uint8_t *const msgs[16],
                                               uint32_t out_state[8][16]);
int dp_sha256_block240_commitment_state_16way_mode(
    const uint8_t *const msgs[16], uint32_t out_state[8][16],
    int use_avx512bw_transpose);

/* Packed fixed-wire variant. The caller supplies the first packet byte and a
 * constant stride between sixteen lanes. */
int dp_sha256_block240_commitment_state_16way_strided_mode(
    const uint8_t *base, size_t stride, uint32_t out_state[8][16],
    int use_avx512bw_transpose);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_SHA256_MULTIBLOCK_H */
