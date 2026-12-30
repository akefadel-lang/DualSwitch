/* DualSwitch v6 commitment-HMAC prefilter: 4-packet (AVX2 8-lane),
 * 8-packet (16-lane, AVX-512-or-AVX2-fallback), and 16-packet (32-lane,
 * AVX-512-native commitment hashing) batch verifiers. */
#ifndef DOUBLEPULSE_DP_FAST_VERIFY_BATCH_H
#define DOUBLEPULSE_DP_FAST_VERIFY_BATCH_H

#include "dp_packet.h"
#include "dp_nonce_set.h"
#include "dp_hmac_multibuf.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DP_BVERIFY_PREFILTER_VALID = 0,
    DP_BVERIFY_REPLAY,
    DP_BVERIFY_HMAC_A_FAILED,
    DP_BVERIFY_HMAC_B_FAILED,
    DP_BVERIFY_BAD_LENGTH,
    DP_BVERIFY_UNSUPPORTED_VERSION,
    DP_BVERIFY_UNSUPPORTED_SUITE,
} dp_batch_verify_outcome_t;

typedef struct {
    dp_hmac_key_t key_a;
    dp_hmac_key_t key_b;
    dp_nonce_set_t committed_nonces;
    int avx512_ready;
    int avx512bw_transpose_ready;
} dp_fast_verifier_batch_t;

int dp_fast_verifier_batch_init(dp_fast_verifier_batch_t *bv,
                                 const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                 const uint8_t *hmac_key_b, size_t hmac_key_b_len);
void dp_fast_verifier_batch_free(dp_fast_verifier_batch_t *bv);

/* Commitment-HMAC prefilter only. Does not consume nonce state. */
void dp_fast_verify_batch4(dp_fast_verifier_batch_t *bv,
                            const uint8_t *const pkt_bytes[4], size_t pkt_len,
                            dp_batch_verify_outcome_t out[4], uint64_t out_nonce[4]);

/* Eight-packet prefilter (16 HMAC lanes: 8 packets x Pulse A/B), built
 * on dp_hmac_sha256_16way(). Same commitment/Pulse semantics and same
 * per-lane outcome codes as dp_fast_verify_batch4() -- this is purely a
 * wider batch, not a wire-format or verification-logic change, so it
 * doesn't affect the 4x4 golden-packet contract. Safe to call
 * unconditionally on any host: dp_hmac_sha256_16way() self-gates on
 * dp_cpu_has_avx512() and falls back to AVX2 8-way internally. */
void dp_fast_verify_batch8(dp_fast_verifier_batch_t *bv,
                            const uint8_t *const pkt_bytes[8], size_t pkt_len,
                            dp_batch_verify_outcome_t out[8], uint64_t out_nonce[8]);

/* Sixteen-packet prefilter. The commitment hash -- the dominant cost
 * per packet (5 SHA-256 blocks vs the Pulse HMAC finish's 1) -- is
 * computed with a single dp_sha256_multiblock_avx512_16way() call
 * using all 16 lanes natively, instead of the 8-lane AVX2 call
 * dp_fast_verify_batch4()/dp_fast_verify_batch8() use (which, on an
 * AVX-512 host, leaves half of a 16-way call's throughput unused if
 * only 8 packets are on hand). The 32 Pulse HMAC lanes (16 packets x
 * A/B) are covered by two dp_hmac_sha256_16way() calls. Same outcome
 * codes and wire semantics as the narrower batch functions; safe to
 * call unconditionally on any host (falls back internally, same as
 * dp_fast_verify_batch8()). Callers processing packets in groups of
 * 16 should prefer this over two dp_fast_verify_batch8() calls on an
 * AVX-512 host. */
void dp_fast_verify_batch16(dp_fast_verifier_batch_t *bv,
                             const uint8_t *const pkt_bytes[16], size_t pkt_len,
                             dp_batch_verify_outcome_t out[16], uint64_t out_nonce[16]);

/* Throughput-oriented result form for a structurally valid batch.  Bit N is
 * set only when packet N passes both Pulse HMACs.  The function performs the
 * same checks as dp_fast_verify_batch16(), does not commit replay state, and
 * writes the packet nonces for the later post-authentication commit.  Mixed or
 * malformed lanes are handled with the exact legacy outcome semantics and
 * simply have a clear result bit. */
uint16_t dp_fast_verify_batch16_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *const pkt_bytes[16],
                                     size_t pkt_len,
                                     uint64_t out_nonce[16]);

/* Two consecutive batch16 groups.  This is a software-pipelined integration
 * width, not a 32-lane cryptographic primitive: it prefetches the second group
 * and preserves the exact per-packet algorithm and wire contract. */
void dp_fast_verify_batch32(dp_fast_verifier_batch_t *bv,
                            const uint8_t *const pkt_bytes[32], size_t pkt_len,
                            dp_batch_verify_outcome_t out[32], uint64_t out_nonce[32]);
uint32_t dp_fast_verify_batch32_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *const pkt_bytes[32],
                                     size_t pkt_len,
                                     uint64_t out_nonce[32]);

/* Fixed-stride packed variants for worker-local ingress buffers. These retain
 * the exact header/HMAC/nonce semantics while avoiding temporary packet
 * pointer arrays in the dominant complete-batch path. */
uint16_t dp_fast_verify_packed16_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *packet_base,
                                     size_t packet_stride,
                                     size_t pkt_len,
                                     uint64_t out_nonce[16]);

uint32_t dp_fast_verify_packed32_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *packet_base,
                                     size_t packet_stride,
                                     size_t pkt_len,
                                     uint64_t out_nonce[32]);

/* Single-packet prefilter using the SHA-NI backend (dp_sha256_shani(),
 * dp_hmac_sha256_shani()) instead of a SIMD batch -- for callers that
 * process one packet at a time rather than accumulating a batch of
 * 4/8/16 (e.g. a straggler packet left over after a batch, or a
 * latency-sensitive path that can't wait to fill a wider batch). Same
 * commitment/Pulse formula, outcome codes and "does not consume nonce
 * state" contract as dp_fast_verify_batch4/8/16(); not a wire-format or
 * verification-logic change.
 *
 * Self-gating: checks dp_cpu_has_sha_ni() internally and, if the host
 * doesn't have it, falls back to the scalar single-message path
 * (dp_sha256(), dp_hmac_sha256_scalar()) so this function is always
 * safe to call regardless of hardware -- unlike the raw SHA-NI entry
 * points in dp_sha256_shani.h, which the caller must gate itself. */
/* Explicit portable scalar single-packet prefilter. Unlike the SHA-NI
 * entry point this never consults CPU capabilities and is therefore also the
 * truthful backend for runtime fallback reporting. */
void dp_fast_verify_single_scalar(dp_fast_verifier_batch_t *bv,
                                   const uint8_t *pkt_bytes, size_t pkt_len,
                                   dp_batch_verify_outcome_t *out,
                                   uint64_t *out_nonce);

void dp_fast_verify_single_shani(dp_fast_verifier_batch_t *bv,
                                  const uint8_t *pkt_bytes, size_t pkt_len,
                                  dp_batch_verify_outcome_t *out, uint64_t *out_nonce);

int dp_fast_verifier_batch_commit_nonce(dp_fast_verifier_batch_t *bv, uint64_t nonce);

#ifdef __cplusplus
}
#endif

#endif
