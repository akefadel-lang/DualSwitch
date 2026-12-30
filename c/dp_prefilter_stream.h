/* Adaptive fixed-wire prefilter integration layer.
 *
 * This module chooses only an internal batch width.  It never changes packet
 * bytes, cryptographic formulas, verification order or replay semantics.
 */
#ifndef DOUBLEPULSE_DP_PREFILTER_STREAM_H
#define DOUBLEPULSE_DP_PREFILTER_STREAM_H

#include "dp_fast_verify_batch.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    dp_fast_verifier_batch_t verifier;
    unsigned batch_size; /* 1, 4, 8, 16 or 32 */
    unsigned worker_count_hint;
} dp_prefilter_stream_t;

/* preferred_batch=0 selects a conservative hardware/worker-aware width.
 * Explicit widths are accepted for deterministic A/B testing and deployment
 * policy.  Unsupported vector widths are safely reduced to the scalar/SHA-NI
 * path rather than executing an unavailable ISA. */
int dp_prefilter_stream_init(dp_prefilter_stream_t *stream,
                             const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                             const uint8_t *hmac_key_b, size_t hmac_key_b_len,
                             unsigned worker_count_hint,
                             unsigned preferred_batch);

/* Convenience constructor for deployments that care about single-caller
 * throughput more than aggregate multi-worker throughput: always requests
 * the widest supported batch (32 lanes on AVX-512, otherwise the widest
 * available fallback), regardless of worker_count_hint. This bypasses
 * auto_batch()'s >8-worker step-down to 16, which exists specifically to
 * limit AVX-512-induced core/package frequency throttling when many
 * workers run wide batches concurrently. Prefer this constructor when you
 * run few threads, or when you separately bound how many threads run the
 * wide path at once (e.g. by pinning); prefer plain dp_prefilter_stream_init
 * with preferred_batch=0 when many workers share a package and aggregate
 * throughput matters more than any single worker's rate. Same wire format,
 * same dual-HMAC verification, same replay semantics either way -- this
 * only picks batch width. */
int dp_prefilter_stream_init_max_throughput(dp_prefilter_stream_t *stream,
                                            const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                            const uint8_t *hmac_key_b, size_t hmac_key_b_len,
                                            unsigned worker_count_hint);

void dp_prefilter_stream_free(dp_prefilter_stream_t *stream);

unsigned dp_prefilter_stream_batch_size(const dp_prefilter_stream_t *stream);
const char *dp_prefilter_stream_backend_name(const dp_prefilter_stream_t *stream);

/* Verifies count packets and returns count on success.  Each packet gets the
 * same detailed outcome and nonce as the legacy per-width APIs.  No nonce is
 * committed here; final replay commit remains after AES-GCM/schema validation. */
size_t dp_prefilter_stream_verify(dp_prefilter_stream_t *stream,
                                  const uint8_t *const *packet_bytes,
                                  size_t count,
                                  dp_batch_verify_outcome_t *outcomes,
                                  uint64_t *out_nonces);

#ifdef __cplusplus
}
#endif

#endif
