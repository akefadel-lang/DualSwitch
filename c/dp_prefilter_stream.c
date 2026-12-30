#include "dp_prefilter_stream.h"
#include "dp_sha256_core.h"

#include <string.h>

static int valid_batch(unsigned value) {
    return value == 0u || value == 1u || value == 4u || value == 8u ||
           value == 16u || value == 32u;
}

static unsigned auto_batch(unsigned workers) {
    if (workers == 0u) workers = 1u;
    if (dp_cpu_has_avx512()) {
        /* One or a few workers benefit from next-group prefetching.  At higher
         * worker counts a smaller integration width limits queueing latency and
         * avoids making AVX-512 package-frequency pressure worse. */
        return workers <= 8u ? 32u : 16u;
    }
    if (dp_cpu_has_avx2()) return 8u;
    return 1u;
}

int dp_prefilter_stream_init(dp_prefilter_stream_t *stream,
                             const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                             const uint8_t *hmac_key_b, size_t hmac_key_b_len,
                             unsigned worker_count_hint,
                             unsigned preferred_batch) {
    if (!stream || !valid_batch(preferred_batch)) return -1;
    memset(stream, 0, sizeof(*stream));
    if (dp_fast_verifier_batch_init(&stream->verifier,
                                    hmac_key_a, hmac_key_a_len,
                                    hmac_key_b, hmac_key_b_len) != 0) {
        return -1;
    }
    stream->worker_count_hint = worker_count_hint == 0u ? 1u : worker_count_hint;
    stream->batch_size = preferred_batch == 0u
        ? auto_batch(stream->worker_count_hint) : preferred_batch;

    /* Widths 4+ call AVX2 code either directly or as the AVX-512 fallback. */
    if (stream->batch_size > 1u && !dp_cpu_has_avx2()) stream->batch_size = 1u;
    return 0;
}

int dp_prefilter_stream_init_max_throughput(dp_prefilter_stream_t *stream,
                                            const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                            const uint8_t *hmac_key_b, size_t hmac_key_b_len,
                                            unsigned worker_count_hint) {
    /* preferred_batch=32 goes straight to dp_prefilter_stream_init's
     * explicit-width path, skipping auto_batch() entirely -- so the
     * >8-worker step-down to 16 never applies here. dp_prefilter_stream_init
     * still safely reduces to 1 (scalar/SHA-NI) on hardware without AVX2,
     * exactly as it would for any other explicit width. */
    return dp_prefilter_stream_init(stream, hmac_key_a, hmac_key_a_len,
                                    hmac_key_b, hmac_key_b_len,
                                    worker_count_hint, 32u);
}

void dp_prefilter_stream_free(dp_prefilter_stream_t *stream) {
    if (!stream) return;
    dp_fast_verifier_batch_free(&stream->verifier);
    memset(stream, 0, sizeof(*stream));
}

unsigned dp_prefilter_stream_batch_size(const dp_prefilter_stream_t *stream) {
    return stream ? stream->batch_size : 0u;
}

const char *dp_prefilter_stream_backend_name(const dp_prefilter_stream_t *stream) {
    if (!stream) return "invalid";
    switch (stream->batch_size) {
        case 32u: return dp_cpu_has_avx512() ? "avx512-batch16x2-prefetch" : "avx2-batch8x4";
        case 16u: return dp_cpu_has_avx512() ? "avx512-batch16-state" : "avx2-batch8x2";
        case 8u: return "avx2-batch8";
        case 4u: return "avx2-batch4";
        case 1u: return dp_cpu_has_sha_ni() ? "sha-ni-single" : "scalar-single";
        default: return "invalid";
    }
}

size_t dp_prefilter_stream_verify(dp_prefilter_stream_t *stream,
                                  const uint8_t *const *packet_bytes,
                                  size_t count,
                                  dp_batch_verify_outcome_t *outcomes,
                                  uint64_t *out_nonces) {
    if (!stream || !packet_bytes || !outcomes || !out_nonces) return 0u;

    size_t pos = 0u;
    while (stream->batch_size >= 32u && count - pos >= 32u) {
        dp_fast_verify_batch32(&stream->verifier, packet_bytes + pos,
                               DP_PACKET_LEN, outcomes + pos, out_nonces + pos);
        pos += 32u;
    }
    while (stream->batch_size >= 16u && count - pos >= 16u) {
        dp_fast_verify_batch16(&stream->verifier, packet_bytes + pos,
                               DP_PACKET_LEN, outcomes + pos, out_nonces + pos);
        pos += 16u;
    }
    while (stream->batch_size >= 8u && count - pos >= 8u) {
        dp_fast_verify_batch8(&stream->verifier, packet_bytes + pos,
                              DP_PACKET_LEN, outcomes + pos, out_nonces + pos);
        pos += 8u;
    }
    while (stream->batch_size >= 4u && count - pos >= 4u) {
        dp_fast_verify_batch4(&stream->verifier, packet_bytes + pos,
                              DP_PACKET_LEN, outcomes + pos, out_nonces + pos);
        pos += 4u;
    }
    while (pos < count) {
        dp_fast_verify_single_shani(&stream->verifier, packet_bytes[pos],
                                    DP_PACKET_LEN, &outcomes[pos], &out_nonces[pos]);
        ++pos;
    }
    return pos;
}
