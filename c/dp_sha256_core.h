/*
 * Portable scalar SHA-256 (FIPS 180-4), used as the correctness
 * reference for the SHA-NI and AVX2 multi-buffer backends in
 * dp_sha256_shani.c / dp_sha256_avx2.c. No OpenSSL dependency.
 *
 * The single-64-byte-block compressor is exposed separately from the
 * streaming API so callers doing HMAC precomputation (dp_hmac_multibuf.c)
 * can drive it directly on individual blocks.
 */
#ifndef DOUBLEPULSE_DP_SHA256_CORE_H
#define DOUBLEPULSE_DP_SHA256_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_SHA256_BLOCK_LEN  64
#define DP_SHA256_DIGEST_LEN 32

typedef struct {
    uint32_t state[8];
    uint64_t total_len;                  /* total bytes fed via update() */
    uint8_t  buf[DP_SHA256_BLOCK_LEN];
    size_t   buf_len;                    /* bytes currently buffered, 0..63 */
} dp_sha256_ctx_t;

/* Single 64-byte block compression, scalar reference implementation.
 * state is updated in place. Safe to call directly (e.g. to absorb a
 * precomputed HMAC ipad/opad key block) without going through the
 * streaming API. */
void dp_sha256_compress_scalar(uint32_t state[8], const uint8_t block[DP_SHA256_BLOCK_LEN]);

void dp_sha256_init(dp_sha256_ctx_t *ctx);
void dp_sha256_update(dp_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void dp_sha256_final(dp_sha256_ctx_t *ctx, uint8_t out[DP_SHA256_DIGEST_LEN]);

/* One-shot convenience wrapper (used e.g. to hash HMAC keys longer than
 * one block down to 32 bytes per RFC 2104). */
void dp_sha256(const uint8_t *data, size_t len, uint8_t out[DP_SHA256_DIGEST_LEN]);

/* Runtime CPU feature detection (x86/x86_64 only; returns 0 elsewhere). */
int dp_cpu_has_sha_ni(void);
int dp_cpu_has_avx2(void);
int dp_cpu_has_avx512(void);
int dp_cpu_has_avx512bw(void);

/* Name of the backend the streaming API above actually uses. Always
 * "scalar": SHA-NI and AVX2 are separate opt-in single-block/8-way
 * entry points (dp_sha256_compress_shani, dp_sha256_compress_avx2_8way),
 * not something this streaming wrapper dispatches to, since AVX2 only
 * pays off when 8 independent messages are batched together and
 * SHA-NI needs its own CPUID-gated call site. Kept as a function
 * rather than a macro so diagnostics/logging can call it uniformly. */
const char *dp_sha256_best_backend_name(void);
const char *dp_sha256_best_single_backend_name(void);
const char *dp_sha256_best_batch_backend_name(void);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_SHA256_CORE_H */
