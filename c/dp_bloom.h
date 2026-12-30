
/* Optional, opt-in Bloom filter for nonce replay tracking at very large
 * scale (C port of NonceBloomFilter in engine.py). NOT used by the fast
 * path (dp_fast_verify.c / dp_nonce_set.c) -- a plain hash set is faster
 * for typical session sizes. This exists purely as a memory/scale trade
 * for deployments tracking so many nonces a hash set no longer fits
 * comfortably in memory. */
#ifndef DOUBLEPULSE_DP_BLOOM_H
#define DOUBLEPULSE_DP_BLOOM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *bits;
    uint64_t mask;
    size_t   size_bytes;
} dp_bloom_t;

/* size_bits must be a power of two. Returns 0 on success. */
int dp_bloom_init(dp_bloom_t *b, uint64_t size_bits);
void dp_bloom_free(dp_bloom_t *b);
void dp_bloom_add(dp_bloom_t *b, uint64_t nonce);
int dp_bloom_might_contain(const dp_bloom_t *b, uint64_t nonce);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_BLOOM_H */

