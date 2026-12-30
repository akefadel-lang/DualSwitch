/* Double-buffered 32-packet virtual staging cache for the prefilter.
 *
 * The cache stores exact 338-byte wire packets in 64-byte-aligned internal
 * slots.  It caches bytes only: no HMAC verdict, replay decision, plaintext or
 * authenticated state is retained.  A producer may receive directly into the
 * writable slots, then hand a complete bank to one consumer.  External
 * synchronization owns bank hand-off; one bank must not be written while it is
 * being verified.
 */
#ifndef DOUBLEPULSE_DP_PREFILTER_CACHE_H
#define DOUBLEPULSE_DP_PREFILTER_CACHE_H

#include "dp_fast_verify_batch.h"
#include "dp_packet_pool.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_PREFILTER_CACHE_BANKS 2u
#define DP_PREFILTER_CACHE_LANES 32u

typedef struct {
    dp_packet_pool_t pool; /* 2 x 32 aligned packet slots */
    unsigned next_bank;
} dp_prefilter_cache_t;

int dp_prefilter_cache_init(dp_prefilter_cache_t *cache);
void dp_prefilter_cache_destroy(dp_prefilter_cache_t *cache);

uint8_t *dp_prefilter_cache_writable_slot(dp_prefilter_cache_t *cache,
                                          unsigned bank, unsigned lane);
const uint8_t *dp_prefilter_cache_slot_const(const dp_prefilter_cache_t *cache,
                                              unsigned bank, unsigned lane);

/* Copies exactly count wire packets to one bank. count must be 16 or 32. */
int dp_prefilter_cache_stage(dp_prefilter_cache_t *cache, unsigned bank,
                             const uint8_t *const *packets, size_t count);

uint16_t dp_prefilter_cache_verify16_mask(dp_prefilter_cache_t *cache,
                                          dp_fast_verifier_batch_t *verifier,
                                          unsigned bank,
                                          uint64_t out_nonces[16]);
uint32_t dp_prefilter_cache_verify32_mask(dp_prefilter_cache_t *cache,
                                          dp_fast_verifier_batch_t *verifier,
                                          unsigned bank,
                                          uint64_t out_nonces[32]);

/* Synchronous convenience call using alternating banks.  Copying is included;
 * producer/consumer applications can instead use stage + verify separately to
 * overlap different banks. */
uint32_t dp_prefilter_cache_stage_verify32_mask(
        dp_prefilter_cache_t *cache,
        dp_fast_verifier_batch_t *verifier,
        const uint8_t *const packets[32],
        uint64_t out_nonces[32]);

#ifdef __cplusplus
}
#endif

#endif
