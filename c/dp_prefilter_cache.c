#include "dp_prefilter_cache.h"

#include <string.h>

static size_t slot_index(unsigned bank, unsigned lane) {
    return (size_t)bank * DP_PREFILTER_CACHE_LANES + (size_t)lane;
}

static int valid_bank_lane(unsigned bank, unsigned lane) {
    return bank < DP_PREFILTER_CACHE_BANKS && lane < DP_PREFILTER_CACHE_LANES;
}

int dp_prefilter_cache_init(dp_prefilter_cache_t *cache) {
    if (!cache) return -1;
    memset(cache, 0, sizeof(*cache));
    return dp_packet_pool_init(
        &cache->pool, DP_PREFILTER_CACHE_BANKS * DP_PREFILTER_CACHE_LANES);
}

void dp_prefilter_cache_destroy(dp_prefilter_cache_t *cache) {
    if (!cache) return;
    dp_packet_pool_destroy(&cache->pool);
    memset(cache, 0, sizeof(*cache));
}

uint8_t *dp_prefilter_cache_writable_slot(dp_prefilter_cache_t *cache,
                                          unsigned bank, unsigned lane) {
    if (!cache || !valid_bank_lane(bank, lane)) return NULL;
    return dp_packet_pool_slot(&cache->pool, slot_index(bank, lane));
}

const uint8_t *dp_prefilter_cache_slot_const(const dp_prefilter_cache_t *cache,
                                              unsigned bank, unsigned lane) {
    if (!cache || !valid_bank_lane(bank, lane)) return NULL;
    return dp_packet_pool_slot_const(&cache->pool, slot_index(bank, lane));
}

int dp_prefilter_cache_stage(dp_prefilter_cache_t *cache, unsigned bank,
                             const uint8_t *const *packets, size_t count) {
    if (!cache || !packets || bank >= DP_PREFILTER_CACHE_BANKS ||
        (count != 16u && count != 32u)) {
        return -1;
    }
    for (size_t lane = 0; lane < count; ++lane) {
        if (!packets[lane] ||
            dp_packet_pool_store(&cache->pool, slot_index(bank, (unsigned)lane),
                                 packets[lane]) != 0) {
            return -1;
        }
    }
    return 0;
}

uint16_t dp_prefilter_cache_verify16_mask(dp_prefilter_cache_t *cache,
                                          dp_fast_verifier_batch_t *verifier,
                                          unsigned bank,
                                          uint64_t out_nonces[16]) {
    if (!cache || !verifier || !out_nonces || bank >= DP_PREFILTER_CACHE_BANKS)
        return 0u;
    const uint8_t *ptrs[16];
    for (unsigned lane = 0; lane < 16u; ++lane)
        ptrs[lane] = dp_prefilter_cache_slot_const(cache, bank, lane);
    return dp_fast_verify_batch16_mask(verifier, ptrs, DP_PACKET_LEN, out_nonces);
}

uint32_t dp_prefilter_cache_verify32_mask(dp_prefilter_cache_t *cache,
                                          dp_fast_verifier_batch_t *verifier,
                                          unsigned bank,
                                          uint64_t out_nonces[32]) {
    if (!cache || !verifier || !out_nonces || bank >= DP_PREFILTER_CACHE_BANKS)
        return 0u;
    const uint8_t *ptrs[32];
    for (unsigned lane = 0; lane < 32u; ++lane)
        ptrs[lane] = dp_prefilter_cache_slot_const(cache, bank, lane);
    return dp_fast_verify_batch32_mask(verifier, ptrs, DP_PACKET_LEN, out_nonces);
}

uint32_t dp_prefilter_cache_stage_verify32_mask(
        dp_prefilter_cache_t *cache,
        dp_fast_verifier_batch_t *verifier,
        const uint8_t *const packets[32],
        uint64_t out_nonces[32]) {
    if (!cache || !verifier || !packets || !out_nonces) return 0u;
    const unsigned bank = cache->next_bank;
    if (dp_prefilter_cache_stage(cache, bank, packets, 32u) != 0) return 0u;
    const uint32_t mask = dp_prefilter_cache_verify32_mask(
        cache, verifier, bank, out_nonces);
    cache->next_bank = (bank + 1u) % DP_PREFILTER_CACHE_BANKS;
    return mask;
}
