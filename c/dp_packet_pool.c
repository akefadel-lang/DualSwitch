#define _POSIX_C_SOURCE 200112L
#include "dp_packet_pool.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(DP_PACKET_POOL_STRIDE >= DP_PACKET_LEN,
               "packet-pool slot must fit the wire packet");
_Static_assert((DP_PACKET_POOL_STRIDE % DP_PACKET_POOL_ALIGNMENT) == 0u,
               "packet-pool stride must preserve slot alignment");

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) *p++ = 0u;
}

int dp_packet_pool_init(dp_packet_pool_t *pool, size_t capacity) {
    if (!pool || capacity == 0u ||
        capacity > SIZE_MAX / (size_t)DP_PACKET_POOL_STRIDE) {
        return -1;
    }
    memset(pool, 0, sizeof(*pool));
    void *mem = NULL;
    const size_t bytes = capacity * (size_t)DP_PACKET_POOL_STRIDE;
    if (posix_memalign(&mem, DP_PACKET_POOL_ALIGNMENT, bytes) != 0) return -1;
    memset(mem, 0, bytes); /* first-touch on the calling worker */
    pool->storage = (uint8_t *)mem;
    pool->capacity = capacity;
    pool->stride = DP_PACKET_POOL_STRIDE;
    return 0;
}

void dp_packet_pool_destroy(dp_packet_pool_t *pool) {
    if (!pool) return;
    if (pool->storage) {
        secure_zero(pool->storage, pool->capacity * pool->stride);
        free(pool->storage);
    }
    memset(pool, 0, sizeof(*pool));
}

uint8_t *dp_packet_pool_slot(dp_packet_pool_t *pool, size_t index) {
    if (!pool || !pool->storage || index >= pool->capacity) return NULL;
    return pool->storage + index * pool->stride;
}

const uint8_t *dp_packet_pool_slot_const(const dp_packet_pool_t *pool, size_t index) {
    if (!pool || !pool->storage || index >= pool->capacity) return NULL;
    return pool->storage + index * pool->stride;
}

int dp_packet_pool_store(dp_packet_pool_t *pool, size_t index,
                         const uint8_t packet[DP_PACKET_LEN]) {
    uint8_t *slot = dp_packet_pool_slot(pool, index);
    if (!slot || !packet) return -1;
    memcpy(slot, packet, DP_PACKET_LEN);
    return 0;
}
