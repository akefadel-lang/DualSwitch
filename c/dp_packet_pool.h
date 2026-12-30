/* DualSwitch aligned worker-local packet pool.
 *
 * The first DP_PACKET_LEN bytes of every slot are the exact 338-byte wire
 * packet.  Remaining bytes are internal alignment padding only and are never
 * serialized, hashed, authenticated or exposed to another language binding.
 * A pool is intended to be allocated/touched by the worker that owns it and
 * referenced by dp_pipeline_desc_t descriptors in the bounded overflow lane.
 */
#ifndef DOUBLEPULSE_DP_PACKET_POOL_H
#define DOUBLEPULSE_DP_PACKET_POOL_H

#include "dp_packet.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_PACKET_POOL_ALIGNMENT 64u
#define DP_PACKET_POOL_STRIDE 384u /* six cache lines; first 338 bytes are wire */

typedef struct {
    uint8_t *storage;
    size_t capacity;
    size_t stride;
} dp_packet_pool_t;

int dp_packet_pool_init(dp_packet_pool_t *pool, size_t capacity);
void dp_packet_pool_destroy(dp_packet_pool_t *pool);

uint8_t *dp_packet_pool_slot(dp_packet_pool_t *pool, size_t index);
const uint8_t *dp_packet_pool_slot_const(const dp_packet_pool_t *pool, size_t index);

/* Copies exactly one wire packet into a slot.  Alignment padding remains zero. */
int dp_packet_pool_store(dp_packet_pool_t *pool, size_t index,
                         const uint8_t packet[DP_PACKET_LEN]);

#ifdef __cplusplus
}
#endif

#endif
