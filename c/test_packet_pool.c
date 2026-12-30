#include "dp_packet_pool.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    dp_packet_pool_t pool;
    if (dp_packet_pool_init(&pool, 64u) != 0) {
        fprintf(stderr, "pool init failed\n");
        return 1;
    }

    uint8_t packet[DP_PACKET_LEN];
    for (size_t i = 0; i < sizeof(packet); ++i) packet[i] = (uint8_t)(i * 13u + 7u);

    for (size_t slot_index = 0; slot_index < pool.capacity; ++slot_index) {
        uint8_t *slot = dp_packet_pool_slot(&pool, slot_index);
        if (!slot || ((uintptr_t)slot % DP_PACKET_POOL_ALIGNMENT) != 0u) {
            fprintf(stderr, "slot alignment failure at %zu\n", slot_index);
            dp_packet_pool_destroy(&pool);
            return 1;
        }
        if (dp_packet_pool_store(&pool, slot_index, packet) != 0 ||
            memcmp(slot, packet, DP_PACKET_LEN) != 0) {
            fprintf(stderr, "slot wire-byte mismatch at %zu\n", slot_index);
            dp_packet_pool_destroy(&pool);
            return 1;
        }
        for (size_t i = DP_PACKET_LEN; i < DP_PACKET_POOL_STRIDE; ++i) {
            if (slot[i] != 0u) {
                fprintf(stderr, "alignment padding modified at slot %zu\n", slot_index);
                dp_packet_pool_destroy(&pool);
                return 1;
            }
        }
    }

    if (dp_packet_pool_slot(&pool, pool.capacity) != NULL ||
        dp_packet_pool_slot_const(&pool, pool.capacity) != NULL) {
        fprintf(stderr, "out-of-range slot accepted\n");
        dp_packet_pool_destroy(&pool);
        return 1;
    }

    dp_packet_pool_destroy(&pool);
    puts("aligned worker-local packet pool: PASS");
    return 0;
}
