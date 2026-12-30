#include "dp_portable_verify.h"
#include "../runtime/single/dp_single_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GOLDEN_PATH "../interop/block240_v6_packet.bin"

static int load_packet(uint8_t packet[DP_PACKET_LEN]) {
    FILE *file = fopen(GOLDEN_PATH, "rb");
    size_t count;
    int extra;
    if (!file) {
        perror(GOLDEN_PATH);
        return -1;
    }
    count = fread(packet, 1, DP_PACKET_LEN, file);
    extra = fgetc(file);
    fclose(file);
    return count == DP_PACKET_LEN && extra == EOF ? 0 : -1;
}

static void init_keys(uint8_t key_a[32], uint8_t key_b[32]) {
    for (unsigned i = 0; i < 32u; ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x40u + i);
    }
}

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        return 1; \
    } \
} while (0)

int main(void) {
    uint8_t packet[DP_PACKET_LEN];
    uint8_t mutated[DP_PACKET_LEN];
    uint8_t key_a[32], key_b[32];
    uint64_t replay_slots[64];
    uint64_t sequence = 0u;
    dp_single_runtime_t runtime;
    dp_single_runtime_outcome_t outcome;

    CHECK(load_packet(packet) == 0);
    init_keys(key_a, key_b);
    CHECK(dp_single_runtime_init(&runtime, key_a, sizeof(key_a),
                                 key_b, sizeof(key_b),
                                 replay_slots, 64u) == 0);
    CHECK(sizeof(runtime) <= 256u);

    outcome = dp_single_runtime_prefilter(&runtime, packet, sizeof(packet),
                                          &sequence);
    CHECK(outcome == DP_PORTABLE_VERIFY_VALID);
    CHECK(sequence == UINT64_C(0x3132333435363738));

    /* Prefilter must not mutate replay state. */
    CHECK(dp_single_runtime_prefilter(&runtime, packet, sizeof(packet), NULL) ==
          DP_PORTABLE_VERIFY_VALID);
    CHECK(dp_single_runtime_commit_authenticated(&runtime, sequence) == 0);
    CHECK(dp_single_runtime_commit_authenticated(&runtime, sequence) == 1);

    memcpy(mutated, packet, sizeof(mutated));
    mutated[18u + DP_CIPHERTEXT_FIELD_LEN] ^= 0x01u;
    CHECK(dp_single_runtime_prefilter(&runtime, mutated, sizeof(mutated), NULL) ==
          DP_PORTABLE_VERIFY_HMAC_A_FAILED);

    memcpy(mutated, packet, sizeof(mutated));
    mutated[18u + DP_CIPHERTEXT_FIELD_LEN + 32u] ^= 0x01u;
    CHECK(dp_single_runtime_prefilter(&runtime, mutated, sizeof(mutated), NULL) ==
          DP_PORTABLE_VERIFY_HMAC_B_FAILED);

    memcpy(mutated, packet, sizeof(mutated));
    mutated[18u] ^= 0x01u;
    CHECK(dp_single_runtime_prefilter(&runtime, mutated, sizeof(mutated), NULL) ==
          DP_PORTABLE_VERIFY_HMAC_A_FAILED);

    memcpy(mutated, packet, sizeof(mutated));
    mutated[16] ^= 0x01u;
    CHECK(dp_single_runtime_prefilter(&runtime, mutated, sizeof(mutated), NULL) ==
          DP_PORTABLE_VERIFY_UNSUPPORTED_VERSION);

    memcpy(mutated, packet, sizeof(mutated));
    mutated[17] ^= 0x01u;
    CHECK(dp_single_runtime_prefilter(&runtime, mutated, sizeof(mutated), NULL) ==
          DP_PORTABLE_VERIFY_UNSUPPORTED_SUITE);

    CHECK(dp_single_runtime_prefilter(&runtime, packet, sizeof(packet) - 1u,
                                      NULL) ==
          DP_PORTABLE_VERIFY_BAD_LENGTH);

    dp_single_runtime_clear(&runtime);
    for (size_t i = 0; i < 64u; ++i) CHECK(replay_slots[i] == 0u);

    /* Invalid replay storage sizes are rejected. */
    CHECK(dp_single_runtime_init(&runtime, key_a, sizeof(key_a),
                                 key_b, sizeof(key_b),
                                 replay_slots, 63u) != 0);

    puts("portable target-first verifier: PASS");
    return 0;
}
