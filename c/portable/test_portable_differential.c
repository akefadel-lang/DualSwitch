/* Differential compatibility test: the historical OpenSSL packet builder
 * produces packets which the new OpenSSL-free portable prefilter must accept.
 * OpenSSL is a test dependency here, never a portable-library dependency. */
#include "dp_portable_verify.h"
#include "../dp_packet.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        return 1; \
    } \
} while (0)

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);
static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(2685821657736338717);
}

int main(void) {
    uint8_t key_a[32], key_b[32];
    uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
    uint8_t packet[DP_PACKET_LEN];
    uint8_t mutated[DP_PACKET_LEN];
    dp_portable_verifier_t verifier;

    for (unsigned i = 0; i < 32u; ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x40u + i);
    }
    CHECK(dp_portable_verifier_init(&verifier,
                                    key_a, sizeof(key_a),
                                    key_b, sizeof(key_b),
                                    NULL, 0u) == 0);

    for (uint64_t vector = 1u; vector <= 512u; ++vector) {
        uint64_t out_sequence = 0u;
        for (size_t i = 0; i < sizeof(ciphertext); ++i)
            ciphertext[i] = (uint8_t)next_u64();
        CHECK(dp_build_packet_at(vector,
                                 UINT64_C(0x1700000000000) + vector,
                                 ciphertext, sizeof(ciphertext),
                                 key_a, sizeof(key_a),
                                 key_b, sizeof(key_b),
                                 DP_VERSION, DP_ALGO_SUITE,
                                 packet) == 0);
        CHECK(dp_portable_verify_packet(&verifier, packet, sizeof(packet),
                                        &out_sequence) ==
              DP_PORTABLE_VERIFY_VALID);
        CHECK(out_sequence == vector);

        memcpy(mutated, packet, sizeof(mutated));
        mutated[18u + (size_t)(vector % DP_CIPHERTEXT_FIELD_LEN)] ^= 0x80u;
        CHECK(dp_portable_verify_packet(&verifier, mutated, sizeof(mutated),
                                        NULL) ==
              DP_PORTABLE_VERIFY_HMAC_A_FAILED);

        memcpy(mutated, packet, sizeof(mutated));
        mutated[18u + DP_CIPHERTEXT_FIELD_LEN + 32u +
                (size_t)(vector % 32u)] ^= 0x01u;
        CHECK(dp_portable_verify_packet(&verifier, mutated, sizeof(mutated),
                                        NULL) ==
              DP_PORTABLE_VERIFY_HMAC_B_FAILED);
    }

    dp_portable_verifier_clear(&verifier);
    puts("portable/OpenSSL builder differential: PASS (512 vectors)");
    return 0;
}
