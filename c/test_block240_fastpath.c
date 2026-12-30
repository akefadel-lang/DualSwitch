#include "dp_sha256_multiblock.h"
#include "dp_sha256_core.h"
#include "dp_hmac_multibuf.h"
#include "dp_packet.h"

#include <stdio.h>
#include <string.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst[i] = (uint8_t)(v >> (8 * i));
}

static int eq32(const uint8_t a[32], const uint8_t b[32]) {
    unsigned diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int main(void) {
    uint8_t inputs[16][274];
    const uint8_t *ptrs[16];
    uint8_t commit_fast[16][32];
    uint8_t commit_ref[16][32];

    for (int lane = 0; lane < 16; ++lane) {
        for (int i = 0; i < 274; ++i)
            inputs[lane][i] = (uint8_t)(i * 17 + lane * 29 + 3);
        ptrs[lane] = inputs[lane];
        dp_sha256(inputs[lane], sizeof(inputs[lane]), commit_ref[lane]);
    }

    if (dp_sha256_block240_commitment_avx512_16way(ptrs, commit_fast) != 0) {
        fprintf(stderr, "specialized commitment returned error\n");
        return 1;
    }
    for (int lane = 0; lane < 16; ++lane) {
        if (!eq32(commit_fast[lane], commit_ref[lane])) {
            fprintf(stderr, "commitment mismatch lane %d\n", lane);
            return 1;
        }
    }


    uint32_t commit_state[8][16];
    if (dp_sha256_block240_commitment_state_16way(ptrs, commit_state) != 0) {
        fprintf(stderr, "state commitment returned error\n");
        return 1;
    }
    for (int lane = 0; lane < 16; ++lane) {
        uint8_t serialized[32];
        for (int word = 0; word < 8; ++word)
            store_be32(serialized + 4 * word, commit_state[word][lane]);
        if (!eq32(serialized, commit_ref[lane])) {
            fprintf(stderr, "state commitment mismatch lane %d\n", lane);
            return 1;
        }
    }

    const uint8_t key_a_bytes[24] = "sequential-bench-key-a-1";
    const uint8_t key_b_bytes[24] = "sequential-bench-key-b-2";
    dp_hmac_key_t key_a, key_b;
    dp_hmac_key_init(&key_a, key_a_bytes, sizeof(key_a_bytes));
    dp_hmac_key_init(&key_b, key_b_bytes, sizeof(key_b_bytes));

    uint8_t fast_a[16][32], fast_b[16][32];
    if (dp_hmac_block240_pulse_pair_16way(&key_a, &key_b, commit_fast,
                                          fast_a, fast_b) != 0) {
        fprintf(stderr, "specialized pulse HMAC returned error\n");
        return 1;
    }


    if (dp_cpu_has_avx512()) {
        uint32_t state_a[8][16], state_b[8][16];
        if (dp_hmac_block240_pulse_pair_state_avx512_16way(
                &key_a, &key_b, commit_state, state_a, state_b) != 0) {
            fprintf(stderr, "state pulse HMAC returned error\n");
            return 1;
        }
        for (int lane = 0; lane < 16; ++lane) {
            uint8_t serialized_a[32], serialized_b[32];
            for (int word = 0; word < 8; ++word) {
                store_be32(serialized_a + 4 * word, state_a[word][lane]);
                store_be32(serialized_b + 4 * word, state_b[word][lane]);
            }
            if (!eq32(serialized_a, fast_a[lane]) ||
                !eq32(serialized_b, fast_b[lane])) {
                fprintf(stderr, "state pulse HMAC mismatch lane %d\n", lane);
                return 1;
            }
        }
    }

    for (int lane = 0; lane < 16; ++lane) {
        uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
        uint8_t ref_a[32], ref_b[32];
        memcpy(msg_a, DP_DOMAIN_A, 6);
        memcpy(msg_b, DP_DOMAIN_B, 6);
        memcpy(msg_a + 6, commit_ref[lane], 32);
        memcpy(msg_b + 6, commit_ref[lane], 32);
        put_u64_le(msg_a + 38, 0);
        put_u64_le(msg_b + 38, 1);
        if (dp_hmac_sha256_scalar(&key_a, msg_a, sizeof(msg_a), ref_a) != 0 ||
            dp_hmac_sha256_scalar(&key_b, msg_b, sizeof(msg_b), ref_b) != 0) {
            fprintf(stderr, "scalar pulse HMAC returned error\n");
            return 1;
        }
        if (!eq32(fast_a[lane], ref_a) || !eq32(fast_b[lane], ref_b)) {
            fprintf(stderr, "pulse HMAC mismatch lane %d\n", lane);
            return 1;
        }
    }

    puts("Block240 specialized commitment + Pulse A/B fast path: PASS");
    return 0;
}
