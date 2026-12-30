/* dp_sha256() (the scalar streaming implementation) is independently
 * validated against NIST vectors and Python hashlib.sha256 output in
 * test_sha256_core.c, so it's used directly here as the reference for
 * the multi-block multi-buffer path -- exercised across block-count
 * boundaries (0, 55/56, 63/64, ... bytes) and, most importantly, at the
 * exact 274-byte COMMIT_INPUT_LEN this project actually hashes in
 * dp_fast_verify_batch4()/dp_fast_verify_batch8(). */
#include "dp_sha256_core.h"
#include "dp_sha256_multiblock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_length(size_t len, unsigned seed_base) {
    uint8_t storage[16][1024];
    const uint8_t *msgs[16];
    uint8_t expect[16][32];

    for (int lane = 0; lane < 16; lane++) {
        unsigned seed = seed_base * 1000 + (unsigned)lane;
        for (size_t i = 0; i < len; i++) storage[lane][i] = (uint8_t)((seed * 2654435761u + (unsigned)i * 97u) >> 13);
        msgs[lane] = storage[lane];
        dp_sha256(storage[lane], len, expect[lane]);
    }

    int ok = 1;

    uint8_t out8a[8][32], out8b[8][32];
    const uint8_t *msgs8a[8], *msgs8b[8];
    for (int lane = 0; lane < 8; lane++) { msgs8a[lane] = msgs[lane]; msgs8b[lane] = msgs[8 + lane]; }
    if (dp_sha256_multiblock_avx2_8way(msgs8a, len, out8a) != 0 ||
        dp_sha256_multiblock_avx2_8way(msgs8b, len, out8b) != 0) {
        printf("  FAIL len=%zu: avx2 8-way multiblock rejected a length that should fit\n", len);
        return 0;
    }
    for (int lane = 0; lane < 8; lane++) {
        if (memcmp(out8a[lane], expect[lane], 32) != 0) { printf("  FAIL len=%zu avx2-8way lane=%d (lower half)\n", len, lane); ok = 0; }
        if (memcmp(out8b[lane], expect[8 + lane], 32) != 0) { printf("  FAIL len=%zu avx2-8way lane=%d (upper half)\n", len, lane); ok = 0; }
    }

    uint8_t out16[16][32];
    if (dp_sha256_multiblock_avx512_16way(msgs, len, out16) != 0) {
        printf("  FAIL len=%zu: 16-way multiblock rejected a length that should fit\n", len);
        return 0;
    }
    for (int lane = 0; lane < 16; lane++) {
        if (memcmp(out16[lane], expect[lane], 32) != 0) { printf("  FAIL len=%zu 16way lane=%d\n", len, lane); ok = 0; }
    }

    return ok;
}

int main(void) {
    size_t lengths[] = {
        0, 1, 54, 55, 56, 57, 63, 64, 65, 100, 119, 120, 121, 127, 128, 129,
        200, 255, 256, 273, 274, 275, 300, 320, 383, 384, 385, 500, 1000,
    };
    int nlen = (int)(sizeof(lengths) / sizeof(lengths[0]));
    int ok = 1;
    for (int i = 0; i < nlen; i++) {
        if (!test_length(lengths[i], (unsigned)(i + 1))) ok = 0;
    }
    printf("[multiblock] avx2-8way & %s vs scalar dp_sha256(), %d lengths incl. 274 (production commit length): %s\n",
           dp_cpu_has_avx512() ? "avx512-16way" : "avx512-16way(avx2-fallback)",
           nlen, ok ? "PASS" : "FAIL");

    /* Oversized-input guard: DP_SHA256_MULTIBLOCK_MAX_BLOCKS is 16
     * blocks (1024 raw bytes of padding capacity); anything needing
     * more must be rejected, not silently overflow the stack buffer. */
    {
        uint8_t big[16][1100];
        const uint8_t *msgs[16];
        for (int lane = 0; lane < 16; lane++) { memset(big[lane], 'Q', sizeof(big[lane])); msgs[lane] = big[lane]; }
        uint8_t out[16][32];
        int guard_ok = (dp_sha256_multiblock_avx512_16way(msgs, 1100, out) == -1);
        printf("[multiblock] oversized-input guard (1100 bytes > 16-block capacity, must reject): %s\n",
               guard_ok ? "PASS" : "FAIL");
        ok &= guard_ok;
    }

    return ok ? 0 : 1;
}
