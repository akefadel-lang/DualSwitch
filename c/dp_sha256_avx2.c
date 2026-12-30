#include "dp_sha256_avx2.h"

#include <immintrin.h>
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static const uint32_t H0[8] = {
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
};

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

#define ROTR32x8(x, n) _mm256_or_si256(_mm256_srli_epi32((x), (n)), _mm256_slli_epi32((x), 32 - (n)))
#define SHR32x8(x, n)  _mm256_srli_epi32((x), (n))

__attribute__((target("avx2")))
void dp_sha256_compress_avx2_8way(uint32_t state[8][8], const uint8_t *blocks[8]) {
    __m256i w[16];
    uint32_t tmp[8];

    /* Message schedule, transposed: w[i] holds word i for all 8 lanes.
     * Loads are per-lane scalar (8 lanes x 16 words) rather than a
     * shuffle-network transpose -- simpler to get right without
     * hardware to validate a fancier version against, and the
     * per-round compression work below is still fully vectorized
     * across all 8 lanes, which is where the actual speedup comes
     * from for our 30-byte-message workload. */
    for (int i = 0; i < 16; i++) {
        for (int lane = 0; lane < 8; lane++) tmp[lane] = load_be32(blocks[lane] + 4 * i);
        w[i] = _mm256_loadu_si256((const __m256i *)tmp);
    }
    __m256i iv[8];
    for (int i = 0; i < 8; i++)
        iv[i] = _mm256_loadu_si256((const __m256i *)state[i]);
    __m256i a = iv[0], b = iv[1], c = iv[2], d = iv[3];
    __m256i e = iv[4], f = iv[5], g = iv[6], h = iv[7];

    for (int i = 0; i < 64; i++) {
        const int wi = i & 15;
        if (i >= 16) {
            __m256i w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            __m256i s0 = _mm256_xor_si256(_mm256_xor_si256(ROTR32x8(w15, 7), ROTR32x8(w15, 18)), SHR32x8(w15, 3));
            __m256i s1 = _mm256_xor_si256(_mm256_xor_si256(ROTR32x8(w2, 17), ROTR32x8(w2, 19)), SHR32x8(w2, 10));
            w[wi] = _mm256_add_epi32(_mm256_add_epi32(w[wi], s0), _mm256_add_epi32(w[(i - 7) & 15], s1));
        }
        __m256i bsig1 = _mm256_xor_si256(_mm256_xor_si256(ROTR32x8(e, 6), ROTR32x8(e, 11)), ROTR32x8(e, 25));
        __m256i ch    = _mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g));
        __m256i kvec  = _mm256_set1_epi32((int)K[i]);
        __m256i t1 = _mm256_add_epi32(_mm256_add_epi32(_mm256_add_epi32(h, bsig1), _mm256_add_epi32(ch, kvec)), w[wi]);

        __m256i bsig0 = _mm256_xor_si256(_mm256_xor_si256(ROTR32x8(a, 2), ROTR32x8(a, 13)), ROTR32x8(a, 22));
        __m256i maj   = _mm256_xor_si256(_mm256_xor_si256(_mm256_and_si256(a, b), _mm256_and_si256(a, c)), _mm256_and_si256(b, c));
        __m256i t2 = _mm256_add_epi32(bsig0, maj);

        h = g; g = f; f = e; e = _mm256_add_epi32(d, t1);
        d = c; c = b; b = a; a = _mm256_add_epi32(t1, t2);
    }

    __m256i outv[8] = {
        _mm256_add_epi32(iv[0], a), _mm256_add_epi32(iv[1], b),
        _mm256_add_epi32(iv[2], c), _mm256_add_epi32(iv[3], d),
        _mm256_add_epi32(iv[4], e), _mm256_add_epi32(iv[5], f),
        _mm256_add_epi32(iv[6], g), _mm256_add_epi32(iv[7], h),
    };

    for (int i = 0; i < 8; i++)
        _mm256_storeu_si256((__m256i *)state[i], outv[i]);
}

int dp_sha256_8way(const uint8_t *msgs[8], const size_t msg_lens[8], uint8_t out[8][32]) {
    for (int lane = 0; lane < 8; lane++) {
        if (msg_lens[lane] > 55) return -1;
    }

    uint8_t blockbuf[8][64];
    const uint8_t *blockptrs[8];
    uint32_t state[8][8];

    for (int lane = 0; lane < 8; lane++) {
        size_t len = msg_lens[lane];
        memset(blockbuf[lane], 0, 64);
        if (len > 0) memcpy(blockbuf[lane], msgs[lane], len);
        blockbuf[lane][len] = 0x80;
        uint64_t bit_len = (uint64_t)len * 8;
        for (int i = 0; i < 8; i++) blockbuf[lane][63 - i] = (uint8_t)(bit_len >> (8 * i));
        blockptrs[lane] = blockbuf[lane];
        for (int i = 0; i < 8; i++) state[i][lane] = H0[i];
    }

    dp_sha256_compress_avx2_8way(state, blockptrs);

    for (int lane = 0; lane < 8; lane++) {
        for (int i = 0; i < 8; i++) store_be32(out[lane] + 4 * i, state[i][lane]);
    }
    return 0;
}
