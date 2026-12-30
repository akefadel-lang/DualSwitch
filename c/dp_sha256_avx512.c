#include "dp_sha256_avx512.h"
#include "dp_sha256_core.h"
#include "dp_avx512_transpose.h"

#include <immintrin.h>
#include <string.h>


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

/* AVX512F has a native 32-bit lane rotate (VPRORD), one instruction
 * versus the three (two shifts + or) a manual rotate needs. Both
 * dp_sha256_compress_avx512_16way()'s message schedule and its 64
 * compression rounds are rotate-heavy -- ~576 rotates per 16-packet
 * compress call -- so this alone removes roughly 1,150 vector
 * instructions per call. The shift amount is always a compile-time
 * literal at every call site below, so it satisfies _mm512_ror_epi32's
 * immediate-operand requirement through ordinary macro substitution.
 * Bit-for-bit identical result to the shift/or form: a barrel rotate is
 * a barrel rotate regardless of which instruction computes it, so this
 * cannot change any hash output (verified below by the full
 * test/interop suite, not just by this reasoning). */
#define ROTR32x16(x, n) _mm512_ror_epi32((x), (n))
#define SHR32x16(x, n)  _mm512_srli_epi32((x), (n))

__attribute__((target("avx512f"), always_inline))
static inline void dp_sha256_compress_avx512_words(uint32_t state[8][16],
                                                    __m512i input_w[16]) {
    __m512i a = _mm512_loadu_si512((const void *)state[0]);
    __m512i b = _mm512_loadu_si512((const void *)state[1]);
    __m512i c = _mm512_loadu_si512((const void *)state[2]);
    __m512i d = _mm512_loadu_si512((const void *)state[3]);
    __m512i e = _mm512_loadu_si512((const void *)state[4]);
    __m512i f = _mm512_loadu_si512((const void *)state[5]);
    __m512i g = _mm512_loadu_si512((const void *)state[6]);
    __m512i h = _mm512_loadu_si512((const void *)state[7]);
    __m512i w0 = input_w[0];
    __m512i w1 = input_w[1];
    __m512i w2 = input_w[2];
    __m512i w3 = input_w[3];
    __m512i w4 = input_w[4];
    __m512i w5 = input_w[5];
    __m512i w6 = input_w[6];
    __m512i w7 = input_w[7];
    __m512i w8 = input_w[8];
    __m512i w9 = input_w[9];
    __m512i w10 = input_w[10];
    __m512i w11 = input_w[11];
    __m512i w12 = input_w[12];
    __m512i w13 = input_w[13];
    __m512i w14 = input_w[14];
    __m512i w15 = input_w[15];

#define DP_SSIG0(x) _mm512_xor_si512(_mm512_xor_si512(ROTR32x16((x), 7), ROTR32x16((x), 18)), SHR32x16((x), 3))
#define DP_SSIG1(x) _mm512_xor_si512(_mm512_xor_si512(ROTR32x16((x), 17), ROTR32x16((x), 19)), SHR32x16((x), 10))
#define DP_SCHED(dst, w15, w7, w2) do { \
        (dst) = _mm512_add_epi32(_mm512_add_epi32((dst), DP_SSIG0((w15))), \
                                 _mm512_add_epi32((w7), DP_SSIG1((w2)))); \
    } while (0)
#define DP_ROUND(A,B,C,D,E,F,G,H,W,KV) do { \
        __m512i _bs1 = _mm512_xor_si512(_mm512_xor_si512(ROTR32x16((E), 6), ROTR32x16((E), 11)), ROTR32x16((E), 25)); \
        __m512i _ch = _mm512_xor_si512(_mm512_and_si512((E), (F)), _mm512_andnot_si512((E), (G))); \
        __m512i _t1 = _mm512_add_epi32(_mm512_add_epi32((H), _bs1), _mm512_add_epi32(_ch, _mm512_set1_epi32((int)(KV)))); \
        _t1 = _mm512_add_epi32(_t1, (W)); \
        __m512i _bs0 = _mm512_xor_si512(_mm512_xor_si512(ROTR32x16((A), 2), ROTR32x16((A), 13)), ROTR32x16((A), 22)); \
        __m512i _maj = _mm512_xor_si512(_mm512_xor_si512(_mm512_and_si512((A), (B)), _mm512_and_si512((A), (C))), _mm512_and_si512((B), (C))); \
        (D) = _mm512_add_epi32((D), _t1); \
        (H) = _mm512_add_epi32(_t1, _mm512_add_epi32(_bs0, _maj)); \
    } while (0)

    DP_ROUND(a,b,c,d,e,f,g,h, w0, 0x428a2f98u);
    DP_ROUND(h,a,b,c,d,e,f,g, w1, 0x71374491u);
    DP_ROUND(g,h,a,b,c,d,e,f, w2, 0xb5c0fbcfu);
    DP_ROUND(f,g,h,a,b,c,d,e, w3, 0xe9b5dba5u);
    DP_ROUND(e,f,g,h,a,b,c,d, w4, 0x3956c25bu);
    DP_ROUND(d,e,f,g,h,a,b,c, w5, 0x59f111f1u);
    DP_ROUND(c,d,e,f,g,h,a,b, w6, 0x923f82a4u);
    DP_ROUND(b,c,d,e,f,g,h,a, w7, 0xab1c5ed5u);
    DP_ROUND(a,b,c,d,e,f,g,h, w8, 0xd807aa98u);
    DP_ROUND(h,a,b,c,d,e,f,g, w9, 0x12835b01u);
    DP_ROUND(g,h,a,b,c,d,e,f, w10, 0x243185beu);
    DP_ROUND(f,g,h,a,b,c,d,e, w11, 0x550c7dc3u);
    DP_ROUND(e,f,g,h,a,b,c,d, w12, 0x72be5d74u);
    DP_ROUND(d,e,f,g,h,a,b,c, w13, 0x80deb1feu);
    DP_ROUND(c,d,e,f,g,h,a,b, w14, 0x9bdc06a7u);
    DP_ROUND(b,c,d,e,f,g,h,a, w15, 0xc19bf174u);
    DP_SCHED(w0, w1, w9, w14);
    DP_ROUND(a,b,c,d,e,f,g,h, w0, 0xe49b69c1u);
    DP_SCHED(w1, w2, w10, w15);
    DP_ROUND(h,a,b,c,d,e,f,g, w1, 0xefbe4786u);
    DP_SCHED(w2, w3, w11, w0);
    DP_ROUND(g,h,a,b,c,d,e,f, w2, 0x0fc19dc6u);
    DP_SCHED(w3, w4, w12, w1);
    DP_ROUND(f,g,h,a,b,c,d,e, w3, 0x240ca1ccu);
    DP_SCHED(w4, w5, w13, w2);
    DP_ROUND(e,f,g,h,a,b,c,d, w4, 0x2de92c6fu);
    DP_SCHED(w5, w6, w14, w3);
    DP_ROUND(d,e,f,g,h,a,b,c, w5, 0x4a7484aau);
    DP_SCHED(w6, w7, w15, w4);
    DP_ROUND(c,d,e,f,g,h,a,b, w6, 0x5cb0a9dcu);
    DP_SCHED(w7, w8, w0, w5);
    DP_ROUND(b,c,d,e,f,g,h,a, w7, 0x76f988dau);
    DP_SCHED(w8, w9, w1, w6);
    DP_ROUND(a,b,c,d,e,f,g,h, w8, 0x983e5152u);
    DP_SCHED(w9, w10, w2, w7);
    DP_ROUND(h,a,b,c,d,e,f,g, w9, 0xa831c66du);
    DP_SCHED(w10, w11, w3, w8);
    DP_ROUND(g,h,a,b,c,d,e,f, w10, 0xb00327c8u);
    DP_SCHED(w11, w12, w4, w9);
    DP_ROUND(f,g,h,a,b,c,d,e, w11, 0xbf597fc7u);
    DP_SCHED(w12, w13, w5, w10);
    DP_ROUND(e,f,g,h,a,b,c,d, w12, 0xc6e00bf3u);
    DP_SCHED(w13, w14, w6, w11);
    DP_ROUND(d,e,f,g,h,a,b,c, w13, 0xd5a79147u);
    DP_SCHED(w14, w15, w7, w12);
    DP_ROUND(c,d,e,f,g,h,a,b, w14, 0x06ca6351u);
    DP_SCHED(w15, w0, w8, w13);
    DP_ROUND(b,c,d,e,f,g,h,a, w15, 0x14292967u);
    DP_SCHED(w0, w1, w9, w14);
    DP_ROUND(a,b,c,d,e,f,g,h, w0, 0x27b70a85u);
    DP_SCHED(w1, w2, w10, w15);
    DP_ROUND(h,a,b,c,d,e,f,g, w1, 0x2e1b2138u);
    DP_SCHED(w2, w3, w11, w0);
    DP_ROUND(g,h,a,b,c,d,e,f, w2, 0x4d2c6dfcu);
    DP_SCHED(w3, w4, w12, w1);
    DP_ROUND(f,g,h,a,b,c,d,e, w3, 0x53380d13u);
    DP_SCHED(w4, w5, w13, w2);
    DP_ROUND(e,f,g,h,a,b,c,d, w4, 0x650a7354u);
    DP_SCHED(w5, w6, w14, w3);
    DP_ROUND(d,e,f,g,h,a,b,c, w5, 0x766a0abbu);
    DP_SCHED(w6, w7, w15, w4);
    DP_ROUND(c,d,e,f,g,h,a,b, w6, 0x81c2c92eu);
    DP_SCHED(w7, w8, w0, w5);
    DP_ROUND(b,c,d,e,f,g,h,a, w7, 0x92722c85u);
    DP_SCHED(w8, w9, w1, w6);
    DP_ROUND(a,b,c,d,e,f,g,h, w8, 0xa2bfe8a1u);
    DP_SCHED(w9, w10, w2, w7);
    DP_ROUND(h,a,b,c,d,e,f,g, w9, 0xa81a664bu);
    DP_SCHED(w10, w11, w3, w8);
    DP_ROUND(g,h,a,b,c,d,e,f, w10, 0xc24b8b70u);
    DP_SCHED(w11, w12, w4, w9);
    DP_ROUND(f,g,h,a,b,c,d,e, w11, 0xc76c51a3u);
    DP_SCHED(w12, w13, w5, w10);
    DP_ROUND(e,f,g,h,a,b,c,d, w12, 0xd192e819u);
    DP_SCHED(w13, w14, w6, w11);
    DP_ROUND(d,e,f,g,h,a,b,c, w13, 0xd6990624u);
    DP_SCHED(w14, w15, w7, w12);
    DP_ROUND(c,d,e,f,g,h,a,b, w14, 0xf40e3585u);
    DP_SCHED(w15, w0, w8, w13);
    DP_ROUND(b,c,d,e,f,g,h,a, w15, 0x106aa070u);
    DP_SCHED(w0, w1, w9, w14);
    DP_ROUND(a,b,c,d,e,f,g,h, w0, 0x19a4c116u);
    DP_SCHED(w1, w2, w10, w15);
    DP_ROUND(h,a,b,c,d,e,f,g, w1, 0x1e376c08u);
    DP_SCHED(w2, w3, w11, w0);
    DP_ROUND(g,h,a,b,c,d,e,f, w2, 0x2748774cu);
    DP_SCHED(w3, w4, w12, w1);
    DP_ROUND(f,g,h,a,b,c,d,e, w3, 0x34b0bcb5u);
    DP_SCHED(w4, w5, w13, w2);
    DP_ROUND(e,f,g,h,a,b,c,d, w4, 0x391c0cb3u);
    DP_SCHED(w5, w6, w14, w3);
    DP_ROUND(d,e,f,g,h,a,b,c, w5, 0x4ed8aa4au);
    DP_SCHED(w6, w7, w15, w4);
    DP_ROUND(c,d,e,f,g,h,a,b, w6, 0x5b9cca4fu);
    DP_SCHED(w7, w8, w0, w5);
    DP_ROUND(b,c,d,e,f,g,h,a, w7, 0x682e6ff3u);
    DP_SCHED(w8, w9, w1, w6);
    DP_ROUND(a,b,c,d,e,f,g,h, w8, 0x748f82eeu);
    DP_SCHED(w9, w10, w2, w7);
    DP_ROUND(h,a,b,c,d,e,f,g, w9, 0x78a5636fu);
    DP_SCHED(w10, w11, w3, w8);
    DP_ROUND(g,h,a,b,c,d,e,f, w10, 0x84c87814u);
    DP_SCHED(w11, w12, w4, w9);
    DP_ROUND(f,g,h,a,b,c,d,e, w11, 0x8cc70208u);
    DP_SCHED(w12, w13, w5, w10);
    DP_ROUND(e,f,g,h,a,b,c,d, w12, 0x90befffau);
    DP_SCHED(w13, w14, w6, w11);
    DP_ROUND(d,e,f,g,h,a,b,c, w13, 0xa4506cebu);
    DP_SCHED(w14, w15, w7, w12);
    DP_ROUND(c,d,e,f,g,h,a,b, w14, 0xbef9a3f7u);
    DP_SCHED(w15, w0, w8, w13);
    DP_ROUND(b,c,d,e,f,g,h,a, w15, 0xc67178f2u);

    _mm512_storeu_si512((void *)state[0], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[0]), a));
    _mm512_storeu_si512((void *)state[1], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[1]), b));
    _mm512_storeu_si512((void *)state[2], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[2]), c));
    _mm512_storeu_si512((void *)state[3], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[3]), d));
    _mm512_storeu_si512((void *)state[4], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[4]), e));
    _mm512_storeu_si512((void *)state[5], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[5]), f));
    _mm512_storeu_si512((void *)state[6], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[6]), g));
    _mm512_storeu_si512((void *)state[7], _mm512_add_epi32(_mm512_loadu_si512((const void *)state[7]), h));

#undef DP_ROUND
#undef DP_SCHED
#undef DP_SSIG1
#undef DP_SSIG0
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_16way_mode(
        uint32_t state[8][16], const uint8_t *blocks[16],
        int use_avx512bw_transpose) {
    __m512i w[16];
    if (use_avx512bw_transpose) {
        dp_transpose16x16_be32_avx512bw(blocks, w);
    } else {
        uint32_t tmp[16];
        for (int i = 0; i < 16; ++i) {
            for (int lane = 0; lane < 16; ++lane)
                tmp[lane] = load_be32(blocks[lane] + 4 * i);
            w[i] = _mm512_loadu_si512((const void *)tmp);
        }
    }
    dp_sha256_compress_avx512_words(state, w);
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_16way_strided_mode(
        uint32_t state[8][16], const uint8_t *base, size_t stride,
        size_t block_offset, int use_avx512bw_transpose) {
    __m512i w[16];
    if (use_avx512bw_transpose) {
        dp_transpose16x16_be32_avx512bw_strided(
            base, stride, block_offset, w);
    } else {
        _Alignas(64) uint32_t tmp[16];
        for (int word = 0; word < 16; ++word) {
            for (int lane = 0; lane < 16; ++lane) {
                const uint8_t *block =
                    base + (size_t)lane * stride + block_offset;
                tmp[lane] = load_be32(block + (size_t)word * 4u);
            }
            w[word] = _mm512_load_si512((const void *)tmp);
        }
    }
    dp_sha256_compress_avx512_words(state, w);
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_16way(uint32_t state[8][16],
                                     const uint8_t *blocks[16]) {
    dp_sha256_compress_avx512_16way_mode(
        state, blocks, dp_avx512bw_shuffle_transpose_enabled());
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_block240_tail_16way(
        uint32_t state[8][16], const uint8_t *const msgs[16]) {
    __m512i w[16];
    _Alignas(64) uint32_t tmp[16];

    /* The fifth commitment block contains packet bytes 256..273, then 0x80,
     * zeros and the fixed 274-byte bit length. Only five words vary or are
     * nonzero. Reading them directly avoids constructing/transposing 1 KiB
     * of temporary tail buffers for every 16-packet batch. */
    for (int word = 0; word < 4; ++word) {
        const size_t off = 256u + (size_t)word * 4u;
        for (int lane = 0; lane < 16; ++lane)
            tmp[lane] = load_be32(msgs[lane] + off);
        w[word] = _mm512_load_si512((const void *)tmp);
    }
    for (int lane = 0; lane < 16; ++lane) {
        const uint8_t *p = msgs[lane] + 272u;
        tmp[lane] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    0x00008000u;
    }
    w[4] = _mm512_load_si512((const void *)tmp);
    for (int word = 5; word < 15; ++word) w[word] = _mm512_setzero_si512();
    w[15] = _mm512_set1_epi32(274 * 8);
    dp_sha256_compress_avx512_words(state, w);
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_block240_tail_16way_strided(
        uint32_t state[8][16], const uint8_t *base, size_t stride) {
    __m512i w[16];
    _Alignas(64) uint32_t tmp[16];

    for (int word = 0; word < 4; ++word) {
        const size_t off = 256u + (size_t)word * 4u;
        for (int lane = 0; lane < 16; ++lane)
            tmp[lane] = load_be32(
                base + (size_t)lane * stride + off);
        w[word] = _mm512_load_si512((const void *)tmp);
    }
    for (int lane = 0; lane < 16; ++lane) {
        const uint8_t *p = base + (size_t)lane * stride + 272u;
        tmp[lane] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    0x00008000u;
    }
    w[4] = _mm512_load_si512((const void *)tmp);
    for (int word = 5; word < 15; ++word) w[word] = _mm512_setzero_si512();
    w[15] = _mm512_set1_epi32(274 * 8);
    dp_sha256_compress_avx512_words(state, w);
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_pulse_inner_16way(
        uint32_t state[8][16], const uint8_t commitments[16][32],
        uint8_t domain_suffix, uint64_t pulse_id) {
    __m512i w[16];
    uint32_t tmp[16];

    /* Fixed 46-byte HMAC inner message:
     *   "pulseX" || commitment[32] || pulse_id_le[8]
     * followed by SHA padding. Only commitment bytes vary by lane. The
     * generic block path would copy 16x64 bytes and then load/transpose all
     * 16 words. Here only the nine words that contain commitment bytes are
     * gathered; all constant words are broadcast directly. */
    w[0] = _mm512_set1_epi32((int)0x70756c73u); /* "puls" */

    for (int lane = 0; lane < 16; ++lane) {
        const uint8_t *c = commitments[lane];
        tmp[lane] = 0x65000000u | ((uint32_t)domain_suffix << 16) |
                    ((uint32_t)c[0] << 8) | (uint32_t)c[1];
    }
    w[1] = _mm512_loadu_si512((const void *)tmp);

    for (int word = 0; word < 7; ++word) {
        const int off = 2 + word * 4;
        for (int lane = 0; lane < 16; ++lane)
            tmp[lane] = load_be32(commitments[lane] + off);
        w[2 + word] = _mm512_loadu_si512((const void *)tmp);
    }

    const uint32_t p0 = (uint32_t)(pulse_id & 0xffu);
    const uint32_t p1 = (uint32_t)((pulse_id >> 8) & 0xffu);
    const uint32_t p2 = (uint32_t)((pulse_id >> 16) & 0xffu);
    const uint32_t p3 = (uint32_t)((pulse_id >> 24) & 0xffu);
    const uint32_t p4 = (uint32_t)((pulse_id >> 32) & 0xffu);
    const uint32_t p5 = (uint32_t)((pulse_id >> 40) & 0xffu);
    const uint32_t p6 = (uint32_t)((pulse_id >> 48) & 0xffu);
    const uint32_t p7 = (uint32_t)((pulse_id >> 56) & 0xffu);
    for (int lane = 0; lane < 16; ++lane) {
        const uint8_t *c = commitments[lane];
        tmp[lane] = ((uint32_t)c[30] << 24) | ((uint32_t)c[31] << 16) |
                    (p0 << 8) | p1;
    }
    w[9] = _mm512_loadu_si512((const void *)tmp);
    w[10] = _mm512_set1_epi32((int)((p2 << 24) | (p3 << 16) | (p4 << 8) | p5));
    w[11] = _mm512_set1_epi32((int)((p6 << 24) | (p7 << 16) | 0x00008000u));
    w[12] = _mm512_setzero_si512();
    w[13] = _mm512_setzero_si512();
    w[14] = _mm512_setzero_si512();
    w[15] = _mm512_set1_epi32(0x00000370); /* (64 + 46) * 8 */

    dp_sha256_compress_avx512_words(state, w);
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_pulse_inner_state_16way(
        uint32_t state[8][16], const uint32_t commitment_state[8][16],
        uint8_t domain_suffix, uint64_t pulse_id) {
    __m512i w[16];
    __m512i c[8];
    for (int i = 0; i < 8; ++i)
        c[i] = _mm512_loadu_si512((const void *)commitment_state[i]);

    /* The commitment digest bytes are the big-endian serialization of the
     * eight SHA state words.  Build the fixed Pulse block directly from those
     * words, retaining the transposed lane layout throughout. */
    w[0] = _mm512_set1_epi32((int)0x70756c73u); /* "puls" */
    const __m512i low16 = _mm512_set1_epi32(0x0000ffff);
    const __m512i domain = _mm512_set1_epi32(
        (int)(0x65000000u | ((uint32_t)domain_suffix << 16)));
    w[1] = _mm512_or_si512(
        domain, _mm512_and_si512(_mm512_srli_epi32(c[0], 16), low16));

    for (int i = 0; i < 7; ++i) {
        w[2 + i] = _mm512_or_si512(
            _mm512_slli_epi32(c[i], 16),
            _mm512_srli_epi32(c[i + 1], 16));
    }

    const uint32_t p0 = (uint32_t)(pulse_id & 0xffu);
    const uint32_t p1 = (uint32_t)((pulse_id >> 8) & 0xffu);
    const uint32_t p2 = (uint32_t)((pulse_id >> 16) & 0xffu);
    const uint32_t p3 = (uint32_t)((pulse_id >> 24) & 0xffu);
    const uint32_t p4 = (uint32_t)((pulse_id >> 32) & 0xffu);
    const uint32_t p5 = (uint32_t)((pulse_id >> 40) & 0xffu);
    const uint32_t p6 = (uint32_t)((pulse_id >> 48) & 0xffu);
    const uint32_t p7 = (uint32_t)((pulse_id >> 56) & 0xffu);

    w[9] = _mm512_or_si512(
        _mm512_slli_epi32(c[7], 16),
        _mm512_set1_epi32((int)((p0 << 8) | p1)));
    w[10] = _mm512_set1_epi32((int)((p2 << 24) | (p3 << 16) | (p4 << 8) | p5));
    w[11] = _mm512_set1_epi32((int)((p6 << 24) | (p7 << 16) | 0x00008000u));
    w[12] = _mm512_setzero_si512();
    w[13] = _mm512_setzero_si512();
    w[14] = _mm512_setzero_si512();
    w[15] = _mm512_set1_epi32(0x00000370); /* (64 + 46) * 8 */

    dp_sha256_compress_avx512_words(state, w);
}

__attribute__((target("avx512f")))
void dp_sha256_compress_avx512_hmac_outer_16way(
        uint32_t outer_state[8][16], const uint32_t inner_digest_state[8][16]) {
    __m512i w[16];

    /* inner_digest_state is already transposed SHA state. Serializing each
     * digest to 32 big-endian bytes only to load_be32() it back into the same
     * words is a pure round-trip. W0..W7 are therefore the state rows
     * directly; the remaining words are the fixed HMAC outer padding block. */
    for (int i = 0; i < 8; ++i)
        w[i] = _mm512_loadu_si512((const void *)inner_digest_state[i]);
    w[8] = _mm512_set1_epi32((int)0x80000000u);
    for (int i = 9; i < 15; ++i) w[i] = _mm512_setzero_si512();
    w[15] = _mm512_set1_epi32(0x00000300); /* (64 + 32) * 8 */

    dp_sha256_compress_avx512_words(outer_state, w);
}

int dp_sha256_16way(const uint8_t *msgs[16], const size_t msg_lens[16], uint8_t out[16][32]) {
    for (int lane = 0; lane < 16; lane++) {
        if (msg_lens[lane] > 55) return -1;
    }

    uint8_t blockbuf[16][64];
    const uint8_t *blockptrs[16];
    uint32_t state[8][16];

    for (int lane = 0; lane < 16; lane++) {
        size_t len = msg_lens[lane];
        memset(blockbuf[lane], 0, 64);
        if (len > 0) memcpy(blockbuf[lane], msgs[lane], len);
        blockbuf[lane][len] = 0x80;
        uint64_t bit_len = (uint64_t)len * 8;
        for (int i = 0; i < 8; i++) blockbuf[lane][63 - i] = (uint8_t)(bit_len >> (8 * i));
        blockptrs[lane] = blockbuf[lane];
        for (int i = 0; i < 8; i++) state[i][lane] = H0[i];
    }

    dp_sha256_compress_avx512_16way(state, blockptrs);

    for (int lane = 0; lane < 16; lane++) {
        for (int i = 0; i < 8; i++) store_be32(out[lane] + 4 * i, state[i][lane]);
    }
    return 0;
}
