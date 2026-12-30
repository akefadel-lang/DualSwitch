#ifndef DP_AVX512_TRANSPOSE_H
#define DP_AVX512_TRANSPOSE_H

#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Optional AVX-512BW shuffle/transpose paths are disabled by default.
 * Enable explicitly with DP_ENABLE_AVX512BW_SHUFFLE=1 or the setter below.
 * enabled() performs a one-time process-isolated exact-instruction probe and
 * therefore fails closed instead of risking SIGILL in the calling process. */
int dp_avx512bw_shuffle_transpose_set_opt_in(int enabled);
int dp_avx512bw_shuffle_transpose_enabled(void);

#ifdef __cplusplus
}
#endif

/* Register-only 16x16 uint32 transpose. The transform is an involution:
 * feeding its output back through the same network restores the input matrix.
 * This is used in both directions by Round 10: packet rows -> SHA columns and
 * HMAC A/B state columns -> one contiguous 64-byte signature row per packet. */
__attribute__((target("avx512f")))
static inline void dp_transpose16x16_epi32_avx512f(const __m512i in[16],
                                            __m512i out[16]) {
    __m512i s[16], u[16], v[16];
    for (int i = 0; i < 8; ++i) {
        s[2 * i] = _mm512_unpacklo_epi32(in[2 * i], in[2 * i + 1]);
        s[2 * i + 1] = _mm512_unpackhi_epi32(in[2 * i], in[2 * i + 1]);
    }
    for (int i = 0; i < 4; ++i) {
        u[4 * i + 0] = _mm512_unpacklo_epi64(s[4 * i + 0], s[4 * i + 2]);
        u[4 * i + 1] = _mm512_unpackhi_epi64(s[4 * i + 0], s[4 * i + 2]);
        u[4 * i + 2] = _mm512_unpacklo_epi64(s[4 * i + 1], s[4 * i + 3]);
        u[4 * i + 3] = _mm512_unpackhi_epi64(s[4 * i + 1], s[4 * i + 3]);
    }
    for (int i = 0; i < 4; ++i) {
        v[i] = _mm512_shuffle_i32x4(u[i], u[4 + i], 0x88);
        v[4 + i] = _mm512_shuffle_i32x4(u[i], u[4 + i], 0xdd);
        v[8 + i] = _mm512_shuffle_i32x4(u[8 + i], u[12 + i], 0x88);
        v[12 + i] = _mm512_shuffle_i32x4(u[8 + i], u[12 + i], 0xdd);
    }
    for (int i = 0; i < 8; ++i) {
        out[i] = _mm512_shuffle_i32x4(v[i], v[8 + i], 0x88);
        out[8 + i] = _mm512_shuffle_i32x4(v[i], v[8 + i], 0xdd);
    }
}

/* Transpose sixteen independent 64-byte rows into sixteen ZMM columns of
 * big-endian uint32 words.  This is byte-for-byte equivalent to performing
 * load_be32(row[lane] + 4*word) for every lane/word, but replaces 256 scalar
 * loads/shifts with 16 full-vector loads, VPSHUFB and a fixed shuffle network.
 * The caller must gate execution with
 * dp_avx512bw_shuffle_transpose_enabled(). */
__attribute__((target("avx512bw")))
static inline void dp_transpose16x16_be32_avx512bw(const uint8_t *rows[16],
                                            __m512i cols[16]) {
    __m512i r[16];
    const __m512i bswap = _mm512_set4_epi32(
        0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203);
    for (int lane = 0; lane < 16; ++lane) {
        r[lane] = _mm512_shuffle_epi8(
            _mm512_loadu_si512((const void *)rows[lane]), bswap);
    }
    dp_transpose16x16_epi32_avx512f(r, cols);
}

/* Packed/strided variant used by the fixed-wire receive path. It performs the
 * same sixteen 64-byte row loads without first materializing a 16-entry
 * pointer array. */
__attribute__((target("avx512bw")))
static inline void dp_transpose16x16_be32_avx512bw_strided(
        const uint8_t *base, size_t stride, size_t offset,
        __m512i cols[16]) {
    __m512i r[16];
    const __m512i bswap = _mm512_set4_epi32(
        0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203);
    for (int lane = 0; lane < 16; ++lane) {
        const uint8_t *row = base + (size_t)lane * stride + offset;
        r[lane] = _mm512_shuffle_epi8(
            _mm512_loadu_si512((const void *)row), bswap);
    }
    dp_transpose16x16_epi32_avx512f(r, cols);
}

#endif
