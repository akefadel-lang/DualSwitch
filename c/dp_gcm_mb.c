#include "dp_gcm_mb.h"

#include <immintrin.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define DP_VAES_TARGET __attribute__((target("avx512f,avx512bw,avx512vl,vaes,vpclmulqdq,aes,pclmul")))
#else
#define DP_VAES_TARGET
#endif

static inline void store_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

static inline void store_be64(uint8_t out[8], uint64_t v) {
    for (unsigned i = 0; i < 8; ++i)
        out[i] = (uint8_t)(v >> (56u - 8u * i));
}

DP_VAES_TARGET static inline __m128i aes256_expand_first(__m128i a, __m128i assist) {
    __m128i t = _mm_shuffle_epi32(assist, 0xff);
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    return _mm_xor_si128(a, t);
}

DP_VAES_TARGET static inline __m128i aes256_expand_second(__m128i b, __m128i a) {
    __m128i t = _mm_aeskeygenassist_si128(a, 0x00);
    t = _mm_shuffle_epi32(t, 0xaa);
    b = _mm_xor_si128(b, _mm_slli_si128(b, 4));
    b = _mm_xor_si128(b, _mm_slli_si128(b, 4));
    b = _mm_xor_si128(b, _mm_slli_si128(b, 4));
    return _mm_xor_si128(b, t);
}

#define DP_AES256_EXPAND_PAIR(RCON, IDX) do { \
    a = aes256_expand_first(a, _mm_aeskeygenassist_si128(b, (RCON))); \
    _mm_storeu_si128((__m128i *)ctx->round_keys[(IDX)], a); \
    if ((IDX) + 1 < 15) { \
        b = aes256_expand_second(b, a); \
        _mm_storeu_si128((__m128i *)ctx->round_keys[(IDX) + 1], b); \
    } \
} while (0)

DP_VAES_TARGET static inline __m128i aes256_encrypt128(const dp_gcm_mb_key_t *ctx, __m128i x) {
    x = _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)ctx->round_keys[0]));
    for (unsigned r = 1; r < 14; ++r)
        x = _mm_aesenc_si128(x, _mm_loadu_si128((const __m128i *)ctx->round_keys[r]));
    return _mm_aesenclast_si128(x,
                                _mm_loadu_si128((const __m128i *)ctx->round_keys[14]));
}

static inline uint8_t reverse8(uint8_t x) {
    x = (uint8_t)(((x & 0x55u) << 1) | ((x >> 1) & 0x55u));
    x = (uint8_t)(((x & 0x33u) << 2) | ((x >> 2) & 0x33u));
    return (uint8_t)((x << 4) | (x >> 4));
}

static void reflect128_scalar(const uint8_t in[16], uint8_t out[16]) {
    /* PCLMUL consumes little-endian integers from memory. Reversing the bits
     * inside each byte maps GHASH's MSB-first coefficient order directly to
     * that integer representation; reversing byte order as well would apply
     * the endian conversion twice. */
    for (unsigned i = 0; i < 16; ++i)
        out[i] = reverse8(in[i]);
}

static unsigned bit_get(const uint64_t words[4], unsigned bit) {
    return (unsigned)((words[bit / 64u] >> (bit % 64u)) & 1u);
}

static void bit_toggle(uint64_t words[4], unsigned bit) {
    words[bit / 64u] ^= UINT64_C(1) << (bit % 64u);
}

/* One-time key setup helper. This deliberately favors obvious correctness
 * over speed; it is used only to derive H^1..H^21 once per session. */
static void gf_mul_scalar_reflected(const uint8_t a_bytes[16],
                                    const uint8_t b_bytes[16],
                                    uint8_t out[16]) {
    uint64_t a[2], b[2], product[4] = {0, 0, 0, 0};
    memcpy(a, a_bytes, sizeof(a));
    memcpy(b, b_bytes, sizeof(b));
    for (unsigned i = 0; i < 128; ++i) {
        if (((a[i / 64u] >> (i % 64u)) & 1u) == 0) continue;
        for (unsigned j = 0; j < 128; ++j) {
            if (((b[j / 64u] >> (j % 64u)) & 1u) != 0)
                bit_toggle(product, i + j);
        }
    }
    for (int degree = 255; degree >= 128; --degree) {
        if (!bit_get(product, (unsigned)degree)) continue;
        bit_toggle(product, (unsigned)degree);
        const unsigned base = (unsigned)degree - 128u;
        bit_toggle(product, base);
        bit_toggle(product, base + 1u);
        bit_toggle(product, base + 2u);
        bit_toggle(product, base + 7u);
    }
    memcpy(out, product, 16);
    OPENSSL_cleanse(a, sizeof(a));
    OPENSSL_cleanse(b, sizeof(b));
    OPENSSL_cleanse(product, sizeof(product));
}

DP_VAES_TARGET static int dp_gcm_mb_key_init_vaes(dp_gcm_mb_key_t *ctx,
                                                  const uint8_t key[DP_GCM_KEY_LEN]) {
    __m128i a, b, zero, h;
    uint8_t h_bytes[16];
    if (!ctx || !key) return -1;
    memset(ctx, 0, sizeof(*ctx));
    a = _mm_loadu_si128((const __m128i *)(key));
    b = _mm_loadu_si128((const __m128i *)(key + 16));
    _mm_storeu_si128((__m128i *)ctx->round_keys[0], a);
    _mm_storeu_si128((__m128i *)ctx->round_keys[1], b);
    DP_AES256_EXPAND_PAIR(0x01, 2);
    DP_AES256_EXPAND_PAIR(0x02, 4);
    DP_AES256_EXPAND_PAIR(0x04, 6);
    DP_AES256_EXPAND_PAIR(0x08, 8);
    DP_AES256_EXPAND_PAIR(0x10, 10);
    DP_AES256_EXPAND_PAIR(0x20, 12);
    DP_AES256_EXPAND_PAIR(0x40, 14);
    zero = _mm_setzero_si128();
    h = aes256_encrypt128(ctx, zero);
    _mm_storeu_si128((__m128i *)h_bytes, h);
    reflect128_scalar(h_bytes, ctx->h_reflected);
    memcpy(ctx->h_powers_reflected[0], ctx->h_reflected, 16);
    for (unsigned power = 1; power < DP_GCM_MAX_HASH_BLOCKS; ++power)
        gf_mul_scalar_reflected(ctx->h_powers_reflected[power - 1],
                                ctx->h_reflected,
                                ctx->h_powers_reflected[power]);
    OPENSSL_cleanse(h_bytes, sizeof(h_bytes));
    ctx->initialized = 1;
    return 0;
}

void dp_gcm_mb_key_clear(dp_gcm_mb_key_t *ctx) {
    if (ctx) OPENSSL_cleanse(ctx, sizeof(*ctx));
}

int dp_gcm_mb_key_set_block240_schedule(
    dp_gcm_mb_key_t *ctx, dp_gcm_block240_schedule_t schedule) {
    if (!ctx || !ctx->initialized ||
        (schedule != DP_GCM_BLOCK240_SERIAL4 &&
         schedule != DP_GCM_BLOCK240_PAIRWISE8))
        return -1;
    ctx->block240_schedule = schedule;
    return 0;
}

static _Atomic int g_vaes_opt_in = -1;
static _Atomic int g_vaes_probe_state = 0; /* 0 unknown, 1 probing, 2 no, 3 yes */

int dp_gcm_mb16_set_opt_in(int enabled) {
    atomic_store_explicit(&g_vaes_opt_in, enabled ? 1 : 0, memory_order_release);
    return 0;
}

static int vaes_env_opt_in(void) {
    const char *v = getenv("DP_ENABLE_VAES_MB16");
    if (!v) return 0;
    return strcmp(v, "1") == 0 || strcmp(v, "true") == 0 ||
           strcmp(v, "TRUE") == 0 || strcmp(v, "yes") == 0 ||
           strcmp(v, "YES") == 0;
}

static int vaes_cpuid_complete(void) {
#if defined(__x86_64__) || defined(__i386__)
#if defined(__GNUC__) || defined(__clang__)
    __builtin_cpu_init();
    return __builtin_cpu_supports("aes") &&
           __builtin_cpu_supports("pclmul") &&
           __builtin_cpu_supports("avx512f") &&
           __builtin_cpu_supports("avx512bw") &&
           __builtin_cpu_supports("avx512vl") &&
           __builtin_cpu_supports("vaes") &&
           __builtin_cpu_supports("vpclmulqdq");
#else
    return 0;
#endif
#else
    return 0;
#endif
}

DP_VAES_TARGET __attribute__((noinline))
static int vaes_exact_probe_impl(void) {
#if defined(__x86_64__) || defined(__i386__)
    /* Keep the result observable. The previous probe discarded its return
     * value in the child, which allowed an optimizing compiler to remove the
     * entire VAES/VPCLMUL/AVX-512 instruction sequence. That produced a false
     * positive and let the parent execute an unsupported backend. */
    _Alignas(64) volatile uint8_t out[64];
    __m512i a = _mm512_set1_epi32(0x01020304);
    __m512i b = _mm512_set1_epi32(0x11121314);
    __m512i x = _mm512_aesenc_epi128(a, b);
    __m512i y = _mm512_clmulepi64_epi128(x, b, 0x00);
    const __m512i shuf = _mm512_set4_epi32(
        0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203);
    y = _mm512_shuffle_epi8(y, shuf);
    _mm512_store_si512((void *)(uintptr_t)out, y);
    return ((int)out[0]) + 1;
#else
    return 0;
#endif
}

static int run_vaes_exact_probe(void) {
#if defined(__unix__) || defined(__APPLE__)
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        const int ok = vaes_exact_probe_impl();
        _exit(ok ? 0 : 2);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
#else
    return 0;
#endif
}

int dp_gcm_mb16_available(void) {
    int opt = atomic_load_explicit(&g_vaes_opt_in, memory_order_acquire);
    if (opt < 0) opt = vaes_env_opt_in();
    if (!opt || !vaes_cpuid_complete()) return 0;

    int state = atomic_load_explicit(&g_vaes_probe_state, memory_order_acquire);
    if (state == 3) return 1;
    if (state == 2) return 0;
    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &g_vaes_probe_state, &expected, 1,
            memory_order_acq_rel, memory_order_acquire)) {
        const int ok = run_vaes_exact_probe();
        atomic_store_explicit(&g_vaes_probe_state, ok ? 3 : 2,
                              memory_order_release);
        return ok;
    }
    do {
        state = atomic_load_explicit(&g_vaes_probe_state, memory_order_acquire);
    } while (state == 1);
    return state == 3;
}

int dp_gcm_mb_key_init(dp_gcm_mb_key_t *ctx,
                       const uint8_t key[DP_GCM_KEY_LEN]) {
    if (!ctx || !key || !dp_gcm_mb16_available()) {
        if (ctx) OPENSSL_cleanse(ctx, sizeof(*ctx));
        return -1;
    }
    return dp_gcm_mb_key_init_vaes(ctx, key);
}

DP_VAES_TARGET static __m512i load4x128(const uint8_t *const p[4]) {
    __m512i v = _mm512_castsi128_si512(
        _mm_loadu_si128((const __m128i *)p[0]));
    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *)p[1]), 1);
    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *)p[2]), 2);
    return _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *)p[3]), 3);
}

DP_VAES_TARGET static void store4x128(uint8_t *const p[4], __m512i v) {
    _mm_storeu_si128((__m128i *)p[0], _mm512_extracti32x4_epi32(v, 0));
    _mm_storeu_si128((__m128i *)p[1], _mm512_extracti32x4_epi32(v, 1));
    _mm_storeu_si128((__m128i *)p[2], _mm512_extracti32x4_epi32(v, 2));
    _mm_storeu_si128((__m128i *)p[3], _mm512_extracti32x4_epi32(v, 3));
}

DP_VAES_TARGET static __m512i broadcast128(const uint8_t p[16]) {
    return _mm512_broadcast_i32x4(_mm_loadu_si128((const __m128i *)p));
}

DP_VAES_TARGET static __m512i aes256_encrypt4(const dp_gcm_mb_key_t *ctx,
                                               __m512i x) {
    x = _mm512_xor_si512(x, broadcast128(ctx->round_keys[0]));
    for (unsigned r = 1; r < 14; ++r)
        x = _mm512_aesenc_epi128(x, broadcast128(ctx->round_keys[r]));
    return _mm512_aesenclast_epi128(x, broadcast128(ctx->round_keys[14]));
}

DP_VAES_TARGET static __m512i reflect128x4(__m512i x) {
    static const uint8_t nibble_rev_bytes[64] = {
        0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15,
        0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15,
        0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15,
        0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};
    const __m512i low_mask = _mm512_set1_epi8(0x0f);
    const __m512i nibble_rev = _mm512_loadu_si512((const void *)nibble_rev_bytes);
    __m512i lo = _mm512_and_si512(x, low_mask);
    __m512i hi = _mm512_and_si512(_mm512_srli_epi16(x, 4), low_mask);
    lo = _mm512_shuffle_epi8(nibble_rev, lo);
    hi = _mm512_shuffle_epi8(nibble_rev, hi);
    return _mm512_or_si512(_mm512_slli_epi16(lo, 4), hi);
}

DP_VAES_TARGET static __m512i shl128x4(__m512i x, unsigned n) {
    __m512i a = _mm512_slli_epi64(x, n);
    __m512i carry = _mm512_srli_epi64(x, 64u - n);
    carry = _mm512_bslli_epi128(carry, 8);
    return _mm512_or_si512(a, carry);
}

DP_VAES_TARGET static __m512i top_to_low128x4(__m512i x, unsigned n) {
    /* Return x >> (128-n) in the low qword of every 128-bit lane. */
    __m512i hi = _mm512_bsrli_epi128(x, 8);
    return _mm512_srli_epi64(hi, 64u - n);
}

DP_VAES_TARGET static __m512i gf_reduce128x4(__m512i lo, __m512i hi) {
    __m512i r = _mm512_xor_si512(
        top_to_low128x4(hi, 1),
        _mm512_xor_si512(top_to_low128x4(hi, 2), top_to_low128x4(hi, 7)));
    lo = _mm512_xor_si512(lo, hi);
    lo = _mm512_xor_si512(lo, shl128x4(hi, 1));
    lo = _mm512_xor_si512(lo, shl128x4(hi, 2));
    lo = _mm512_xor_si512(lo, shl128x4(hi, 7));
    lo = _mm512_xor_si512(lo, r);
    lo = _mm512_xor_si512(lo, shl128x4(r, 1));
    lo = _mm512_xor_si512(lo, shl128x4(r, 2));
    return _mm512_xor_si512(lo, shl128x4(r, 7));
}

DP_VAES_TARGET static void gf_product128x4(__m512i a, __m512i b,
                                               __m512i *lo, __m512i *hi) {
    __m512i z0 = _mm512_clmulepi64_epi128(a, b, 0x00);
    __m512i z2 = _mm512_clmulepi64_epi128(a, b, 0x11);
    __m512i as = _mm512_shuffle_epi32(a, _MM_SHUFFLE(1,0,3,2));
    __m512i bs = _mm512_shuffle_epi32(b, _MM_SHUFFLE(1,0,3,2));
    __m512i z1 = _mm512_clmulepi64_epi128(
        _mm512_xor_si512(a, as), _mm512_xor_si512(b, bs), 0x00);
    z1 = _mm512_xor_si512(z1, _mm512_xor_si512(z0, z2));
    *lo = _mm512_xor_si512(z0, _mm512_bslli_epi128(z1, 8));
    *hi = _mm512_xor_si512(z2, _mm512_bsrli_epi128(z1, 8));
}

DP_VAES_TARGET static __m512i gf_mul128x4(__m512i a, __m512i b) {
    __m512i lo, hi;
    gf_product128x4(a, b, &lo, &hi);
    return gf_reduce128x4(lo, hi);
}

DP_VAES_TARGET static __m512i ghash_block4(__m512i y, __m512i h,
                                           const uint8_t *const blocks[4]) {
    return gf_mul128x4(_mm512_xor_si512(y, reflect128x4(load4x128(blocks))), h);
}

/* Fixed DualSwitch Block240 GHASH:
 *   4 AAD blocks (56 bytes, final block zero padded)
 *   15 ciphertext blocks (240 bytes)
 *   1 length block
 *
 * GHASH is linear, so all X_i * H^(20-i) products can be XOR-accumulated in
 * their unreduced 256-bit form and reduced once. This removes nineteen serial
 * reduction steps from every lane while preserving exact GCM semantics. */
DP_VAES_TARGET static __m512i ghash_block240_fixed4(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t *const aad[4],
    const uint8_t *const ciphertext[4],
    const uint8_t length_block[16]) {
    uint8_t aad_tail[4][16] = {{0}};
    const uint8_t *blocks[4];
    __m512i acc_lo = _mm512_setzero_si512();
    __m512i acc_hi = _mm512_setzero_si512();

    for (unsigned lane = 0; lane < 4; ++lane)
        memcpy(aad_tail[lane], aad[lane] + 48, 8);

    for (unsigned block = 0; block < 20; ++block) {
        for (unsigned lane = 0; lane < 4; ++lane) {
            if (block < 3)
                blocks[lane] = aad[lane] + block * 16u;
            else if (block == 3)
                blocks[lane] = aad_tail[lane];
            else if (block < 19)
                blocks[lane] = ciphertext[lane] + (block - 4u) * 16u;
            else
                blocks[lane] = length_block;
        }
        {
            const unsigned exponent = 20u - block;
            __m512i lo, hi;
            __m512i x = reflect128x4(load4x128(blocks));
            __m512i hp = broadcast128(ctx->h_powers_reflected[exponent - 1u]);
            gf_product128x4(x, hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }
    }
    OPENSSL_cleanse(aad_tail, sizeof(aad_tail));
    return gf_reduce128x4(acc_lo, acc_hi);
}

static int ranges_overlap(const void *a, size_t a_len,
                          const void *b, size_t b_len) {
    uintptr_t a0, b0;
    if (!a || !b || a_len == 0 || b_len == 0) return 0;
    a0 = (uintptr_t)a;
    b0 = (uintptr_t)b;
    /* Lengths are bounded to <=256 bytes, but keep the test overflow-safe. */
    if (a0 > UINTPTR_MAX - a_len || b0 > UINTPTR_MAX - b_len) return 1;
    return a0 < b0 + b_len && b0 < a0 + a_len;
}

static int validate_inputs(const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
                           const uint8_t *const nonces[DP_GCM_MB_LANES],
                           const uint8_t *const aads[DP_GCM_MB_LANES], size_t aad_len,
                           const uint8_t *const inputs[DP_GCM_MB_LANES], size_t text_len,
                           uint8_t *const outputs[DP_GCM_MB_LANES],
                           const void *const tags[DP_GCM_MB_LANES]) {
    if (!ctx || !ctx->initialized || !nonces || !aads || !inputs || !outputs || !tags)
        return -1;
    if (aad_len > DP_GCM_MAX_AAD_LEN || text_len > DP_GCM_MAX_TEXT_LEN)
        return -1;
    for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) {
        if ((active_mask & (uint16_t)(1u << i)) == 0) continue;
        if (!nonces[i] || (!aads[i] && aad_len != 0) ||
            (!inputs[i] && text_len != 0) || (!outputs[i] && text_len != 0) || !tags[i])
            return -1;
        /* The SIMD core reads input while producing output. Reject all overlap
         * rather than exposing backend-dependent in-place semantics. */
        if (ranges_overlap(inputs[i], text_len, outputs[i], text_len)) return -1;
    }
    return 0;
}

DP_VAES_TARGET static uint16_t crypt_mb16(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask, int decrypt,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES], size_t aad_len,
    const uint8_t *const inputs[DP_GCM_MB_LANES], size_t text_len,
    uint8_t *const outputs[DP_GCM_MB_LANES],
    const uint8_t *const in_tags[DP_GCM_MB_LANES],
    uint8_t *const out_tags[DP_GCM_MB_LANES]) {
    static const uint8_t zero16[16] = {0};
    uint8_t scratch_aad[DP_GCM_MB_LANES][DP_GCM_MAX_AAD_LEN];
    uint8_t scratch_in[DP_GCM_MB_LANES][DP_GCM_MAX_TEXT_LEN];
    uint8_t scratch_out[DP_GCM_MB_LANES][DP_GCM_MAX_TEXT_LEN];
    uint8_t scratch_tag[DP_GCM_MB_LANES][DP_GCM_TAG_LEN];
    uint8_t j0[DP_GCM_MB_LANES][16];
    uint8_t counter[DP_GCM_MB_LANES][16];
    uint8_t length_block[16];
    const uint8_t *lane_aad[DP_GCM_MB_LANES];
    const uint8_t *lane_in[DP_GCM_MB_LANES];
    uint8_t *lane_out[DP_GCM_MB_LANES];
    const uint8_t *lane_tag_in[DP_GCM_MB_LANES];
    uint8_t *lane_tag_out[DP_GCM_MB_LANES];
    __m512i h = broadcast128(ctx->h_reflected);
    __m512i y[4] = {_mm512_setzero_si512(), _mm512_setzero_si512(),
                    _mm512_setzero_si512(), _mm512_setzero_si512()};
    uint16_t success = active_mask;
    const int fixed_block240 = aad_len == 56u && text_len == 240u;

    memset(length_block, 0, sizeof(length_block));
    store_be64(length_block, (uint64_t)aad_len * 8u);
    store_be64(length_block + 8, (uint64_t)text_len * 8u);

    for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) {
        const int active = (active_mask & (uint16_t)(1u << i)) != 0;
        lane_aad[i] = active && aad_len ? aads[i] : scratch_aad[i];
        lane_in[i] = active && text_len ? inputs[i] : scratch_in[i];
        lane_out[i] = active && text_len ? outputs[i] : scratch_out[i];
        lane_tag_in[i] = active && decrypt ? in_tags[i] : zero16;
        lane_tag_out[i] = active && !decrypt ? out_tags[i] : scratch_tag[i];
        if (!active) {
            memset(scratch_aad[i], 0, sizeof(scratch_aad[i]));
            memset(scratch_in[i], 0, sizeof(scratch_in[i]));
        }
        memcpy(j0[i], active ? nonces[i] : zero16, DP_GCM_NONCE_LEN);
        store_be32(j0[i] + 12, 1u);
    }

    /* Generic GHASH AAD path. Block240 uses the folded fixed-size path below. */
    if (!fixed_block240) {
        for (size_t off = 0; off < aad_len; off += 16) {
            uint8_t partial[DP_GCM_MB_LANES][16];
            const uint8_t *block_ptrs[DP_GCM_MB_LANES];
            const size_t take = aad_len - off < 16 ? aad_len - off : 16;
            for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) {
                if (take == 16) block_ptrs[i] = lane_aad[i] + off;
                else {
                    memset(partial[i], 0, 16);
                    memcpy(partial[i], lane_aad[i] + off, take);
                    block_ptrs[i] = partial[i];
                }
            }
            for (unsigned g = 0; g < 4; ++g)
                y[g] = ghash_block4(y[g], h, block_ptrs + 4u * g);
        }
    }

    /* CTR transform, then GHASH ciphertext. */
    for (size_t off = 0, block_index = 0; off < text_len; off += 16, ++block_index) {
        uint8_t partial_in[DP_GCM_MB_LANES][16];
        uint8_t partial_ct[DP_GCM_MB_LANES][16];
        const uint8_t *in_ptrs[DP_GCM_MB_LANES];
        uint8_t *out_ptrs[DP_GCM_MB_LANES];
        const uint8_t *ct_ptrs[DP_GCM_MB_LANES];
        const size_t take = text_len - off < 16 ? text_len - off : 16;
        for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) {
            memcpy(counter[i], j0[i], 12);
            store_be32(counter[i] + 12, (uint32_t)block_index + 2u);
            if (take == 16) in_ptrs[i] = lane_in[i] + off;
            else {
                memset(partial_in[i], 0, 16);
                memcpy(partial_in[i], lane_in[i] + off, take);
                in_ptrs[i] = partial_in[i];
            }
            out_ptrs[i] = take == 16 ? lane_out[i] + off : partial_ct[i];
        }
        for (unsigned g = 0; g < 4; ++g) {
            const uint8_t *ctr_ptrs[4] = {counter[4u*g], counter[4u*g+1],
                                          counter[4u*g+2], counter[4u*g+3]};
            const uint8_t *group_in[4] = {in_ptrs[4u*g], in_ptrs[4u*g+1],
                                          in_ptrs[4u*g+2], in_ptrs[4u*g+3]};
            uint8_t *group_out[4] = {out_ptrs[4u*g], out_ptrs[4u*g+1],
                                     out_ptrs[4u*g+2], out_ptrs[4u*g+3]};
            __m512i stream = aes256_encrypt4(ctx, load4x128(ctr_ptrs));
            __m512i transformed = _mm512_xor_si512(load4x128(group_in), stream);
            store4x128(group_out, transformed);
        }
        if (take != 16) {
            for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i)
                memcpy(lane_out[i] + off, partial_ct[i], take);
        }
        for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) {
            /* GHASH always authenticates ciphertext. */
            if (decrypt) {
                if (take == 16) ct_ptrs[i] = lane_in[i] + off;
                else {
                    memset(partial_ct[i], 0, 16);
                    memcpy(partial_ct[i], lane_in[i] + off, take);
                    ct_ptrs[i] = partial_ct[i];
                }
            } else {
                if (take == 16) ct_ptrs[i] = lane_out[i] + off;
                else {
                    memset(partial_ct[i] + take, 0, 16 - take);
                    ct_ptrs[i] = partial_ct[i];
                }
            }
        }
        if (!fixed_block240) {
            for (unsigned g = 0; g < 4; ++g)
                y[g] = ghash_block4(y[g], h, ct_ptrs + 4u * g);
        }
    }

    if (fixed_block240) {
        for (unsigned g = 0; g < 4; ++g) {
            const uint8_t *aad_ptrs[4] = {
                lane_aad[4u*g], lane_aad[4u*g+1],
                lane_aad[4u*g+2], lane_aad[4u*g+3]};
            const uint8_t *ct_all[4] = {
                decrypt ? lane_in[4u*g] : lane_out[4u*g],
                decrypt ? lane_in[4u*g+1] : lane_out[4u*g+1],
                decrypt ? lane_in[4u*g+2] : lane_out[4u*g+2],
                decrypt ? lane_in[4u*g+3] : lane_out[4u*g+3]};
            y[g] = ghash_block240_fixed4(ctx, aad_ptrs, ct_all, length_block);
        }
    } else {
        const uint8_t *length_ptrs[4] = {length_block, length_block,
                                         length_block, length_block};
        for (unsigned g = 0; g < 4; ++g)
            y[g] = ghash_block4(y[g], h, length_ptrs);
    }

    for (unsigned g = 0; g < 4; ++g) {
        const uint8_t *j0_ptrs[4] = {j0[4u*g], j0[4u*g+1], j0[4u*g+2], j0[4u*g+3]};
        uint8_t tag_calc[4][16];
        uint8_t *tag_ptrs[4] = {tag_calc[0], tag_calc[1], tag_calc[2], tag_calc[3]};
        __m512i tagv = _mm512_xor_si512(aes256_encrypt4(ctx, load4x128(j0_ptrs)),
                                        reflect128x4(y[g]));
        store4x128(tag_ptrs, tagv);
        for (unsigned l = 0; l < 4; ++l) {
            const unsigned i = 4u * g + l;
            if ((active_mask & (uint16_t)(1u << i)) == 0) continue;
            if (decrypt) {
                if (CRYPTO_memcmp(tag_calc[l], lane_tag_in[i], DP_GCM_TAG_LEN) != 0) {
                    success &= (uint16_t)~(1u << i);
                    OPENSSL_cleanse(lane_out[i], text_len);
                }
            } else {
                memcpy(lane_tag_out[i], tag_calc[l], DP_GCM_TAG_LEN);
            }
        }
        OPENSSL_cleanse(tag_calc, sizeof(tag_calc));
    }

    OPENSSL_cleanse(scratch_aad, sizeof(scratch_aad));
    OPENSSL_cleanse(scratch_in, sizeof(scratch_in));
    OPENSSL_cleanse(scratch_out, sizeof(scratch_out));
    OPENSSL_cleanse(scratch_tag, sizeof(scratch_tag));
    OPENSSL_cleanse(j0, sizeof(j0));
    OPENSSL_cleanse(counter, sizeof(counter));
    return success;
}

/* Full-mask fixed-size Block240 path.
 *
 * Unlike crypt_mb16(), this path has no inactive-lane scratch arrays and no
 * generic partial-block machinery. CTR encryption/decryption and folded GHASH
 * are fused: ciphertext is authenticated while it is still in a ZMM register,
 * so the 240-byte body is not read a second time. AES-256 round keys are
 * broadcast once per 16-packet call and reused for all four groups. */
DP_VAES_TARGET static uint16_t crypt_block240_full16(
    const dp_gcm_mb_key_t *ctx, int decrypt,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const inputs[DP_GCM_MB_LANES],
    uint8_t *const outputs[DP_GCM_MB_LANES],
    const uint8_t *const in_tags[DP_GCM_MB_LANES],
    uint8_t *const out_tags[DP_GCM_MB_LANES]) {
    static const __mmask16 counter_dword_mask = (__mmask16)0x8888u;
    const __m512i counter_one_be = _mm512_set1_epi32(0x01000000);
    uint8_t j0[DP_GCM_MB_LANES][16];
    uint8_t aad_tail[4][16];
    uint8_t length_block[16] = {0};
    uint16_t success = UINT16_MAX;

    const __m512i k0  = broadcast128(ctx->round_keys[0]);
    const __m512i k1  = broadcast128(ctx->round_keys[1]);
    const __m512i k2  = broadcast128(ctx->round_keys[2]);
    const __m512i k3  = broadcast128(ctx->round_keys[3]);
    const __m512i k4  = broadcast128(ctx->round_keys[4]);
    const __m512i k5  = broadcast128(ctx->round_keys[5]);
    const __m512i k6  = broadcast128(ctx->round_keys[6]);
    const __m512i k7  = broadcast128(ctx->round_keys[7]);
    const __m512i k8  = broadcast128(ctx->round_keys[8]);
    const __m512i k9  = broadcast128(ctx->round_keys[9]);
    const __m512i k10 = broadcast128(ctx->round_keys[10]);
    const __m512i k11 = broadcast128(ctx->round_keys[11]);
    const __m512i k12 = broadcast128(ctx->round_keys[12]);
    const __m512i k13 = broadcast128(ctx->round_keys[13]);
    const __m512i k14 = broadcast128(ctx->round_keys[14]);

#define DP_AES256_ENCRYPT4_PRELOADED(V) do { \
    (V) = _mm512_xor_si512((V), k0); \
    (V) = _mm512_aesenc_epi128((V), k1); \
    (V) = _mm512_aesenc_epi128((V), k2); \
    (V) = _mm512_aesenc_epi128((V), k3); \
    (V) = _mm512_aesenc_epi128((V), k4); \
    (V) = _mm512_aesenc_epi128((V), k5); \
    (V) = _mm512_aesenc_epi128((V), k6); \
    (V) = _mm512_aesenc_epi128((V), k7); \
    (V) = _mm512_aesenc_epi128((V), k8); \
    (V) = _mm512_aesenc_epi128((V), k9); \
    (V) = _mm512_aesenc_epi128((V), k10); \
    (V) = _mm512_aesenc_epi128((V), k11); \
    (V) = _mm512_aesenc_epi128((V), k12); \
    (V) = _mm512_aesenc_epi128((V), k13); \
    (V) = _mm512_aesenclast_epi128((V), k14); \
} while (0)

    store_be64(length_block, UINT64_C(56) * 8u);
    store_be64(length_block + 8, UINT64_C(240) * 8u);
    for (unsigned lane = 0; lane < DP_GCM_MB_LANES; ++lane) {
        memcpy(j0[lane], nonces[lane], DP_GCM_NONCE_LEN);
        store_be32(j0[lane] + 12, 1u);
    }

    for (unsigned group = 0; group < 4; ++group) {
        const unsigned base = group * 4u;
        const uint8_t *j0_ptrs[4] = {
            j0[base], j0[base + 1u], j0[base + 2u], j0[base + 3u]};
        __m512i j0v = load4x128(j0_ptrs);
        __m512i tag_pad = j0v;
        __m512i ctr;
        __m512i acc_lo = _mm512_setzero_si512();
        __m512i acc_hi = _mm512_setzero_si512();

        DP_AES256_ENCRYPT4_PRELOADED(tag_pad);
        ctr = _mm512_mask_add_epi32(j0v, counter_dword_mask, j0v,
                                    counter_one_be); /* inc32(J0) */

        /* AAD blocks 0..2: H^20, H^19, H^18. */
        for (unsigned block = 0; block < 3; ++block) {
            const uint8_t *ptrs[4] = {
                aads[base] + block * 16u,
                aads[base + 1u] + block * 16u,
                aads[base + 2u] + block * 16u,
                aads[base + 3u] + block * 16u};
            __m512i lo, hi;
            __m512i x = reflect128x4(load4x128(ptrs));
            __m512i hp = broadcast128(ctx->h_powers_reflected[19u - block]);
            gf_product128x4(x, hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        /* Zero-padded final eight AAD bytes: H^17. */
        for (unsigned lane = 0; lane < 4; ++lane) {
            memset(aad_tail[lane], 0, 16);
            memcpy(aad_tail[lane], aads[base + lane] + 48, 8);
        }
        {
            const uint8_t *ptrs[4] = {
                aad_tail[0], aad_tail[1], aad_tail[2], aad_tail[3]};
            __m512i lo, hi;
            __m512i x = reflect128x4(load4x128(ptrs));
            __m512i hp = broadcast128(ctx->h_powers_reflected[16]);
            gf_product128x4(x, hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        /* Fifteen full text blocks. Ciphertext block b carries H^(16-b). */
        for (unsigned block = 0; block < 15; ++block) {
            const size_t off = (size_t)block * 16u;
            const uint8_t *in_ptrs[4] = {
                inputs[base] + off, inputs[base + 1u] + off,
                inputs[base + 2u] + off, inputs[base + 3u] + off};
            uint8_t *out_ptrs[4] = {
                outputs[base] + off, outputs[base + 1u] + off,
                outputs[base + 2u] + off, outputs[base + 3u] + off};
            __m512i stream = ctr;
            __m512i inputv = load4x128(in_ptrs);
            __m512i transformed;
            __m512i ciphertextv;
            __m512i lo, hi;
            __m512i hp;

            DP_AES256_ENCRYPT4_PRELOADED(stream);
            transformed = _mm512_xor_si512(inputv, stream);
            store4x128(out_ptrs, transformed);
            ciphertextv = decrypt ? inputv : transformed;
            hp = broadcast128(ctx->h_powers_reflected[15u - block]);
            gf_product128x4(reflect128x4(ciphertextv), hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
            ctr = _mm512_mask_add_epi32(ctr, counter_dword_mask, ctr,
                                        counter_one_be);
        }

        /* Length block: H^1. */
        {
            __m512i lo, hi;
            __m512i x = reflect128x4(broadcast128(length_block));
            __m512i hp = broadcast128(ctx->h_powers_reflected[0]);
            gf_product128x4(x, hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        {
            __m512i y = gf_reduce128x4(acc_lo, acc_hi);
            __m512i calculated = _mm512_xor_si512(tag_pad, reflect128x4(y));
            if (!decrypt) {
                uint8_t *tag_ptrs[4] = {
                    out_tags[base], out_tags[base + 1u],
                    out_tags[base + 2u], out_tags[base + 3u]};
                store4x128(tag_ptrs, calculated);
            } else {
                const uint8_t *tag_ptrs[4] = {
                    in_tags[base], in_tags[base + 1u],
                    in_tags[base + 2u], in_tags[base + 3u]};
                const __mmask64 equal_bytes =
                    _mm512_cmpeq_epi8_mask(calculated, load4x128(tag_ptrs));
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const uint16_t lane_equal =
                        (uint16_t)(equal_bytes >> (lane * 16u));
                    if (lane_equal != UINT16_MAX) {
                        const unsigned absolute_lane = base + lane;
                        success &= (uint16_t)~(UINT16_C(1) << absolute_lane);
                        OPENSSL_cleanse(outputs[absolute_lane], 240u);
                    }
                }
            }
        }
    }

    OPENSSL_cleanse(j0, sizeof(j0));
    OPENSSL_cleanse(aad_tail, sizeof(aad_tail));
#undef DP_AES256_ENCRYPT4_PRELOADED
    return success;
}


/* Pairwise fixed-size schedule: two independent four-packet ZMM groups are
 * advanced round-by-round. The serial reference completes one group before
 * starting the next; this variant exposes twice the independent AES/GHASH work
 * to the out-of-order core while retaining the same 16-lane API and bytes. */
DP_VAES_TARGET static uint16_t crypt_block240_pairwise16(
    const dp_gcm_mb_key_t *ctx, int decrypt,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const inputs[DP_GCM_MB_LANES],
    uint8_t *const outputs[DP_GCM_MB_LANES],
    const uint8_t *const in_tags[DP_GCM_MB_LANES],
    uint8_t *const out_tags[DP_GCM_MB_LANES]) {
    static const __mmask16 counter_dword_mask = (__mmask16)0x8888u;
    const __m512i counter_one_be = _mm512_set1_epi32(0x01000000);
    uint8_t j0[DP_GCM_MB_LANES][16];
    uint8_t aad_tail[8][16];
    uint8_t length_block[16] = {0};
    uint16_t success = UINT16_MAX;

    const __m512i k0  = broadcast128(ctx->round_keys[0]);
    const __m512i k1  = broadcast128(ctx->round_keys[1]);
    const __m512i k2  = broadcast128(ctx->round_keys[2]);
    const __m512i k3  = broadcast128(ctx->round_keys[3]);
    const __m512i k4  = broadcast128(ctx->round_keys[4]);
    const __m512i k5  = broadcast128(ctx->round_keys[5]);
    const __m512i k6  = broadcast128(ctx->round_keys[6]);
    const __m512i k7  = broadcast128(ctx->round_keys[7]);
    const __m512i k8  = broadcast128(ctx->round_keys[8]);
    const __m512i k9  = broadcast128(ctx->round_keys[9]);
    const __m512i k10 = broadcast128(ctx->round_keys[10]);
    const __m512i k11 = broadcast128(ctx->round_keys[11]);
    const __m512i k12 = broadcast128(ctx->round_keys[12]);
    const __m512i k13 = broadcast128(ctx->round_keys[13]);
    const __m512i k14 = broadcast128(ctx->round_keys[14]);

#define DP_AES256_ENCRYPT_PAIR_PRELOADED(V0, V1) do { \
    (V0) = _mm512_xor_si512((V0), k0); \
    (V1) = _mm512_xor_si512((V1), k0); \
    (V0) = _mm512_aesenc_epi128((V0), k1); \
    (V1) = _mm512_aesenc_epi128((V1), k1); \
    (V0) = _mm512_aesenc_epi128((V0), k2); \
    (V1) = _mm512_aesenc_epi128((V1), k2); \
    (V0) = _mm512_aesenc_epi128((V0), k3); \
    (V1) = _mm512_aesenc_epi128((V1), k3); \
    (V0) = _mm512_aesenc_epi128((V0), k4); \
    (V1) = _mm512_aesenc_epi128((V1), k4); \
    (V0) = _mm512_aesenc_epi128((V0), k5); \
    (V1) = _mm512_aesenc_epi128((V1), k5); \
    (V0) = _mm512_aesenc_epi128((V0), k6); \
    (V1) = _mm512_aesenc_epi128((V1), k6); \
    (V0) = _mm512_aesenc_epi128((V0), k7); \
    (V1) = _mm512_aesenc_epi128((V1), k7); \
    (V0) = _mm512_aesenc_epi128((V0), k8); \
    (V1) = _mm512_aesenc_epi128((V1), k8); \
    (V0) = _mm512_aesenc_epi128((V0), k9); \
    (V1) = _mm512_aesenc_epi128((V1), k9); \
    (V0) = _mm512_aesenc_epi128((V0), k10); \
    (V1) = _mm512_aesenc_epi128((V1), k10); \
    (V0) = _mm512_aesenc_epi128((V0), k11); \
    (V1) = _mm512_aesenc_epi128((V1), k11); \
    (V0) = _mm512_aesenc_epi128((V0), k12); \
    (V1) = _mm512_aesenc_epi128((V1), k12); \
    (V0) = _mm512_aesenc_epi128((V0), k13); \
    (V1) = _mm512_aesenc_epi128((V1), k13); \
    (V0) = _mm512_aesenclast_epi128((V0), k14); \
    (V1) = _mm512_aesenclast_epi128((V1), k14); \
} while (0)

    store_be64(length_block, UINT64_C(56) * 8u);
    store_be64(length_block + 8, UINT64_C(240) * 8u);
    for (unsigned lane = 0; lane < DP_GCM_MB_LANES; ++lane) {
        memcpy(j0[lane], nonces[lane], DP_GCM_NONCE_LEN);
        store_be32(j0[lane] + 12, 1u);
    }

    for (unsigned pair = 0; pair < 2; ++pair) {
        const unsigned base0 = pair * 8u;
        const unsigned base1 = base0 + 4u;
        const uint8_t *j0_ptrs0[4] = {
            j0[base0], j0[base0 + 1u], j0[base0 + 2u], j0[base0 + 3u]};
        const uint8_t *j0_ptrs1[4] = {
            j0[base1], j0[base1 + 1u], j0[base1 + 2u], j0[base1 + 3u]};
        __m512i j0v0 = load4x128(j0_ptrs0);
        __m512i j0v1 = load4x128(j0_ptrs1);
        __m512i tag_pad0 = j0v0;
        __m512i tag_pad1 = j0v1;
        __m512i ctr0, ctr1;
        __m512i acc_lo0 = _mm512_setzero_si512();
        __m512i acc_hi0 = _mm512_setzero_si512();
        __m512i acc_lo1 = _mm512_setzero_si512();
        __m512i acc_hi1 = _mm512_setzero_si512();

        DP_AES256_ENCRYPT_PAIR_PRELOADED(tag_pad0, tag_pad1);
        ctr0 = _mm512_mask_add_epi32(j0v0, counter_dword_mask, j0v0,
                                     counter_one_be);
        ctr1 = _mm512_mask_add_epi32(j0v1, counter_dword_mask, j0v1,
                                     counter_one_be);

        for (unsigned block = 0; block < 3; ++block) {
            const uint8_t *ptrs0[4] = {
                aads[base0] + block * 16u,
                aads[base0 + 1u] + block * 16u,
                aads[base0 + 2u] + block * 16u,
                aads[base0 + 3u] + block * 16u};
            const uint8_t *ptrs1[4] = {
                aads[base1] + block * 16u,
                aads[base1 + 1u] + block * 16u,
                aads[base1 + 2u] + block * 16u,
                aads[base1 + 3u] + block * 16u};
            __m512i lo0, hi0, lo1, hi1;
            const __m512i hp =
                broadcast128(ctx->h_powers_reflected[19u - block]);
            gf_product128x4(reflect128x4(load4x128(ptrs0)), hp, &lo0, &hi0);
            gf_product128x4(reflect128x4(load4x128(ptrs1)), hp, &lo1, &hi1);
            acc_lo0 = _mm512_xor_si512(acc_lo0, lo0);
            acc_hi0 = _mm512_xor_si512(acc_hi0, hi0);
            acc_lo1 = _mm512_xor_si512(acc_lo1, lo1);
            acc_hi1 = _mm512_xor_si512(acc_hi1, hi1);
        }

        for (unsigned lane = 0; lane < 8; ++lane) {
            memset(aad_tail[lane], 0, 16);
            memcpy(aad_tail[lane], aads[base0 + lane] + 48, 8);
        }
        {
            const uint8_t *ptrs0[4] = {
                aad_tail[0], aad_tail[1], aad_tail[2], aad_tail[3]};
            const uint8_t *ptrs1[4] = {
                aad_tail[4], aad_tail[5], aad_tail[6], aad_tail[7]};
            __m512i lo0, hi0, lo1, hi1;
            const __m512i hp = broadcast128(ctx->h_powers_reflected[16]);
            gf_product128x4(reflect128x4(load4x128(ptrs0)), hp, &lo0, &hi0);
            gf_product128x4(reflect128x4(load4x128(ptrs1)), hp, &lo1, &hi1);
            acc_lo0 = _mm512_xor_si512(acc_lo0, lo0);
            acc_hi0 = _mm512_xor_si512(acc_hi0, hi0);
            acc_lo1 = _mm512_xor_si512(acc_lo1, lo1);
            acc_hi1 = _mm512_xor_si512(acc_hi1, hi1);
        }

        for (unsigned block = 0; block < 15; ++block) {
            const size_t off = (size_t)block * 16u;
            const uint8_t *in_ptrs0[4] = {
                inputs[base0] + off, inputs[base0 + 1u] + off,
                inputs[base0 + 2u] + off, inputs[base0 + 3u] + off};
            const uint8_t *in_ptrs1[4] = {
                inputs[base1] + off, inputs[base1 + 1u] + off,
                inputs[base1 + 2u] + off, inputs[base1 + 3u] + off};
            uint8_t *out_ptrs0[4] = {
                outputs[base0] + off, outputs[base0 + 1u] + off,
                outputs[base0 + 2u] + off, outputs[base0 + 3u] + off};
            uint8_t *out_ptrs1[4] = {
                outputs[base1] + off, outputs[base1 + 1u] + off,
                outputs[base1 + 2u] + off, outputs[base1 + 3u] + off};
            __m512i stream0 = ctr0;
            __m512i stream1 = ctr1;
            __m512i inputv0 = load4x128(in_ptrs0);
            __m512i inputv1 = load4x128(in_ptrs1);
            __m512i transformed0, transformed1;
            __m512i ciphertextv0, ciphertextv1;
            __m512i lo0, hi0, lo1, hi1;
            const __m512i hp =
                broadcast128(ctx->h_powers_reflected[15u - block]);

            DP_AES256_ENCRYPT_PAIR_PRELOADED(stream0, stream1);
            transformed0 = _mm512_xor_si512(inputv0, stream0);
            transformed1 = _mm512_xor_si512(inputv1, stream1);
            store4x128(out_ptrs0, transformed0);
            store4x128(out_ptrs1, transformed1);
            ciphertextv0 = decrypt ? inputv0 : transformed0;
            ciphertextv1 = decrypt ? inputv1 : transformed1;
            gf_product128x4(reflect128x4(ciphertextv0), hp, &lo0, &hi0);
            gf_product128x4(reflect128x4(ciphertextv1), hp, &lo1, &hi1);
            acc_lo0 = _mm512_xor_si512(acc_lo0, lo0);
            acc_hi0 = _mm512_xor_si512(acc_hi0, hi0);
            acc_lo1 = _mm512_xor_si512(acc_lo1, lo1);
            acc_hi1 = _mm512_xor_si512(acc_hi1, hi1);
            ctr0 = _mm512_mask_add_epi32(ctr0, counter_dword_mask, ctr0,
                                         counter_one_be);
            ctr1 = _mm512_mask_add_epi32(ctr1, counter_dword_mask, ctr1,
                                         counter_one_be);
        }

        {
            __m512i lo0, hi0, lo1, hi1;
            const __m512i x = reflect128x4(broadcast128(length_block));
            const __m512i hp = broadcast128(ctx->h_powers_reflected[0]);
            gf_product128x4(x, hp, &lo0, &hi0);
            gf_product128x4(x, hp, &lo1, &hi1);
            acc_lo0 = _mm512_xor_si512(acc_lo0, lo0);
            acc_hi0 = _mm512_xor_si512(acc_hi0, hi0);
            acc_lo1 = _mm512_xor_si512(acc_lo1, lo1);
            acc_hi1 = _mm512_xor_si512(acc_hi1, hi1);
        }

        {
            const __m512i y0 = gf_reduce128x4(acc_lo0, acc_hi0);
            const __m512i y1 = gf_reduce128x4(acc_lo1, acc_hi1);
            const __m512i calculated0 =
                _mm512_xor_si512(tag_pad0, reflect128x4(y0));
            const __m512i calculated1 =
                _mm512_xor_si512(tag_pad1, reflect128x4(y1));
            if (!decrypt) {
                uint8_t *tag_ptrs0[4] = {
                    out_tags[base0], out_tags[base0 + 1u],
                    out_tags[base0 + 2u], out_tags[base0 + 3u]};
                uint8_t *tag_ptrs1[4] = {
                    out_tags[base1], out_tags[base1 + 1u],
                    out_tags[base1 + 2u], out_tags[base1 + 3u]};
                store4x128(tag_ptrs0, calculated0);
                store4x128(tag_ptrs1, calculated1);
            } else {
                const uint8_t *tag_ptrs0[4] = {
                    in_tags[base0], in_tags[base0 + 1u],
                    in_tags[base0 + 2u], in_tags[base0 + 3u]};
                const uint8_t *tag_ptrs1[4] = {
                    in_tags[base1], in_tags[base1 + 1u],
                    in_tags[base1 + 2u], in_tags[base1 + 3u]};
                const __mmask64 equal0 =
                    _mm512_cmpeq_epi8_mask(calculated0, load4x128(tag_ptrs0));
                const __mmask64 equal1 =
                    _mm512_cmpeq_epi8_mask(calculated1, load4x128(tag_ptrs1));
                for (unsigned lane = 0; lane < 4; ++lane) {
                    if ((uint16_t)(equal0 >> (lane * 16u)) != UINT16_MAX) {
                        const unsigned absolute_lane = base0 + lane;
                        success &= (uint16_t)~(UINT16_C(1) << absolute_lane);
                        OPENSSL_cleanse(outputs[absolute_lane], 240u);
                    }
                    if ((uint16_t)(equal1 >> (lane * 16u)) != UINT16_MAX) {
                        const unsigned absolute_lane = base1 + lane;
                        success &= (uint16_t)~(UINT16_C(1) << absolute_lane);
                        OPENSSL_cleanse(outputs[absolute_lane], 240u);
                    }
                }
            }
        }
    }

    OPENSSL_cleanse(j0, sizeof(j0));
    OPENSSL_cleanse(aad_tail, sizeof(aad_tail));
#undef DP_AES256_ENCRYPT_PAIR_PRELOADED
    return success;
}


/* Round 15 full-mask fixed-wire receive kernel. Constant AAD blocks 0 and 1
 * are broadcast directly. AAD block 2 and the eight-byte tail are assembled
 * from the immutable template plus the packet's sequence/timestamp header.
 * Ciphertext, tag and plaintext addresses are derived from base+stride rather
 * than materialized as five separate 16-entry pointer arrays. */
DP_VAES_TARGET static uint16_t crypt_block240_packed_full16(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t nonce_prefix[4],
    const uint8_t aad_template[56],
    const uint8_t *packet_base,
    size_t packet_stride,
    size_t ciphertext_offset,
    size_t tag_offset,
    uint8_t *plaintext_base,
    size_t plaintext_stride) {
    static const __mmask16 counter_dword_mask = (__mmask16)0x8888u;
    const __m512i counter_one_be = _mm512_set1_epi32(0x01000000);
    uint8_t j0[DP_GCM_MB_LANES][16];
    uint8_t aad_dynamic[4][16];
    uint8_t aad_tail[4][16];
    uint8_t length_block[16] = {0};
    uint16_t success = UINT16_MAX;

    const __m512i k0  = broadcast128(ctx->round_keys[0]);
    const __m512i k1  = broadcast128(ctx->round_keys[1]);
    const __m512i k2  = broadcast128(ctx->round_keys[2]);
    const __m512i k3  = broadcast128(ctx->round_keys[3]);
    const __m512i k4  = broadcast128(ctx->round_keys[4]);
    const __m512i k5  = broadcast128(ctx->round_keys[5]);
    const __m512i k6  = broadcast128(ctx->round_keys[6]);
    const __m512i k7  = broadcast128(ctx->round_keys[7]);
    const __m512i k8  = broadcast128(ctx->round_keys[8]);
    const __m512i k9  = broadcast128(ctx->round_keys[9]);
    const __m512i k10 = broadcast128(ctx->round_keys[10]);
    const __m512i k11 = broadcast128(ctx->round_keys[11]);
    const __m512i k12 = broadcast128(ctx->round_keys[12]);
    const __m512i k13 = broadcast128(ctx->round_keys[13]);
    const __m512i k14 = broadcast128(ctx->round_keys[14]);

#define DP_AES256_ENCRYPT4_PACKED(V) do { \
    (V) = _mm512_xor_si512((V), k0); \
    (V) = _mm512_aesenc_epi128((V), k1); \
    (V) = _mm512_aesenc_epi128((V), k2); \
    (V) = _mm512_aesenc_epi128((V), k3); \
    (V) = _mm512_aesenc_epi128((V), k4); \
    (V) = _mm512_aesenc_epi128((V), k5); \
    (V) = _mm512_aesenc_epi128((V), k6); \
    (V) = _mm512_aesenc_epi128((V), k7); \
    (V) = _mm512_aesenc_epi128((V), k8); \
    (V) = _mm512_aesenc_epi128((V), k9); \
    (V) = _mm512_aesenc_epi128((V), k10); \
    (V) = _mm512_aesenc_epi128((V), k11); \
    (V) = _mm512_aesenc_epi128((V), k12); \
    (V) = _mm512_aesenc_epi128((V), k13); \
    (V) = _mm512_aesenclast_epi128((V), k14); \
} while (0)

    store_be64(length_block, UINT64_C(56) * 8u);
    store_be64(length_block + 8, UINT64_C(240) * 8u);
    for (unsigned lane = 0; lane < DP_GCM_MB_LANES; ++lane) {
        const uint8_t *packet = packet_base + (size_t)lane * packet_stride;
        memcpy(j0[lane], nonce_prefix, 4u);
        /* Sequence is already the exact little-endian eight-byte encoding
         * required by the protocol nonce and AAD. */
        memcpy(j0[lane] + 4u, packet, 8u);
        store_be32(j0[lane] + 12u, 1u);
    }

    for (unsigned group = 0; group < 4; ++group) {
        const unsigned base = group * 4u;
        const uint8_t *j0_ptrs[4] = {
            j0[base], j0[base + 1u], j0[base + 2u], j0[base + 3u]};
        __m512i j0v = load4x128(j0_ptrs);
        __m512i tag_pad = j0v;
        __m512i ctr;
        __m512i acc_lo = _mm512_setzero_si512();
        __m512i acc_hi = _mm512_setzero_si512();

        DP_AES256_ENCRYPT4_PACKED(tag_pad);
        ctr = _mm512_mask_add_epi32(j0v, counter_dword_mask, j0v,
                                    counter_one_be);

        /* AAD blocks 0 and 1 are session constants for every lane. */
        for (unsigned block = 0; block < 2; ++block) {
            __m512i lo, hi;
            const __m512i x = reflect128x4(
                broadcast128(aad_template + (size_t)block * 16u));
            const __m512i hp =
                broadcast128(ctx->h_powers_reflected[19u - block]);
            gf_product128x4(x, hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        /* AAD block 2: template[32..35] || sequence[0..7] ||
         * timestamp[0..3]. */
        for (unsigned lane = 0; lane < 4; ++lane) {
            const uint8_t *packet =
                packet_base + (size_t)(base + lane) * packet_stride;
            memcpy(aad_dynamic[lane], aad_template + 32u, 4u);
            memcpy(aad_dynamic[lane] + 4u, packet, 8u);
            memcpy(aad_dynamic[lane] + 12u, packet + 8u, 4u);
        }
        {
            const uint8_t *ptrs[4] = {
                aad_dynamic[0], aad_dynamic[1],
                aad_dynamic[2], aad_dynamic[3]};
            __m512i lo, hi;
            const __m512i hp = broadcast128(ctx->h_powers_reflected[17]);
            gf_product128x4(reflect128x4(load4x128(ptrs)), hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        /* Final eight AAD bytes: timestamp[4..7] || template[52..55],
         * followed by the GCM zero padding. */
        for (unsigned lane = 0; lane < 4; ++lane) {
            const uint8_t *packet =
                packet_base + (size_t)(base + lane) * packet_stride;
            memset(aad_tail[lane], 0, 16u);
            memcpy(aad_tail[lane], packet + 12u, 4u);
            memcpy(aad_tail[lane] + 4u, aad_template + 52u, 4u);
        }
        {
            const uint8_t *ptrs[4] = {
                aad_tail[0], aad_tail[1], aad_tail[2], aad_tail[3]};
            __m512i lo, hi;
            const __m512i hp = broadcast128(ctx->h_powers_reflected[16]);
            gf_product128x4(reflect128x4(load4x128(ptrs)), hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        for (unsigned block = 0; block < 15; ++block) {
            const size_t off = (size_t)block * 16u;
            const uint8_t *in_ptrs[4];
            uint8_t *out_ptrs[4];
            for (unsigned lane = 0; lane < 4; ++lane) {
                const size_t absolute = (size_t)(base + lane);
                in_ptrs[lane] = packet_base + absolute * packet_stride +
                                ciphertext_offset + off;
                out_ptrs[lane] = plaintext_base + absolute * plaintext_stride + off;
            }
            __m512i stream = ctr;
            const __m512i inputv = load4x128(in_ptrs);
            __m512i transformed;
            __m512i lo, hi;
            const __m512i hp =
                broadcast128(ctx->h_powers_reflected[15u - block]);

            DP_AES256_ENCRYPT4_PACKED(stream);
            transformed = _mm512_xor_si512(inputv, stream);
            store4x128(out_ptrs, transformed);
            gf_product128x4(reflect128x4(inputv), hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
            ctr = _mm512_mask_add_epi32(ctr, counter_dword_mask, ctr,
                                        counter_one_be);
        }

        {
            __m512i lo, hi;
            const __m512i x = reflect128x4(broadcast128(length_block));
            const __m512i hp = broadcast128(ctx->h_powers_reflected[0]);
            gf_product128x4(x, hp, &lo, &hi);
            acc_lo = _mm512_xor_si512(acc_lo, lo);
            acc_hi = _mm512_xor_si512(acc_hi, hi);
        }

        {
            const __m512i y = gf_reduce128x4(acc_lo, acc_hi);
            const __m512i calculated =
                _mm512_xor_si512(tag_pad, reflect128x4(y));
            const uint8_t *tag_ptrs[4];
            for (unsigned lane = 0; lane < 4; ++lane) {
                const size_t absolute = (size_t)(base + lane);
                tag_ptrs[lane] = packet_base + absolute * packet_stride +
                                 tag_offset;
            }
            const __mmask64 equal_bytes =
                _mm512_cmpeq_epi8_mask(calculated, load4x128(tag_ptrs));
            for (unsigned lane = 0; lane < 4; ++lane) {
                const uint16_t lane_equal =
                    (uint16_t)(equal_bytes >> (lane * 16u));
                if (lane_equal != UINT16_MAX) {
                    const unsigned absolute = base + lane;
                    success &= (uint16_t)~(UINT16_C(1) << absolute);
                    OPENSSL_cleanse(
                        plaintext_base + (size_t)absolute * plaintext_stride,
                        240u);
                }
            }
        }
    }

    OPENSSL_cleanse(j0, sizeof(j0));
    OPENSSL_cleanse(aad_dynamic, sizeof(aad_dynamic));
    OPENSSL_cleanse(aad_tail, sizeof(aad_tail));
#undef DP_AES256_ENCRYPT4_PACKED
    return success;
}

uint16_t dp_gcm_mb16_decrypt_block240_packed_trusted(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t nonce_prefix[4],
    const uint8_t aad_template[56],
    const uint8_t *packet_base,
    size_t packet_stride,
    size_t ciphertext_offset,
    size_t tag_offset,
    uint8_t *plaintext_base,
    size_t plaintext_stride) {
    if (!ctx || !ctx->initialized || !nonce_prefix || !aad_template ||
        !packet_base || !plaintext_base || packet_stride < tag_offset + 16u ||
        plaintext_stride < 240u)
        return 0u;
    return crypt_block240_packed_full16(
        ctx, nonce_prefix, aad_template, packet_base, packet_stride,
        ciphertext_offset, tag_offset, plaintext_base, plaintext_stride);
}

uint16_t dp_gcm_mb16_encrypt_block240(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const plaintexts[DP_GCM_MB_LANES],
    uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    uint8_t *const tags[DP_GCM_MB_LANES]) {
    const void *tag_view[DP_GCM_MB_LANES];
    if (!dp_gcm_mb16_available()) return 0;
    for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) tag_view[i] = tags ? tags[i] : NULL;
    if (validate_inputs(ctx, active_mask, nonces, aads, 56u, plaintexts, 240u,
                        ciphertexts, tag_view) != 0) return 0;
    if (active_mask == UINT16_MAX) {
        if (ctx->block240_schedule == DP_GCM_BLOCK240_PAIRWISE8)
            return crypt_block240_pairwise16(ctx, 0, nonces, aads, plaintexts,
                                             ciphertexts, NULL, tags);
        return crypt_block240_full16(ctx, 0, nonces, aads, plaintexts,
                                     ciphertexts, NULL, tags);
    }
    return crypt_mb16(ctx, active_mask, 0, nonces, aads, 56u, plaintexts, 240u,
                      ciphertexts, NULL, tags);
}

uint16_t dp_gcm_mb16_decrypt_block240(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    const uint8_t *const tags[DP_GCM_MB_LANES],
    uint8_t *const plaintexts[DP_GCM_MB_LANES]) {
    const void *tag_view[DP_GCM_MB_LANES];
    if (!dp_gcm_mb16_available()) return 0;
    for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) tag_view[i] = tags ? tags[i] : NULL;
    if (validate_inputs(ctx, active_mask, nonces, aads, 56u, ciphertexts, 240u,
                        plaintexts, tag_view) != 0) return 0;
    if (active_mask == UINT16_MAX) {
        if (ctx->block240_schedule == DP_GCM_BLOCK240_PAIRWISE8)
            return crypt_block240_pairwise16(ctx, 1, nonces, aads, ciphertexts,
                                             plaintexts, tags, NULL);
        return crypt_block240_full16(ctx, 1, nonces, aads, ciphertexts,
                                     plaintexts, tags, NULL);
    }
    return crypt_mb16(ctx, active_mask, 1, nonces, aads, 56u, ciphertexts, 240u,
                      plaintexts, tags, NULL);
}

uint16_t dp_gcm_mb16_encrypt_block240_prevalidated(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const plaintexts[DP_GCM_MB_LANES],
    uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    uint8_t *const tags[DP_GCM_MB_LANES]) {
    if (!ctx || !ctx->initialized || !nonces || !aads || !plaintexts ||
        !ciphertexts || !tags)
        return 0u;
    if (ctx->block240_schedule == DP_GCM_BLOCK240_PAIRWISE8)
        return crypt_block240_pairwise16(ctx, 0, nonces, aads, plaintexts,
                                         ciphertexts, NULL, tags);
    return crypt_block240_full16(ctx, 0, nonces, aads, plaintexts,
                                 ciphertexts, NULL, tags);
}

uint16_t dp_gcm_mb16_decrypt_block240_prevalidated(
    const dp_gcm_mb_key_t *ctx,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES],
    const uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    const uint8_t *const tags[DP_GCM_MB_LANES],
    uint8_t *const plaintexts[DP_GCM_MB_LANES]) {
    if (!ctx || !ctx->initialized || !nonces || !aads || !ciphertexts ||
        !tags || !plaintexts)
        return 0u;
    if (ctx->block240_schedule == DP_GCM_BLOCK240_PAIRWISE8)
        return crypt_block240_pairwise16(ctx, 1, nonces, aads, ciphertexts,
                                         plaintexts, tags, NULL);
    return crypt_block240_full16(ctx, 1, nonces, aads, ciphertexts,
                                 plaintexts, tags, NULL);
}

uint16_t dp_gcm_mb16_encrypt(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES], size_t aad_len,
    const uint8_t *const plaintexts[DP_GCM_MB_LANES], size_t text_len,
    uint8_t *const ciphertexts[DP_GCM_MB_LANES],
    uint8_t *const tags[DP_GCM_MB_LANES]) {
    const void *tag_view[DP_GCM_MB_LANES];
    if (!dp_gcm_mb16_available()) return 0;
    for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) tag_view[i] = tags ? tags[i] : NULL;
    if (validate_inputs(ctx, active_mask, nonces, aads, aad_len, plaintexts,
                        text_len, ciphertexts, tag_view) != 0) return 0;
    return crypt_mb16(ctx, active_mask, 0, nonces, aads, aad_len, plaintexts,
                      text_len, ciphertexts, NULL, tags);
}

uint16_t dp_gcm_mb16_decrypt(
    const dp_gcm_mb_key_t *ctx, uint16_t active_mask,
    const uint8_t *const nonces[DP_GCM_MB_LANES],
    const uint8_t *const aads[DP_GCM_MB_LANES], size_t aad_len,
    const uint8_t *const ciphertexts[DP_GCM_MB_LANES], size_t text_len,
    const uint8_t *const tags[DP_GCM_MB_LANES],
    uint8_t *const plaintexts[DP_GCM_MB_LANES]) {
    const void *tag_view[DP_GCM_MB_LANES];
    if (!dp_gcm_mb16_available()) return 0;
    for (unsigned i = 0; i < DP_GCM_MB_LANES; ++i) tag_view[i] = tags ? tags[i] : NULL;
    if (validate_inputs(ctx, active_mask, nonces, aads, aad_len, ciphertexts,
                        text_len, plaintexts, tag_view) != 0) return 0;
    return crypt_mb16(ctx, active_mask, 1, nonces, aads, aad_len, ciphertexts,
                      text_len, plaintexts, tags, NULL);
}
