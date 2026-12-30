#include "dp_sha256_core.h"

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

#define ROTR(x,n) (((x) >> (n)) | ((x) << (32-(n))))

#define BSIG0(x) (ROTR(x,2)  ^ ROTR(x,13) ^ ROTR(x,22))
#define BSIG1(x) (ROTR(x,6)  ^ ROTR(x,11) ^ ROTR(x,25))
#define SSIG0(x) (ROTR(x,7)  ^ ROTR(x,18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x,17) ^ ROTR(x,19) ^ ((x) >> 10))

#define CH(x,y,z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static void store_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * (7 - i)));
}

void dp_sha256_compress_scalar(uint32_t state[8], const uint8_t block[DP_SHA256_BLOCK_LEN]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load_be32(block + 4 * i);
    for (int i = 16; i < 64; i++) {
        w[i] = SSIG1(w[i-2]) + w[i-7] + SSIG0(w[i-15]) + w[i-16];
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
        uint32_t t2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void dp_sha256_init(dp_sha256_ctx_t *ctx) {
    memcpy(ctx->state, H0, sizeof(H0));
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

void dp_sha256_update(dp_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += (uint64_t)len;

    if (ctx->buf_len > 0) {
        size_t need = DP_SHA256_BLOCK_LEN - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == DP_SHA256_BLOCK_LEN) {
            dp_sha256_compress_scalar(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }

    while (len >= DP_SHA256_BLOCK_LEN) {
        dp_sha256_compress_scalar(ctx->state, data);
        data += DP_SHA256_BLOCK_LEN;
        len -= DP_SHA256_BLOCK_LEN;
    }

    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

/* Padding/finalization is done directly on ctx->buf/buf_len rather than
 * by calling dp_sha256_update() with the 0x80/zero pad bytes -- update()
 * unconditionally adds to total_len, so routing padding through it would
 * corrupt the bit-length field it's about to write. bit_len is captured
 * up front, before any padding touches the buffer, and is exactly
 * total_len (the real message length only). */
void dp_sha256_final(dp_sha256_ctx_t *ctx, uint8_t out[DP_SHA256_DIGEST_LEN]) {
    uint64_t bit_len = ctx->total_len * 8;
    size_t buf_len = ctx->buf_len;

    ctx->buf[buf_len++] = 0x80;

    if (buf_len > 56) {
        memset(ctx->buf + buf_len, 0, DP_SHA256_BLOCK_LEN - buf_len);
        dp_sha256_compress_scalar(ctx->state, ctx->buf);
        buf_len = 0;
    }
    memset(ctx->buf + buf_len, 0, 56 - buf_len);
    store_be64(ctx->buf + 56, bit_len);
    dp_sha256_compress_scalar(ctx->state, ctx->buf);

    for (int i = 0; i < 8; i++) store_be32(out + 4 * i, ctx->state[i]);
}

void dp_sha256(const uint8_t *data, size_t len, uint8_t out[DP_SHA256_DIGEST_LEN]) {
    dp_sha256_ctx_t ctx;
    dp_sha256_init(&ctx);
    dp_sha256_update(&ctx, data, len);
    dp_sha256_final(&ctx, out);
}

int dp_cpu_has_sha_ni(void) {
#if !defined(DP_PORTABLE_BUILD) && (defined(__x86_64__) || defined(__i386__))
    __builtin_cpu_init();
    return __builtin_cpu_supports("sha") ? 1 : 0;
#else
    return 0;
#endif
}

int dp_cpu_has_avx2(void) {
#if !defined(DP_PORTABLE_BUILD) && (defined(__x86_64__) || defined(__i386__))
    __builtin_cpu_init();
    return __builtin_cpu_supports("avx2") ? 1 : 0;
#else
    return 0;
#endif
}

/* Only the baseline AVX512F feature bit is checked -- dp_sha256_avx512.c
 * uses exclusively AVX512F instructions (shift/or/xor/and/andnot/add on
 * __m512i), so F is both necessary and sufficient here. Deliberately
 * not checking AVX512BW/VL/DQ/VNNI etc: this project doesn't use them,
 * and requiring them would reject hosts that have plain AVX512F. */
int dp_cpu_has_avx512(void) {
#if !defined(DP_PORTABLE_BUILD) && (defined(__x86_64__) || defined(__i386__))
    __builtin_cpu_init();
    return __builtin_cpu_supports("avx512f") ? 1 : 0;
#else
    return 0;
#endif
}

int dp_cpu_has_avx512bw(void) {
#if !defined(DP_PORTABLE_BUILD) && (defined(__x86_64__) || defined(__i386__))
    __builtin_cpu_init();
    return __builtin_cpu_supports("avx512bw") ? 1 : 0;
#else
    return 0;
#endif
}

const char *dp_sha256_best_single_backend_name(void) {
    return dp_cpu_has_sha_ni() ? "sha-ni" : "scalar";
}

const char *dp_sha256_best_batch_backend_name(void) {
    if (dp_cpu_has_avx512()) return "avx512f-16way";
    if (dp_cpu_has_avx2()) return "avx2-8way";
    return "scalar";
}

const char *dp_sha256_best_backend_name(void) {
    /* Historical API: interpret "best" as the latency-oriented single
     * message backend. Batch callers should use the explicit batch name. */
    return dp_sha256_best_single_backend_name();
}
