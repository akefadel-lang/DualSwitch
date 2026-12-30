#include "dp_sha256_multiblock.h"
#include "dp_sha256_core.h"
#include "dp_sha256_avx2.h"
#include "dp_sha256_avx512.h"
#include "dp_avx512_transpose.h"

#include <string.h>

static const uint32_t H0[8] = {
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
};

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Number of 64-byte blocks after standard SHA-256 padding (0x80 byte +
 * zero fill + 8-byte big-endian bit length). */
static size_t sha256_padded_nblocks(size_t msg_len) {
    size_t padded = msg_len + 1 + 8;
    return (padded + 63) / 64;
}

/* Writes nblocks*64 padded bytes into buf: the message, then 0x80, then
 * zero fill, then the 8-byte bit length in the last 8 bytes of the
 * final block. Caller guarantees buf is at least nblocks*64 bytes and
 * nblocks == sha256_padded_nblocks(msg_len).
 *
 * Only the tail (from msg_len to the end of the buffer) is zeroed,
 * rather than zeroing the whole nblocks*64 buffer up front and then
 * immediately overwriting most of it with the memcpy below -- for this
 * project's 274-byte commitment input (5 blocks = 320 bytes), that's
 * 46 bytes of memset instead of 320, once per lane per call. */
static void build_padded_lane(uint8_t *buf, const uint8_t *msg, size_t msg_len, size_t nblocks) {
    size_t total = nblocks * 64;
    if (msg_len > 0) memcpy(buf, msg, msg_len);
    memset(buf + msg_len, 0, total - msg_len);
    buf[msg_len] = 0x80;
    uint64_t bit_len = (uint64_t)msg_len * 8;
    uint8_t *lenfield = buf + total - 8;
    for (int i = 0; i < 8; i++) lenfield[i] = (uint8_t)(bit_len >> (8 * (7 - i)));
}

int dp_sha256_multiblock_avx2_8way(const uint8_t *const msgs[8], size_t msg_len,
                                    uint8_t out[8][32]) {
    size_t nblocks = sha256_padded_nblocks(msg_len);
    if (nblocks > DP_SHA256_MULTIBLOCK_MAX_BLOCKS) return -1;

    uint8_t bufs[8][DP_SHA256_MULTIBLOCK_MAX_BLOCKS * 64];
    for (int lane = 0; lane < 8; lane++) build_padded_lane(bufs[lane], msgs[lane], msg_len, nblocks);

    uint32_t state[8][8];
    for (int i = 0; i < 8; i++) for (int lane = 0; lane < 8; lane++) state[i][lane] = H0[i];

    for (size_t b = 0; b < nblocks; b++) {
        const uint8_t *blockptrs[8];
        for (int lane = 0; lane < 8; lane++) blockptrs[lane] = bufs[lane] + b * 64;
        dp_sha256_compress_avx2_8way(state, blockptrs);
    }

    for (int lane = 0; lane < 8; lane++)
        for (int i = 0; i < 8; i++) store_be32(out[lane] + 4 * i, state[i][lane]);
    return 0;
}

int dp_sha256_multiblock_avx512_16way(const uint8_t *const msgs[16], size_t msg_len,
                                       uint8_t out[16][32]) {
    size_t nblocks = sha256_padded_nblocks(msg_len);
    if (nblocks > DP_SHA256_MULTIBLOCK_MAX_BLOCKS) return -1;

    uint8_t bufs[16][DP_SHA256_MULTIBLOCK_MAX_BLOCKS * 64];
    for (int lane = 0; lane < 16; lane++) build_padded_lane(bufs[lane], msgs[lane], msg_len, nblocks);

    if (dp_cpu_has_avx512()) {
        uint32_t state[8][16];
        for (int i = 0; i < 8; i++) for (int lane = 0; lane < 16; lane++) state[i][lane] = H0[i];

        for (size_t b = 0; b < nblocks; b++) {
            const uint8_t *blockptrs[16];
            for (int lane = 0; lane < 16; lane++) blockptrs[lane] = bufs[lane] + b * 64;
            dp_sha256_compress_avx512_16way(state, blockptrs);
        }

        for (int lane = 0; lane < 16; lane++)
            for (int i = 0; i < 8; i++) store_be32(out[lane] + 4 * i, state[i][lane]);
        return 0;
    }

    /* No AVX512F: two AVX2 8-way passes (lanes 0-7, then 8-15). */
    for (int half = 0; half < 2; half++) {
        uint32_t state[8][8];
        for (int i = 0; i < 8; i++) for (int lane = 0; lane < 8; lane++) state[i][lane] = H0[i];

        for (size_t b = 0; b < nblocks; b++) {
            const uint8_t *blockptrs[8];
            for (int lane = 0; lane < 8; lane++) blockptrs[lane] = bufs[half * 8 + lane] + b * 64;
            dp_sha256_compress_avx2_8way(state, blockptrs);
        }

        for (int lane = 0; lane < 8; lane++)
            for (int i = 0; i < 8; i++) store_be32(out[half * 8 + lane] + 4 * i, state[i][lane]);
    }
    return 0;
}


/* Fixed Block240 commitment input: nonce(8)+timestamp(8)+version(1)+suite(1)
 * + ciphertext field(256) = 274 bytes. Four full blocks can be consumed
 * directly from the packet. Only the 18-byte remainder needs a padded block.
 * This removes 274 bytes of copy per lane from the hottest batch path. */
#define DP_BLOCK240_COMMIT_INPUT_LEN 274u
#define DP_BLOCK240_FULL_BLOCKS 4u
#define DP_BLOCK240_TAIL_LEN 18u

static void build_block240_tail(uint8_t tail[64], const uint8_t *msg) {
    memcpy(tail, msg + DP_BLOCK240_FULL_BLOCKS * 64u, DP_BLOCK240_TAIL_LEN);
    memset(tail + DP_BLOCK240_TAIL_LEN, 0, 64u - DP_BLOCK240_TAIL_LEN);
    tail[DP_BLOCK240_TAIL_LEN] = 0x80;
    const uint64_t bit_len = (uint64_t)DP_BLOCK240_COMMIT_INPUT_LEN * 8u;
    for (int i = 0; i < 8; ++i) tail[63 - i] = (uint8_t)(bit_len >> (8 * i));
}

int dp_sha256_block240_commitment_avx2_8way(const uint8_t *const msgs[8],
                                             uint8_t out[8][32]) {
    uint32_t state[8][8];
    for (int i = 0; i < 8; ++i)
        for (int lane = 0; lane < 8; ++lane)
            state[i][lane] = H0[i];

    for (size_t b = 0; b < DP_BLOCK240_FULL_BLOCKS; ++b) {
        const uint8_t *blockptrs[8];
        for (int lane = 0; lane < 8; ++lane) blockptrs[lane] = msgs[lane] + b * 64u;
        dp_sha256_compress_avx2_8way(state, blockptrs);
    }

    _Alignas(64) uint8_t tails[8][64];
    const uint8_t *tailptrs[8];
    for (int lane = 0; lane < 8; ++lane) {
        build_block240_tail(tails[lane], msgs[lane]);
        tailptrs[lane] = tails[lane];
    }
    dp_sha256_compress_avx2_8way(state, tailptrs);

    for (int lane = 0; lane < 8; ++lane)
        for (int i = 0; i < 8; ++i)
            store_be32(out[lane] + 4 * i, state[i][lane]);
    return 0;
}

int dp_sha256_block240_commitment_state_16way_mode(
        const uint8_t *const msgs[16], uint32_t out_state[8][16],
        int use_avx512bw_transpose) {
    if (!msgs || !out_state) return -1;
    if (dp_cpu_has_avx512()) {
        _Alignas(64) uint32_t state[8][16];
        for (int i = 0; i < 8; ++i)
            for (int lane = 0; lane < 16; ++lane)
                state[i][lane] = H0[i];

        for (size_t b = 0; b < DP_BLOCK240_FULL_BLOCKS; ++b) {
            const uint8_t *blockptrs[16];
            for (int lane = 0; lane < 16; ++lane) blockptrs[lane] = msgs[lane] + b * 64u;
            dp_sha256_compress_avx512_16way_mode(
                state, blockptrs, use_avx512bw_transpose);
        }

        dp_sha256_compress_avx512_block240_tail_16way(state, msgs);

        memcpy(out_state, state, sizeof(state));
        return 0;
    }

    uint8_t out_bytes[16][32];
    dp_sha256_block240_commitment_avx2_8way(msgs, out_bytes);
    dp_sha256_block240_commitment_avx2_8way(msgs + 8, out_bytes + 8);
    for (int lane = 0; lane < 16; ++lane)
        for (int i = 0; i < 8; ++i)
            out_state[i][lane] = load_be32(out_bytes[lane] + 4 * i);
    return 0;
}

int dp_sha256_block240_commitment_state_16way(const uint8_t *const msgs[16],
                                               uint32_t out_state[8][16]) {
    return dp_sha256_block240_commitment_state_16way_mode(
        msgs, out_state, dp_avx512bw_shuffle_transpose_enabled());
}

int dp_sha256_block240_commitment_state_16way_strided_mode(
        const uint8_t *base, size_t stride, uint32_t out_state[8][16],
        int use_avx512bw_transpose) {
    if (!base || !out_state || stride < DP_BLOCK240_COMMIT_INPUT_LEN ||
        !dp_cpu_has_avx512())
        return -1;

    _Alignas(64) uint32_t state[8][16];
    for (int word = 0; word < 8; ++word)
        for (int lane = 0; lane < 16; ++lane)
            state[word][lane] = H0[word];

    for (size_t block = 0; block < DP_BLOCK240_FULL_BLOCKS; ++block) {
        dp_sha256_compress_avx512_16way_strided_mode(
            state, base, stride, block * 64u,
            use_avx512bw_transpose);
    }
    dp_sha256_compress_avx512_block240_tail_16way_strided(
        state, base, stride);
    memcpy(out_state, state, sizeof(state));
    return 0;
}

int dp_sha256_block240_commitment_avx512_16way(const uint8_t *const msgs[16],
                                                uint8_t out[16][32]) {
    if (!out) return -1;
    _Alignas(64) uint32_t state[8][16];
    if (dp_sha256_block240_commitment_state_16way(msgs, state) != 0) return -1;
    for (int lane = 0; lane < 16; ++lane)
        for (int i = 0; i < 8; ++i)
            store_be32(out[lane] + 4 * i, state[i][lane]);
    return 0;
}
