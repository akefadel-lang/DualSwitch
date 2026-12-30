#include "dp_hmac_multibuf.h"
#include "dp_avx512_transpose.h"
#include "dp_sha256_core.h"
#include "dp_sha256_shani.h"
#include "dp_sha256_avx2.h"
#include "dp_sha256_avx512.h"

#include <string.h>

#define BLOCK_LEN 64

static const uint32_t H0[8] = {
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
};

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

void dp_hmac_key_init(dp_hmac_key_t *hk, const uint8_t *key, size_t key_len) {
    uint8_t k0[BLOCK_LEN];
    memset(k0, 0, BLOCK_LEN);

    if (key_len > BLOCK_LEN) {
        uint8_t hashed[32];
        dp_sha256(key, key_len, hashed);
        memcpy(k0, hashed, 32);
    } else if (key_len > 0) {
        memcpy(k0, key, key_len);
    }

    uint8_t ipad_block[BLOCK_LEN], opad_block[BLOCK_LEN];
    for (int i = 0; i < BLOCK_LEN; i++) {
        ipad_block[i] = (uint8_t)(k0[i] ^ 0x36);
        opad_block[i] = (uint8_t)(k0[i] ^ 0x5c);
    }

    memcpy(hk->inner_state, H0, sizeof(H0));
    dp_sha256_compress_scalar(hk->inner_state, ipad_block);

    memcpy(hk->outer_state, H0, sizeof(H0));
    dp_sha256_compress_scalar(hk->outer_state, opad_block);
}

int dp_hmac_sha256_scalar(const dp_hmac_key_t *hk, const uint8_t *msg, size_t msg_len,
                           uint8_t out[32]) {
    if (msg_len > DP_HMAC_MAX_MSG_LEN) return -1;

    uint8_t block[BLOCK_LEN];
    uint32_t state[8];

    memset(block, 0, BLOCK_LEN);
    if (msg_len > 0) memcpy(block, msg, msg_len);
    block[msg_len] = 0x80;
    uint64_t bit_len = (uint64_t)(BLOCK_LEN + msg_len) * 8;
    for (int i = 0; i < 8; i++) block[63 - i] = (uint8_t)(bit_len >> (8 * i));

    memcpy(state, hk->inner_state, sizeof(state));
    dp_sha256_compress_scalar(state, block);

    uint8_t inner_digest[32];
    for (int i = 0; i < 8; i++) store_be32(inner_digest + 4 * i, state[i]);

    memset(block, 0, BLOCK_LEN);
    memcpy(block, inner_digest, 32);
    block[32] = 0x80;
    bit_len = (uint64_t)(BLOCK_LEN + 32) * 8;
    for (int i = 0; i < 8; i++) block[63 - i] = (uint8_t)(bit_len >> (8 * i));

    memcpy(state, hk->outer_state, sizeof(state));
    dp_sha256_compress_scalar(state, block);

    for (int i = 0; i < 8; i++) store_be32(out + 4 * i, state[i]);
    return 0;
}

int dp_hmac_sha256_shani(const dp_hmac_key_t *hk, const uint8_t *msg, size_t msg_len,
                          uint8_t out[32]) {
    if (msg_len > DP_HMAC_MAX_MSG_LEN) return -1;

    uint8_t block[BLOCK_LEN];
    uint32_t state[8];

    memset(block, 0, BLOCK_LEN);
    if (msg_len > 0) memcpy(block, msg, msg_len);
    block[msg_len] = 0x80;
    uint64_t bit_len = (uint64_t)(BLOCK_LEN + msg_len) * 8;
    for (int i = 0; i < 8; i++) block[63 - i] = (uint8_t)(bit_len >> (8 * i));

    memcpy(state, hk->inner_state, sizeof(state));
    dp_sha256_compress_shani(state, block);

    uint8_t inner_digest[32];
    for (int i = 0; i < 8; i++) store_be32(inner_digest + 4 * i, state[i]);

    memset(block, 0, BLOCK_LEN);
    memcpy(block, inner_digest, 32);
    block[32] = 0x80;
    bit_len = (uint64_t)(BLOCK_LEN + 32) * 8;
    for (int i = 0; i < 8; i++) block[63 - i] = (uint8_t)(bit_len >> (8 * i));

    memcpy(state, hk->outer_state, sizeof(state));
    dp_sha256_compress_shani(state, block);

    for (int i = 0; i < 8; i++) store_be32(out + 4 * i, state[i]);
    return 0;
}

int dp_hmac_sha256_16way(const dp_hmac_key_t *const keys[16],
                          const uint8_t *const msgs[16], const size_t msg_lens[16],
                          uint8_t out[16][32]) {
    /* Validate every lane before touching any padding buffer or calling
     * either backend, so a rejection never leaves out[] partially
     * written -- same all-or-nothing contract as the 8-way function. */
    for (int lane = 0; lane < 16; lane++) {
        if (msg_lens[lane] > DP_HMAC_MAX_MSG_LEN) return -1;
    }

    const int use_avx512 = dp_cpu_has_avx512();

    uint8_t inner_block[16][BLOCK_LEN];
    const uint8_t *inner_ptrs[16];
    uint32_t inner_state16[8][16];

    for (int lane = 0; lane < 16; lane++) {
        size_t len = msg_lens[lane];
        memset(inner_block[lane], 0, BLOCK_LEN);
        if (len > 0) memcpy(inner_block[lane], msgs[lane], len);
        inner_block[lane][len] = 0x80;
        uint64_t bit_len = (uint64_t)(BLOCK_LEN + len) * 8;
        for (int i = 0; i < 8; i++) inner_block[lane][63 - i] = (uint8_t)(bit_len >> (8 * i));
        inner_ptrs[lane] = inner_block[lane];
        for (int i = 0; i < 8; i++) inner_state16[i][lane] = keys[lane]->inner_state[i];
    }

    if (use_avx512) {
        dp_sha256_compress_avx512_16way(inner_state16, inner_ptrs);
    } else {
        /* No AVX-512F on this host: fall back to two AVX2 8-way
         * compressions (lanes 0-7, then 8-15). Lengths are already
         * validated above, so this can't fail. */
        for (int half = 0; half < 2; half++) {
            uint32_t state8[8][8];
            const uint8_t *ptrs8[8];
            for (int i = 0; i < 8; i++)
                for (int lane = 0; lane < 8; lane++)
                    state8[i][lane] = inner_state16[i][half * 8 + lane];
            for (int lane = 0; lane < 8; lane++) ptrs8[lane] = inner_ptrs[half * 8 + lane];
            dp_sha256_compress_avx2_8way(state8, ptrs8);
            for (int i = 0; i < 8; i++)
                for (int lane = 0; lane < 8; lane++)
                    inner_state16[i][half * 8 + lane] = state8[i][lane];
        }
    }

    uint8_t outer_block[16][BLOCK_LEN];
    const uint8_t *outer_ptrs[16];
    uint32_t outer_state16[8][16];

    for (int lane = 0; lane < 16; lane++) {
        uint8_t inner_digest[32];
        for (int i = 0; i < 8; i++) store_be32(inner_digest + 4 * i, inner_state16[i][lane]);

        memset(outer_block[lane], 0, BLOCK_LEN);
        memcpy(outer_block[lane], inner_digest, 32);
        outer_block[lane][32] = 0x80;
        uint64_t bit_len = (uint64_t)(BLOCK_LEN + 32) * 8;
        for (int i = 0; i < 8; i++) outer_block[lane][63 - i] = (uint8_t)(bit_len >> (8 * i));
        outer_ptrs[lane] = outer_block[lane];
        for (int i = 0; i < 8; i++) outer_state16[i][lane] = keys[lane]->outer_state[i];
    }

    if (use_avx512) {
        dp_sha256_compress_avx512_16way(outer_state16, outer_ptrs);
    } else {
        for (int half = 0; half < 2; half++) {
            uint32_t state8[8][8];
            const uint8_t *ptrs8[8];
            for (int i = 0; i < 8; i++)
                for (int lane = 0; lane < 8; lane++)
                    state8[i][lane] = outer_state16[i][half * 8 + lane];
            for (int lane = 0; lane < 8; lane++) ptrs8[lane] = outer_ptrs[half * 8 + lane];
            dp_sha256_compress_avx2_8way(state8, ptrs8);
            for (int i = 0; i < 8; i++)
                for (int lane = 0; lane < 8; lane++)
                    outer_state16[i][half * 8 + lane] = state8[i][lane];
        }
    }

    for (int lane = 0; lane < 16; lane++) {
        for (int i = 0; i < 8; i++) store_be32(out[lane] + 4 * i, outer_state16[i][lane]);
    }
    return 0;
}

int dp_hmac_sha256_8way(const dp_hmac_key_t *const keys[8],
                         const uint8_t *const msgs[8], const size_t msg_lens[8],
                         uint8_t out[8][32]) {
    /* Validate every lane before touching any padding buffer, so a
     * rejection never leaves out[] partially written. */
    for (int lane = 0; lane < 8; lane++) {
        if (msg_lens[lane] > DP_HMAC_MAX_MSG_LEN) return -1;
    }

    /* Step 1: finish the inner hash for all 8 lanes in one vectorized
     * compression. Each lane's single remaining block is
     * msg || 0x80 || zeros || be64(bit_len), where bit_len counts the
     * already-absorbed 64-byte ipad block too (standard SHA-256 total
     * message length in bits, not just this block's contribution). */
    uint8_t inner_block[8][BLOCK_LEN];
    const uint8_t *inner_ptrs[8];
    uint32_t inner_state[8][8];

    for (int lane = 0; lane < 8; lane++) {
        size_t len = msg_lens[lane];
        memset(inner_block[lane], 0, BLOCK_LEN);
        if (len > 0) memcpy(inner_block[lane], msgs[lane], len);
        inner_block[lane][len] = 0x80;
        uint64_t bit_len = (uint64_t)(BLOCK_LEN + len) * 8;
        for (int i = 0; i < 8; i++) inner_block[lane][63 - i] = (uint8_t)(bit_len >> (8 * i));
        inner_ptrs[lane] = inner_block[lane];
        for (int i = 0; i < 8; i++) inner_state[i][lane] = keys[lane]->inner_state[i];
    }

    dp_sha256_compress_avx2_8way(inner_state, inner_ptrs);

    /* inner_state now holds each lane's inner digest (transposed).
     * Step 2: outer hash -- each lane's single remaining block is
     * inner_digest(32) || 0x80 || zeros || be64(bit_len), counting the
     * already-absorbed 64-byte opad block. */
    uint8_t outer_block[8][BLOCK_LEN];
    const uint8_t *outer_ptrs[8];
    uint32_t outer_state[8][8];

    for (int lane = 0; lane < 8; lane++) {
        uint8_t inner_digest[32];
        for (int i = 0; i < 8; i++) store_be32(inner_digest + 4 * i, inner_state[i][lane]);

        memset(outer_block[lane], 0, BLOCK_LEN);
        memcpy(outer_block[lane], inner_digest, 32);
        outer_block[lane][32] = 0x80;
        uint64_t bit_len = (uint64_t)(BLOCK_LEN + 32) * 8;
        for (int i = 0; i < 8; i++) outer_block[lane][63 - i] = (uint8_t)(bit_len >> (8 * i));
        outer_ptrs[lane] = outer_block[lane];
        for (int i = 0; i < 8; i++) outer_state[i][lane] = keys[lane]->outer_state[i];
    }

    dp_sha256_compress_avx2_8way(outer_state, outer_ptrs);

    for (int lane = 0; lane < 8; lane++) {
        for (int i = 0; i < 8; i++) store_be32(out[lane] + 4 * i, outer_state[i][lane]);
    }
    return 0;
}


static void compress16_or_avx2_fallback(uint32_t state[8][16], const uint8_t *ptrs[16]) {
    if (dp_cpu_has_avx512()) {
        dp_sha256_compress_avx512_16way(state, ptrs);
        return;
    }
    for (int half = 0; half < 2; ++half) {
        uint32_t state8[8][8];
        const uint8_t *ptrs8[8];
        for (int i = 0; i < 8; ++i)
            for (int lane = 0; lane < 8; ++lane)
                state8[i][lane] = state[i][half * 8 + lane];
        for (int lane = 0; lane < 8; ++lane) ptrs8[lane] = ptrs[half * 8 + lane];
        dp_sha256_compress_avx2_8way(state8, ptrs8);
        for (int i = 0; i < 8; ++i)
            for (int lane = 0; lane < 8; ++lane)
                state[i][half * 8 + lane] = state8[i][lane];
    }
}

/* Templates already contain domain, pulse id, SHA-256 0x80 marker and
 * total HMAC-inner bit length ((64 + 46) * 8 = 880 = 0x0370). Bytes 6..37
 * are overwritten with the lane commitment. */
static const uint8_t pulse_a_inner_template[64] = {
    'p','u','l','s','e','A',
    [46] = 0x80, [62] = 0x03, [63] = 0x70
};
static const uint8_t pulse_b_inner_template[64] = {
    'p','u','l','s','e','B',
    [38] = 0x01,
    [46] = 0x80, [62] = 0x03, [63] = 0x70
};
static const uint8_t hmac_outer_template[64] = {
    [32] = 0x80, [62] = 0x03, [63] = 0x00
};

static void hmac_block240_pulse_16way(const dp_hmac_key_t *key,
                                      const uint8_t fallback_template[64],
                                      uint8_t domain_suffix, uint64_t pulse_id,
                                      const uint8_t commitments[16][32],
                                      uint8_t out[16][32]) {
    _Alignas(64) uint32_t inner_state[8][16];
    _Alignas(64) uint32_t outer_state[8][16];
    for (int i = 0; i < 8; ++i) {
        for (int lane = 0; lane < 16; ++lane) {
            inner_state[i][lane] = key->inner_state[i];
            outer_state[i][lane] = key->outer_state[i];
        }
    }

    if (dp_cpu_has_avx512()) {
        dp_sha256_compress_avx512_pulse_inner_16way(
            inner_state, commitments, domain_suffix, pulse_id);
        dp_sha256_compress_avx512_hmac_outer_16way(outer_state, inner_state);
    } else {
        /* Portable AVX2 fallback keeps the original block-buffer path. */
        _Alignas(64) uint8_t inner_block[16][64];
        const uint8_t *inner_ptrs[16];
        for (int lane = 0; lane < 16; ++lane) {
            memcpy(inner_block[lane], fallback_template, 64);
            memcpy(inner_block[lane] + 6, commitments[lane], 32);
            inner_ptrs[lane] = inner_block[lane];
        }
        compress16_or_avx2_fallback(inner_state, inner_ptrs);

        _Alignas(64) uint8_t outer_block[16][64];
        const uint8_t *outer_ptrs[16];
        for (int lane = 0; lane < 16; ++lane) {
            memcpy(outer_block[lane], hmac_outer_template, 64);
            for (int i = 0; i < 8; ++i)
                store_be32(outer_block[lane] + 4 * i, inner_state[i][lane]);
            outer_ptrs[lane] = outer_block[lane];
        }
        compress16_or_avx2_fallback(outer_state, outer_ptrs);
    }

    for (int lane = 0; lane < 16; ++lane)
        for (int i = 0; i < 8; ++i)
            store_be32(out[lane] + 4 * i, outer_state[i][lane]);
}

int dp_hmac_block240_pulse_pair_16way(const dp_hmac_key_t *key_a,
                                      const dp_hmac_key_t *key_b,
                                      const uint8_t commitments[16][32],
                                      uint8_t out_a[16][32],
                                      uint8_t out_b[16][32]) {
    if (!key_a || !key_b || !commitments || !out_a || !out_b) return -1;
    hmac_block240_pulse_16way(key_a, pulse_a_inner_template, 'A', 0, commitments, out_a);
    hmac_block240_pulse_16way(key_b, pulse_b_inner_template, 'B', 1, commitments, out_b);
    return 0;
}

__attribute__((target("avx512f")))
static void hmac_block240_pulse_state_avx512_16way(
        const dp_hmac_key_t *key,
        const uint32_t commitment_state[8][16],
        uint8_t domain_suffix,
        uint64_t pulse_id,
        uint32_t out_state[8][16]) {
    _Alignas(64) uint32_t inner_state[8][16];
    for (int i = 0; i < 8; ++i) {
        const __m512i inner = _mm512_set1_epi32((int)key->inner_state[i]);
        const __m512i outer = _mm512_set1_epi32((int)key->outer_state[i]);
        _mm512_store_si512((void *)inner_state[i], inner);
        _mm512_storeu_si512((void *)out_state[i], outer);
    }
    dp_sha256_compress_avx512_pulse_inner_state_16way(
        inner_state, commitment_state, domain_suffix, pulse_id);
    dp_sha256_compress_avx512_hmac_outer_16way(out_state, inner_state);
}

int dp_hmac_block240_pulse_pair_state_avx512_16way(
        const dp_hmac_key_t *key_a,
        const dp_hmac_key_t *key_b,
        const uint32_t commitment_state[8][16],
        uint32_t out_a_state[8][16],
        uint32_t out_b_state[8][16]) {
    if (!key_a || !key_b || !commitment_state || !out_a_state || !out_b_state ||
        !dp_cpu_has_avx512()) {
        return -1;
    }
    hmac_block240_pulse_state_avx512_16way(
        key_a, commitment_state, 'A', 0, out_a_state);
    hmac_block240_pulse_state_avx512_16way(
        key_b, commitment_state, 'B', 1, out_b_state);
    return 0;
}

int dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
        const dp_hmac_key_t *key_a,
        const dp_hmac_key_t *key_b,
        const uint32_t commitment_state[8][16],
        uint32_t out_a_state[8][16],
        uint32_t out_b_state[8][16]) {
    if (!key_a || !key_b || !commitment_state || !out_a_state || !out_b_state)
        return -1;
    hmac_block240_pulse_state_avx512_16way(
        key_a, commitment_state, 'A', 0, out_a_state);
    hmac_block240_pulse_state_avx512_16way(
        key_b, commitment_state, 'B', 1, out_b_state);
    return 0;
}


__attribute__((target("avx512bw"), noinline))
static int dp_hmac_block240_store_pair_states_avx512_16way_impl(
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        uint8_t *const packets[16],
        size_t sig_offset) {
    __m512i cols[16], rows[16];
    for (int word = 0; word < 8; ++word) {
        cols[word] = _mm512_loadu_si512((const void *)hmac_a_state[word]);
        cols[8 + word] = _mm512_loadu_si512((const void *)hmac_b_state[word]);
    }
    dp_transpose16x16_epi32_avx512f(cols, rows);

    const __m512i bswap = _mm512_set4_epi32(
        0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203);
    for (int lane = 0; lane < 16; ++lane) {
        const __m512i wire = _mm512_shuffle_epi8(rows[lane], bswap);
        _mm512_storeu_si512((void *)(packets[lane] + sig_offset), wire);
    }
    return 0;
}

/* Baseline-ISA wrapper: the optional AVX-512BW implementation is entered only
 * after the opt-in, CPUID and exact-instruction probe have all succeeded. This
 * avoids compilers placing an EVEX instruction in a target-attributed function
 * prologue before the safety check can execute. */
int dp_hmac_block240_store_pair_states_avx512_16way(
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        uint8_t *const packets[16],
        size_t sig_offset) {
    if (!hmac_a_state || !hmac_b_state || !packets ||
        !dp_avx512bw_shuffle_transpose_enabled())
        return -1;
    for (int lane = 0; lane < 16; ++lane)
        if (!packets[lane]) return -1;
    return dp_hmac_block240_store_pair_states_avx512_16way_impl(
        hmac_a_state, hmac_b_state, packets, sig_offset);
}

int dp_hmac_block240_store_pair_states_avx512_16way_prevalidated(
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        uint8_t *const packets[16],
        size_t sig_offset) {
    if (!hmac_a_state || !hmac_b_state || !packets) return -1;
    for (int lane = 0; lane < 16; ++lane)
        if (!packets[lane]) return -1;
    return dp_hmac_block240_store_pair_states_avx512_16way_impl(
        hmac_a_state, hmac_b_state, packets, sig_offset);
}
