#include "dp_fast_verify_batch.h"
#include "dp_sha256_core.h"
#include "dp_sha256_shani.h"
#include "dp_sha256_multiblock.h"
#include "dp_avx512_transpose.h"

#include <immintrin.h>
#include <stdatomic.h>
#include <string.h>

#define COMMIT_INPUT_LEN (8 + 8 + 1 + 1 + DP_CIPHERTEXT_FIELD_LEN)

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_u64_le(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (8 * i);
    return v;
}

static uint32_t get_u32_be(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static int ct_equal_32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static void build_pulse_message(uint8_t msg[DP_PULSE_MESSAGE_LEN],
                                const char domain[6],
                                const uint8_t commitment[32],
                                uint64_t pulse_id) {
    memcpy(msg, domain, 6);
    memcpy(msg + 6, commitment, 32);
    put_u64_le(msg + 38, pulse_id);
}

int dp_fast_verifier_batch_init(dp_fast_verifier_batch_t *bv,
                                 const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                 const uint8_t *hmac_key_b, size_t hmac_key_b_len) {
    if (!bv) return -1;
    dp_hmac_key_init(&bv->key_a, hmac_key_a, hmac_key_a_len);
    dp_hmac_key_init(&bv->key_b, hmac_key_b, hmac_key_b_len);
    bv->avx512_ready = dp_cpu_has_avx512() ? 1 : 0;
    bv->avx512bw_transpose_ready =
        bv->avx512_ready && dp_avx512bw_shuffle_transpose_enabled();
    return dp_nonce_set_init(&bv->committed_nonces, 1024);
}

void dp_fast_verifier_batch_free(dp_fast_verifier_batch_t *bv) {
    if (bv) dp_nonce_set_free(&bv->committed_nonces);
}

void dp_fast_verify_batch4(dp_fast_verifier_batch_t *bv,
                            const uint8_t *const pkt_bytes[4], size_t pkt_len,
                            dp_batch_verify_outcome_t out[4], uint64_t out_nonce[4]) {
    static const uint8_t zero_commit_input[COMMIT_INPUT_LEN] = {0};

    uint8_t msg_a[4][DP_PULSE_MESSAGE_LEN];
    uint8_t msg_b[4][DP_PULSE_MESSAGE_LEN];
    const uint8_t *msgs[8];
    size_t msglens[8];
    const dp_hmac_key_t *keys[8];
    const uint8_t *sig_a[4], *sig_b[4];
    int lane_enabled[4] = {0, 0, 0, 0};

    /* Only 4 of these 8 lanes are real packets; lanes 4-7 are dummy
     * zero input so the fixed-width 8-way multiblock commitment call
     * below always has valid, equal-length data in every lane. Their
     * output commitments (indices 4-7) are simply never read. */
    const uint8_t *commit_inputs[8];
    uint8_t commitments[8][32];

    if (!bv || !pkt_bytes || !out || !out_nonce || pkt_len != DP_PACKET_LEN) {
        for (int p = 0; p < 4; ++p) {
            out[p] = DP_BVERIFY_BAD_LENGTH;
            out_nonce[p] = 0;
        }
        return;
    }

    for (int p = 0; p < 4; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt) {
            out[p] = DP_BVERIFY_BAD_LENGTH;
            out_nonce[p] = 0;
            commit_inputs[p] = zero_commit_input;
        } else {
            out_nonce[p] = get_u64_le(pkt);
            commit_inputs[p] = pkt; /* first COMMIT_INPUT_LEN bytes of pkt */
            if (pkt[16] != DP_VERSION) {
                out[p] = DP_BVERIFY_UNSUPPORTED_VERSION;
            } else if (pkt[17] != DP_ALGO_SUITE) {
                out[p] = DP_BVERIFY_UNSUPPORTED_SUITE;
            } else {
                lane_enabled[p] = 1;
                out[p] = DP_BVERIFY_PREFILTER_VALID; /* tentative, until HMAC check below */
            }
        }
    }
    for (int p = 4; p < 8; ++p) commit_inputs[p] = zero_commit_input;

    /* One vectorized 8-way multi-block SHA-256 pass computes all 4
     * packets' commitment hashes together (lanes 4-7 are unused
     * padding), replacing 4 separate scalar 5-block hashes. */
    dp_sha256_multiblock_avx2_8way(commit_inputs, COMMIT_INPUT_LEN, commitments);

    for (int p = 0; p < 4; ++p) {
        if (lane_enabled[p]) {
            const uint8_t *pkt = pkt_bytes[p];
            build_pulse_message(msg_a[p], DP_DOMAIN_A, commitments[p], 0);
            build_pulse_message(msg_b[p], DP_DOMAIN_B, commitments[p], 1);
            sig_a[p] = pkt + 18 + DP_CIPHERTEXT_FIELD_LEN;
            sig_b[p] = sig_a[p] + 32;
        } else {
            /* Disabled lanes still need valid input for the fixed 8-way call. */
            memset(msg_a[p], 0, sizeof(msg_a[p]));
            memset(msg_b[p], 0, sizeof(msg_b[p]));
            sig_a[p] = msg_a[p];
            sig_b[p] = msg_b[p];
        }
        msgs[p] = msg_a[p];
        msglens[p] = DP_PULSE_MESSAGE_LEN;
        keys[p] = &bv->key_a;
        msgs[4 + p] = msg_b[p];
        msglens[4 + p] = DP_PULSE_MESSAGE_LEN;
        keys[4 + p] = &bv->key_b;
    }

    {
        uint8_t digests[8][32];
        if (dp_hmac_sha256_8way(keys, msgs, msglens, digests) != 0) {
            for (int p = 0; p < 4; ++p) if (lane_enabled[p]) out[p] = DP_BVERIFY_BAD_LENGTH;
            return;
        }
        for (int p = 0; p < 4; ++p) {
            if (!lane_enabled[p]) continue;
            if (!ct_equal_32(digests[p], sig_a[p])) {
                out[p] = DP_BVERIFY_HMAC_A_FAILED;
            } else if (!ct_equal_32(digests[4 + p], sig_b[p])) {
                out[p] = DP_BVERIFY_HMAC_B_FAILED;
            } else {
                out[p] = DP_BVERIFY_PREFILTER_VALID;
            }
        }
    }
}

void dp_fast_verify_batch8(dp_fast_verifier_batch_t *bv,
                            const uint8_t *const pkt_bytes[8], size_t pkt_len,
                            dp_batch_verify_outcome_t out[8], uint64_t out_nonce[8]) {
    static const uint8_t zero_commit_input[COMMIT_INPUT_LEN] = {0};

    uint8_t msg_a[8][DP_PULSE_MESSAGE_LEN];
    uint8_t msg_b[8][DP_PULSE_MESSAGE_LEN];
    const uint8_t *msgs[16];
    size_t msglens[16];
    const dp_hmac_key_t *keys[16];
    const uint8_t *sig_a[8], *sig_b[8];
    int lane_enabled[8] = {0, 0, 0, 0, 0, 0, 0, 0};

    /* All 8 lanes here are real packets -- a perfect width match for
     * the 8-way multiblock commitment call, no padding lanes needed. */
    const uint8_t *commit_inputs[8];
    uint8_t commitments[8][32];

    if (!bv || !pkt_bytes || !out || !out_nonce || pkt_len != DP_PACKET_LEN) {
        for (int p = 0; p < 8; ++p) {
            out[p] = DP_BVERIFY_BAD_LENGTH;
            out_nonce[p] = 0;
        }
        return;
    }

    for (int p = 0; p < 8; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt) {
            out[p] = DP_BVERIFY_BAD_LENGTH;
            out_nonce[p] = 0;
            commit_inputs[p] = zero_commit_input;
        } else {
            out_nonce[p] = get_u64_le(pkt);
            commit_inputs[p] = pkt;
            if (pkt[16] != DP_VERSION) {
                out[p] = DP_BVERIFY_UNSUPPORTED_VERSION;
            } else if (pkt[17] != DP_ALGO_SUITE) {
                out[p] = DP_BVERIFY_UNSUPPORTED_SUITE;
            } else {
                lane_enabled[p] = 1;
                out[p] = DP_BVERIFY_PREFILTER_VALID; /* tentative, until HMAC check below */
            }
        }
    }

    /* One vectorized 8-way multi-block SHA-256 pass computes all 8
     * packets' commitment hashes together, replacing 8 separate scalar
     * 5-block hashes -- this is the step that used to dominate batch8's
     * runtime and hide the 16-way HMAC widening's benefit. */
    dp_sha256_multiblock_avx2_8way(commit_inputs, COMMIT_INPUT_LEN, commitments);

    for (int p = 0; p < 8; ++p) {
        if (lane_enabled[p]) {
            const uint8_t *pkt = pkt_bytes[p];
            build_pulse_message(msg_a[p], DP_DOMAIN_A, commitments[p], 0);
            build_pulse_message(msg_b[p], DP_DOMAIN_B, commitments[p], 1);
            sig_a[p] = pkt + 18 + DP_CIPHERTEXT_FIELD_LEN;
            sig_b[p] = sig_a[p] + 32;
        } else {
            /* Disabled lanes still need valid input for the fixed 16-way call. */
            memset(msg_a[p], 0, sizeof(msg_a[p]));
            memset(msg_b[p], 0, sizeof(msg_b[p]));
            sig_a[p] = msg_a[p];
            sig_b[p] = msg_b[p];
        }
        msgs[p] = msg_a[p];
        msglens[p] = DP_PULSE_MESSAGE_LEN;
        keys[p] = &bv->key_a;
        msgs[8 + p] = msg_b[p];
        msglens[8 + p] = DP_PULSE_MESSAGE_LEN;
        keys[8 + p] = &bv->key_b;
    }

    {
        uint8_t digests[16][32];
        if (dp_hmac_sha256_16way(keys, msgs, msglens, digests) != 0) {
            for (int p = 0; p < 8; ++p) if (lane_enabled[p]) out[p] = DP_BVERIFY_BAD_LENGTH;
            return;
        }
        for (int p = 0; p < 8; ++p) {
            if (!lane_enabled[p]) continue;
            if (!ct_equal_32(digests[p], sig_a[p])) {
                out[p] = DP_BVERIFY_HMAC_A_FAILED;
            } else if (!ct_equal_32(digests[8 + p], sig_b[p])) {
                out[p] = DP_BVERIFY_HMAC_B_FAILED;
            } else {
                out[p] = DP_BVERIFY_PREFILTER_VALID;
            }
        }
    }
}

static void dp_fast_verify_batch16_general(dp_fast_verifier_batch_t *bv,
                                                const uint8_t *const pkt_bytes[16], size_t pkt_len,
                                                dp_batch_verify_outcome_t out[16], uint64_t out_nonce[16]);

typedef struct {
    uint16_t hmac_a_ok;
    uint16_t hmac_b_ok;
} dp_batch16_hmac_masks_t;

__attribute__((target("avx512f")))
static dp_batch16_hmac_masks_t compare_hmac_states_avx512(
        const uint8_t *const pkt_bytes[16],
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        int use_avx512bw_transpose) {
    dp_batch16_hmac_masks_t masks = {0xffffu, 0xffffu};
    if (use_avx512bw_transpose) {
        const uint8_t *tag_rows[16];
        __m512i tag_words[16];
        for (int lane = 0; lane < 16; ++lane)
            tag_rows[lane] = pkt_bytes[lane] + 18 + DP_CIPHERTEXT_FIELD_LEN;
        dp_transpose16x16_be32_avx512bw(tag_rows, tag_words);
        __mmask16 ma = 0xffffu, mb = 0xffffu;
        for (int word = 0; word < 8; ++word) {
            const __m512i ea = _mm512_loadu_si512((const void *)hmac_a_state[word]);
            const __m512i eb = _mm512_loadu_si512((const void *)hmac_b_state[word]);
            ma &= _mm512_cmpeq_epi32_mask(ea, tag_words[word]);
            mb &= _mm512_cmpeq_epi32_mask(eb, tag_words[8 + word]);
        }
        masks.hmac_a_ok = (uint16_t)ma;
        masks.hmac_b_ok = (uint16_t)mb;
        return masks;
    }

    _Alignas(64) uint32_t sig_a_words[16], sig_b_words[16];
    __mmask16 ma = 0xffffu, mb = 0xffffu;
    for (int word = 0; word < 8; ++word) {
        for (int lane = 0; lane < 16; ++lane) {
            const uint8_t *sig_a = pkt_bytes[lane] + 18 + DP_CIPHERTEXT_FIELD_LEN;
            sig_a_words[lane] = get_u32_be(sig_a + 4 * word);
            sig_b_words[lane] = get_u32_be(sig_a + 32 + 4 * word);
        }
        const __m512i ea = _mm512_loadu_si512((const void *)hmac_a_state[word]);
        const __m512i eb = _mm512_loadu_si512((const void *)hmac_b_state[word]);
        ma &= _mm512_cmpeq_epi32_mask(ea, _mm512_load_si512((const void *)sig_a_words));
        mb &= _mm512_cmpeq_epi32_mask(eb, _mm512_load_si512((const void *)sig_b_words));
    }
    masks.hmac_a_ok = (uint16_t)ma;
    masks.hmac_b_ok = (uint16_t)mb;
    return masks;
}

__attribute__((target("avx512f")))
static dp_batch16_hmac_masks_t compare_hmac_states_avx512_strided(
        const uint8_t *packet_base, size_t packet_stride,
        const uint32_t hmac_a_state[8][16],
        const uint32_t hmac_b_state[8][16],
        int use_avx512bw_transpose) {
    dp_batch16_hmac_masks_t masks = {0xffffu, 0xffffu};
    const size_t sig_offset = 18u + DP_CIPHERTEXT_FIELD_LEN;
    if (use_avx512bw_transpose) {
        __m512i tag_words[16];
        dp_transpose16x16_be32_avx512bw_strided(
            packet_base, packet_stride, sig_offset, tag_words);
        __mmask16 ma = 0xffffu, mb = 0xffffu;
        for (int word = 0; word < 8; ++word) {
            const __m512i ea = _mm512_loadu_si512(
                (const void *)hmac_a_state[word]);
            const __m512i eb = _mm512_loadu_si512(
                (const void *)hmac_b_state[word]);
            ma &= _mm512_cmpeq_epi32_mask(ea, tag_words[word]);
            mb &= _mm512_cmpeq_epi32_mask(eb, tag_words[8 + word]);
        }
        masks.hmac_a_ok = (uint16_t)ma;
        masks.hmac_b_ok = (uint16_t)mb;
        return masks;
    }

    _Alignas(64) uint32_t sig_a_words[16], sig_b_words[16];
    __mmask16 ma = 0xffffu, mb = 0xffffu;
    for (int word = 0; word < 8; ++word) {
        for (int lane = 0; lane < 16; ++lane) {
            const uint8_t *sig_a = packet_base +
                (size_t)lane * packet_stride + sig_offset;
            sig_a_words[lane] = get_u32_be(sig_a + 4u * (size_t)word);
            sig_b_words[lane] = get_u32_be(
                sig_a + 32u + 4u * (size_t)word);
        }
        const __m512i ea = _mm512_loadu_si512(
            (const void *)hmac_a_state[word]);
        const __m512i eb = _mm512_loadu_si512(
            (const void *)hmac_b_state[word]);
        ma &= _mm512_cmpeq_epi32_mask(
            ea, _mm512_load_si512((const void *)sig_a_words));
        mb &= _mm512_cmpeq_epi32_mask(
            eb, _mm512_load_si512((const void *)sig_b_words));
    }
    masks.hmac_a_ok = (uint16_t)ma;
    masks.hmac_b_ok = (uint16_t)mb;
    return masks;
}

__attribute__((target("avx512f")))
static int dp_fast_verify_batch16_state_avx512(
        dp_fast_verifier_batch_t *bv,
        const uint8_t *const pkt_bytes[16],
        dp_batch16_hmac_masks_t *masks) {
    _Alignas(64) uint32_t commitment_state[8][16];
    _Alignas(64) uint32_t hmac_a_state[8][16];
    _Alignas(64) uint32_t hmac_b_state[8][16];
    if (dp_sha256_block240_commitment_state_16way_mode(
            pkt_bytes, commitment_state,
            bv->avx512bw_transpose_ready) != 0 ||
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &bv->key_a, &bv->key_b, commitment_state,
            hmac_a_state, hmac_b_state) != 0) {
        return -1;
    }

    *masks = compare_hmac_states_avx512(
        pkt_bytes, hmac_a_state, hmac_b_state,
        bv->avx512bw_transpose_ready);
    return 0;
}

__attribute__((target("avx512f")))
static int dp_fast_verify_packed16_state_avx512(
        dp_fast_verifier_batch_t *bv, const uint8_t *packet_base,
        size_t packet_stride, dp_batch16_hmac_masks_t *masks) {
    _Alignas(64) uint32_t commitment_state[8][16];
    _Alignas(64) uint32_t hmac_a_state[8][16];
    _Alignas(64) uint32_t hmac_b_state[8][16];
    if (dp_sha256_block240_commitment_state_16way_strided_mode(
            packet_base, packet_stride, commitment_state,
            bv->avx512bw_transpose_ready) != 0 ||
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &bv->key_a, &bv->key_b, commitment_state,
            hmac_a_state, hmac_b_state) != 0)
        return -1;

    *masks = compare_hmac_states_avx512_strided(
        packet_base, packet_stride, hmac_a_state, hmac_b_state,
        bv->avx512bw_transpose_ready);
    return 0;
}

void dp_fast_verify_batch16(dp_fast_verifier_batch_t *bv,
                             const uint8_t *const pkt_bytes[16], size_t pkt_len,
                             dp_batch_verify_outcome_t out[16], uint64_t out_nonce[16]) {
    if (!bv || !pkt_bytes || !out || !out_nonce || pkt_len != DP_PACKET_LEN) {
        if (out && out_nonce) {
            for (int p = 0; p < 16; ++p) {
                out[p] = DP_BVERIFY_BAD_LENGTH;
                out_nonce[p] = 0;
            }
        }
        return;
    }

    /* Dominant production case: a complete 16-packet batch with valid
     * pointers/version/suite. Keep the mixed/error-lane implementation below
     * for exact legacy semantics, but avoid its dummy-lane branches, generic
     * full-message copies and intermediate Pulse-message copies here. */
    int all_structurally_valid = 1;
    for (int p = 0; p < 16; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt || pkt[16] != DP_VERSION || pkt[17] != DP_ALGO_SUITE) {
            all_structurally_valid = 0;
            break;
        }
    }
    if (!all_structurally_valid) {
        dp_fast_verify_batch16_general(bv, pkt_bytes, pkt_len, out, out_nonce);
        return;
    }

    for (int p = 0; p < 16; ++p) out_nonce[p] = get_u64_le(pkt_bytes[p]);

    if (bv->avx512_ready) {
        dp_batch16_hmac_masks_t masks;
        if (dp_fast_verify_batch16_state_avx512(bv, pkt_bytes, &masks) != 0) {
            for (int p = 0; p < 16; ++p) out[p] = DP_BVERIFY_BAD_LENGTH;
            return;
        }
        for (int p = 0; p < 16; ++p) {
            const uint16_t bit = (uint16_t)(1u << p);
            if ((masks.hmac_a_ok & bit) == 0u) {
                out[p] = DP_BVERIFY_HMAC_A_FAILED;
            } else if ((masks.hmac_b_ok & bit) == 0u) {
                out[p] = DP_BVERIFY_HMAC_B_FAILED;
            } else {
                out[p] = DP_BVERIFY_PREFILTER_VALID;
            }
        }
        return;
    }

    uint8_t commitments[16][32];
    uint8_t digests_a[16][32], digests_b[16][32];
    dp_sha256_block240_commitment_avx512_16way(pkt_bytes, commitments);
    if (dp_hmac_block240_pulse_pair_16way(&bv->key_a, &bv->key_b,
                                          commitments, digests_a, digests_b) != 0) {
        for (int p = 0; p < 16; ++p) out[p] = DP_BVERIFY_BAD_LENGTH;
        return;
    }

    for (int p = 0; p < 16; ++p) {
        const uint8_t *sig_a = pkt_bytes[p] + 18 + DP_CIPHERTEXT_FIELD_LEN;
        const uint8_t *sig_b = sig_a + 32;
        if (!ct_equal_32(digests_a[p], sig_a)) {
            out[p] = DP_BVERIFY_HMAC_A_FAILED;
        } else if (!ct_equal_32(digests_b[p], sig_b)) {
            out[p] = DP_BVERIFY_HMAC_B_FAILED;
        } else {
            out[p] = DP_BVERIFY_PREFILTER_VALID;
        }
    }
}

uint16_t dp_fast_verify_batch16_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *const pkt_bytes[16],
                                     size_t pkt_len,
                                     uint64_t out_nonce[16]) {
    if (!bv || !pkt_bytes || !out_nonce || pkt_len != DP_PACKET_LEN) {
        if (out_nonce) memset(out_nonce, 0, 16 * sizeof(*out_nonce));
        return 0u;
    }

    int all_structurally_valid = 1;
    for (int p = 0; p < 16; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt || pkt[16] != DP_VERSION || pkt[17] != DP_ALGO_SUITE) {
            all_structurally_valid = 0;
            break;
        }
    }

    if (all_structurally_valid && bv->avx512_ready) {
        for (int p = 0; p < 16; ++p) out_nonce[p] = get_u64_le(pkt_bytes[p]);
        dp_batch16_hmac_masks_t masks;
        if (dp_fast_verify_batch16_state_avx512(bv, pkt_bytes, &masks) != 0)
            return 0u;
        return (uint16_t)(masks.hmac_a_ok & masks.hmac_b_ok);
    }

    dp_batch_verify_outcome_t outcomes[16];
    dp_fast_verify_batch16(bv, pkt_bytes, pkt_len, outcomes, out_nonce);
    uint16_t valid_mask = 0u;
    for (int p = 0; p < 16; ++p)
        if (outcomes[p] == DP_BVERIFY_PREFILTER_VALID)
            valid_mask |= (uint16_t)(1u << p);
    return valid_mask;
}

static void prefetch_batch16(const uint8_t *const pkt_bytes[16]) {
    for (int p = 0; p < 16; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt) continue;
        __builtin_prefetch(pkt, 0, 1);
        __builtin_prefetch(pkt + 128, 0, 1);
        __builtin_prefetch(pkt + 256, 0, 1);
    }
}

__attribute__((target("avx512f")))
static uint32_t dp_fast_verify_batch32_mask_staged_avx512(
        dp_fast_verifier_batch_t *bv, const uint8_t *const pkt_bytes[32]) {
    _Alignas(64) uint32_t commitment[2][8][16];
    _Alignas(64) uint32_t hmac_a[2][8][16];
    _Alignas(64) uint32_t hmac_b[2][8][16];

    /* Software pipeline the two independent 16-lane halves by phase. This
     * keeps the second half prefetched while avoiding a full verifier return/
     * re-entry between halves. The cryptographic operation order inside each
     * packet is unchanged. */
    if (dp_sha256_block240_commitment_state_16way_mode(
            pkt_bytes, commitment[0],
            bv->avx512bw_transpose_ready) != 0 ||
        dp_sha256_block240_commitment_state_16way_mode(
            pkt_bytes + 16, commitment[1],
            bv->avx512bw_transpose_ready) != 0)
        return 0u;
    if (dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &bv->key_a, &bv->key_b, commitment[0], hmac_a[0], hmac_b[0]) != 0 ||
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &bv->key_a, &bv->key_b, commitment[1], hmac_a[1], hmac_b[1]) != 0)
        return 0u;

    const dp_batch16_hmac_masks_t m0 = compare_hmac_states_avx512(
        pkt_bytes, hmac_a[0], hmac_b[0],
        bv->avx512bw_transpose_ready);
    const dp_batch16_hmac_masks_t m1 = compare_hmac_states_avx512(
        pkt_bytes + 16, hmac_a[1], hmac_b[1],
        bv->avx512bw_transpose_ready);
    return (uint32_t)(m0.hmac_a_ok & m0.hmac_b_ok) |
           ((uint32_t)(m1.hmac_a_ok & m1.hmac_b_ok) << 16);
}

__attribute__((target("avx512f")))
static uint32_t dp_fast_verify_packed32_mask_staged_avx512(
        dp_fast_verifier_batch_t *bv, const uint8_t *packet_base,
        size_t packet_stride) {
    _Alignas(64) uint32_t commitment[2][8][16];
    _Alignas(64) uint32_t hmac_a[2][8][16];
    _Alignas(64) uint32_t hmac_b[2][8][16];
    const uint8_t *high_base = packet_base + 16u * packet_stride;

    if (dp_sha256_block240_commitment_state_16way_strided_mode(
            packet_base, packet_stride, commitment[0],
            bv->avx512bw_transpose_ready) != 0 ||
        dp_sha256_block240_commitment_state_16way_strided_mode(
            high_base, packet_stride, commitment[1],
            bv->avx512bw_transpose_ready) != 0)
        return 0u;
    if (dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &bv->key_a, &bv->key_b, commitment[0], hmac_a[0], hmac_b[0]) != 0 ||
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &bv->key_a, &bv->key_b, commitment[1], hmac_a[1], hmac_b[1]) != 0)
        return 0u;

    const dp_batch16_hmac_masks_t m0 = compare_hmac_states_avx512_strided(
        packet_base, packet_stride, hmac_a[0], hmac_b[0],
        bv->avx512bw_transpose_ready);
    const dp_batch16_hmac_masks_t m1 = compare_hmac_states_avx512_strided(
        high_base, packet_stride, hmac_a[1], hmac_b[1],
        bv->avx512bw_transpose_ready);
    return (uint32_t)(m0.hmac_a_ok & m0.hmac_b_ok) |
           ((uint32_t)(m1.hmac_a_ok & m1.hmac_b_ok) << 16);
}

void dp_fast_verify_batch32(dp_fast_verifier_batch_t *bv,
                            const uint8_t *const pkt_bytes[32], size_t pkt_len,
                            dp_batch_verify_outcome_t out[32], uint64_t out_nonce[32]) {
    if (!bv || !pkt_bytes || !out || !out_nonce || pkt_len != DP_PACKET_LEN) {
        if (out && out_nonce) {
            for (int p = 0; p < 32; ++p) {
                out[p] = DP_BVERIFY_BAD_LENGTH;
                out_nonce[p] = 0;
            }
        }
        return;
    }
    prefetch_batch16(pkt_bytes + 16);
    dp_fast_verify_batch16(bv, pkt_bytes, pkt_len, out, out_nonce);
    dp_fast_verify_batch16(bv, pkt_bytes + 16, pkt_len, out + 16, out_nonce + 16);
}

uint32_t dp_fast_verify_batch32_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *const pkt_bytes[32],
                                     size_t pkt_len,
                                     uint64_t out_nonce[32]) {
    if (!bv || !pkt_bytes || !out_nonce || pkt_len != DP_PACKET_LEN) {
        if (out_nonce) memset(out_nonce, 0, 32 * sizeof(*out_nonce));
        return 0u;
    }

    prefetch_batch16(pkt_bytes + 16);
    int all_structurally_valid = 1;
    /* The production case is a complete valid batch.  Validate the fixed
     * header and stage the nonce in one pass instead of walking the pointer
     * array twice.  If a lane is malformed the exact legacy fallback below
     * overwrites every nonce/outcome as before. */
    for (int p = 0; p < 32; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt || pkt[16] != DP_VERSION || pkt[17] != DP_ALGO_SUITE) {
            all_structurally_valid = 0;
            break;
        }
        out_nonce[p] = get_u64_le(pkt);
    }
    if (all_structurally_valid && bv->avx512_ready) {
        return dp_fast_verify_batch32_mask_staged_avx512(bv, pkt_bytes);
    }

    const uint32_t low = dp_fast_verify_batch16_mask(
        bv, pkt_bytes, pkt_len, out_nonce);
    const uint32_t high = dp_fast_verify_batch16_mask(
        bv, pkt_bytes + 16, pkt_len, out_nonce + 16);
    return low | (high << 16);
}

uint16_t dp_fast_verify_packed16_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *packet_base,
                                     size_t packet_stride,
                                     size_t pkt_len,
                                     uint64_t out_nonce[16]) {
    if (!bv || !packet_base || !out_nonce || pkt_len != DP_PACKET_LEN ||
        packet_stride < pkt_len || !bv->avx512_ready) {
        if (out_nonce) memset(out_nonce, 0, 16u * sizeof(*out_nonce));
        return 0u;
    }
    for (int lane = 0; lane < 16; ++lane) {
        const uint8_t *packet = packet_base + (size_t)lane * packet_stride;
        if (packet[16] != DP_VERSION || packet[17] != DP_ALGO_SUITE)
            return 0u;
        out_nonce[lane] = get_u64_le(packet);
    }
    dp_batch16_hmac_masks_t masks;
    if (dp_fast_verify_packed16_state_avx512(
            bv, packet_base, packet_stride, &masks) != 0)
        return 0u;
    return (uint16_t)(masks.hmac_a_ok & masks.hmac_b_ok);
}

uint32_t dp_fast_verify_packed32_mask(dp_fast_verifier_batch_t *bv,
                                     const uint8_t *packet_base,
                                     size_t packet_stride,
                                     size_t pkt_len,
                                     uint64_t out_nonce[32]) {
    if (!bv || !packet_base || !out_nonce || pkt_len != DP_PACKET_LEN ||
        packet_stride < pkt_len || !bv->avx512_ready) {
        if (out_nonce) memset(out_nonce, 0, 32u * sizeof(*out_nonce));
        return 0u;
    }

    const uint8_t *high = packet_base + 16u * packet_stride;
    for (int lane = 0; lane < 16; ++lane) {
        __builtin_prefetch(high + (size_t)lane * packet_stride, 0, 1);
        __builtin_prefetch(high + (size_t)lane * packet_stride + 128u, 0, 1);
        __builtin_prefetch(high + (size_t)lane * packet_stride + 256u, 0, 1);
    }
    for (int lane = 0; lane < 32; ++lane) {
        const uint8_t *packet = packet_base + (size_t)lane * packet_stride;
        if (packet[16] != DP_VERSION || packet[17] != DP_ALGO_SUITE)
            return 0u;
        out_nonce[lane] = get_u64_le(packet);
    }
    return dp_fast_verify_packed32_mask_staged_avx512(
        bv, packet_base, packet_stride);
}

static void dp_fast_verify_batch16_general(dp_fast_verifier_batch_t *bv,
                             const uint8_t *const pkt_bytes[16], size_t pkt_len,
                             dp_batch_verify_outcome_t out[16], uint64_t out_nonce[16]) {
    uint8_t msg_a[16][DP_PULSE_MESSAGE_LEN];
    uint8_t msg_b[16][DP_PULSE_MESSAGE_LEN];
    const dp_hmac_key_t *keys_a[16], *keys_b[16];
    const uint8_t *msgs_a[16], *msgs_b[16];
    size_t msglens_a[16], msglens_b[16];
    const uint8_t *sig_a[16], *sig_b[16];
    int lane_enabled[16];
    for (int p = 0; p < 16; ++p) lane_enabled[p] = 0;

    /* All 16 lanes here are real packets -- a perfect width match for
     * the 16-way AVX-512 multiblock commitment call (or its internal
     * two-pass AVX2 fallback), unlike dp_fast_verify_batch8(), whose
     * 8-packet commitment call only ever uses 8-way AVX2 even when
     * AVX-512 is available. */
    const uint8_t *commit_inputs[16];
    uint8_t commitments[16][32];

    if (!bv || !pkt_bytes || !out || !out_nonce || pkt_len != DP_PACKET_LEN) {
        for (int p = 0; p < 16; ++p) {
            out[p] = DP_BVERIFY_BAD_LENGTH;
            out_nonce[p] = 0;
        }
        return;
    }

    static const uint8_t zero_commit_input[COMMIT_INPUT_LEN] = {0};

    for (int p = 0; p < 16; ++p) {
        const uint8_t *pkt = pkt_bytes[p];
        if (!pkt) {
            out[p] = DP_BVERIFY_BAD_LENGTH;
            out_nonce[p] = 0;
            commit_inputs[p] = zero_commit_input;
        } else {
            out_nonce[p] = get_u64_le(pkt);
            commit_inputs[p] = pkt;
            if (pkt[16] != DP_VERSION) {
                out[p] = DP_BVERIFY_UNSUPPORTED_VERSION;
            } else if (pkt[17] != DP_ALGO_SUITE) {
                out[p] = DP_BVERIFY_UNSUPPORTED_SUITE;
            } else {
                lane_enabled[p] = 1;
                out[p] = DP_BVERIFY_PREFILTER_VALID; /* tentative, until HMAC check below */
            }
        }
    }

    /* One native 16-way multiblock SHA-256 pass computes all 16
     * packets' commitment hashes -- the step that dominates per-packet
     * cost -- instead of the two 8-way AVX2 passes an 8-wide commitment
     * call would need to cover the same 16 packets. */
    dp_sha256_multiblock_avx512_16way(commit_inputs, COMMIT_INPUT_LEN, commitments);

    for (int p = 0; p < 16; ++p) {
        if (lane_enabled[p]) {
            const uint8_t *pkt = pkt_bytes[p];
            build_pulse_message(msg_a[p], DP_DOMAIN_A, commitments[p], 0);
            build_pulse_message(msg_b[p], DP_DOMAIN_B, commitments[p], 1);
            sig_a[p] = pkt + 18 + DP_CIPHERTEXT_FIELD_LEN;
            sig_b[p] = sig_a[p] + 32;
        } else {
            memset(msg_a[p], 0, sizeof(msg_a[p]));
            memset(msg_b[p], 0, sizeof(msg_b[p]));
            sig_a[p] = msg_a[p];
            sig_b[p] = msg_b[p];
        }
        msgs_a[p] = msg_a[p];
        msglens_a[p] = DP_PULSE_MESSAGE_LEN;
        keys_a[p] = &bv->key_a;
        msgs_b[p] = msg_b[p];
        msglens_b[p] = DP_PULSE_MESSAGE_LEN;
        keys_b[p] = &bv->key_b;
    }

    {
        uint8_t digests_a[16][32], digests_b[16][32];
        int fail_a = dp_hmac_sha256_16way(keys_a, msgs_a, msglens_a, digests_a) != 0;
        int fail_b = dp_hmac_sha256_16way(keys_b, msgs_b, msglens_b, digests_b) != 0;
        if (fail_a || fail_b) {
            for (int p = 0; p < 16; ++p) if (lane_enabled[p]) out[p] = DP_BVERIFY_BAD_LENGTH;
            return;
        }
        for (int p = 0; p < 16; ++p) {
            if (!lane_enabled[p]) continue;
            if (!ct_equal_32(digests_a[p], sig_a[p])) {
                out[p] = DP_BVERIFY_HMAC_A_FAILED;
            } else if (!ct_equal_32(digests_b[p], sig_b[p])) {
                out[p] = DP_BVERIFY_HMAC_B_FAILED;
            } else {
                out[p] = DP_BVERIFY_PREFILTER_VALID;
            }
        }
    }
}

static void fast_verify_single_selected(dp_fast_verifier_batch_t *bv,
                                        const uint8_t *pkt_bytes,
                                        size_t pkt_len,
                                        int use_shani,
                                        dp_batch_verify_outcome_t *out,
                                        uint64_t *out_nonce) {
    if (!bv || !pkt_bytes || !out || !out_nonce || pkt_len != DP_PACKET_LEN) {
        if (out) *out = DP_BVERIFY_BAD_LENGTH;
        if (out_nonce) *out_nonce = 0;
        return;
    }

    *out_nonce = get_u64_le(pkt_bytes);

    if (pkt_bytes[16] != DP_VERSION) {
        *out = DP_BVERIFY_UNSUPPORTED_VERSION;
        return;
    }
    if (pkt_bytes[17] != DP_ALGO_SUITE) {
        *out = DP_BVERIFY_UNSUPPORTED_SUITE;
        return;
    }

    uint8_t commitment[32];
    if (use_shani)
        dp_sha256_shani(pkt_bytes, COMMIT_INPUT_LEN, commitment);
    else
        dp_sha256(pkt_bytes, COMMIT_INPUT_LEN, commitment);

    uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    build_pulse_message(msg_a, DP_DOMAIN_A, commitment, 0);
    build_pulse_message(msg_b, DP_DOMAIN_B, commitment, 1);

    const uint8_t *sig_a = pkt_bytes + 18 + DP_CIPHERTEXT_FIELD_LEN;
    const uint8_t *sig_b = sig_a + 32;

    uint8_t digest_a[32], digest_b[32];
    int fail;
    if (use_shani) {
        fail = dp_hmac_sha256_shani(&bv->key_a, msg_a, sizeof(msg_a), digest_a) != 0 ||
               dp_hmac_sha256_shani(&bv->key_b, msg_b, sizeof(msg_b), digest_b) != 0;
    } else {
        fail = dp_hmac_sha256_scalar(&bv->key_a, msg_a, sizeof(msg_a), digest_a) != 0 ||
               dp_hmac_sha256_scalar(&bv->key_b, msg_b, sizeof(msg_b), digest_b) != 0;
    }
    if (fail) {
        *out = DP_BVERIFY_BAD_LENGTH;
        return;
    }

    /* Both independent Pulse A/B digests are always calculated above before
     * either comparison, preserving the dual-HMAC timing and decision model. */
    if (!ct_equal_32(digest_a, sig_a))
        *out = DP_BVERIFY_HMAC_A_FAILED;
    else if (!ct_equal_32(digest_b, sig_b))
        *out = DP_BVERIFY_HMAC_B_FAILED;
    else
        *out = DP_BVERIFY_PREFILTER_VALID;
}

void dp_fast_verify_single_scalar(dp_fast_verifier_batch_t *bv,
                                   const uint8_t *pkt_bytes, size_t pkt_len,
                                   dp_batch_verify_outcome_t *out,
                                   uint64_t *out_nonce) {
    fast_verify_single_selected(bv, pkt_bytes, pkt_len, 0, out, out_nonce);
}

void dp_fast_verify_single_shani(dp_fast_verifier_batch_t *bv,
                                  const uint8_t *pkt_bytes, size_t pkt_len,
                                  dp_batch_verify_outcome_t *out,
                                  uint64_t *out_nonce) {
    /* Cache only the immutable CPU capability. The actual scalar path has a
     * separate public identity so runtime reporting can never call it SHA-NI. */
    static _Atomic int use_shani_cached = -1;
    int cached = atomic_load_explicit(&use_shani_cached, memory_order_relaxed);
    if (cached < 0) {
        cached = dp_cpu_has_sha_ni() ? 1 : 0;
        atomic_store_explicit(&use_shani_cached, cached, memory_order_relaxed);
    }
    fast_verify_single_selected(bv, pkt_bytes, pkt_len, cached,
                                out, out_nonce);
}

int dp_fast_verifier_batch_commit_nonce(dp_fast_verifier_batch_t *bv, uint64_t nonce) {
    if (!bv) return -1;
    return dp_nonce_set_contains_and_add(&bv->committed_nonces, nonce);
}
