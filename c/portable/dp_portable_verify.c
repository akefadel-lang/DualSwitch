#include "dp_portable_verify.h"

#include <limits.h>
#include <string.h>

#define DP_PORTABLE_HMAC_BLOCK_LEN 64u
#define DP_PORTABLE_COMMIT_INPUT_LEN (8u + 8u + 1u + 1u + DP_CIPHERTEXT_FIELD_LEN)

static const uint32_t dp_portable_sha256_h0[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

static void dp_portable_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0u) *p++ = 0u;
}

static void dp_portable_store_be32(uint8_t *dst, uint32_t value) {
    dst[0] = (uint8_t)(value >> 24);
    dst[1] = (uint8_t)(value >> 16);
    dst[2] = (uint8_t)(value >> 8);
    dst[3] = (uint8_t)value;
}

static uint64_t dp_portable_load_u64_le(const uint8_t *src) {
    uint64_t value = 0u;
    for (unsigned i = 0; i < 8u; ++i)
        value |= (uint64_t)src[i] << (8u * i);
    return value;
}

static void dp_portable_store_u64_le(uint8_t *dst, uint64_t value) {
    for (unsigned i = 0; i < 8u; ++i)
        dst[i] = (uint8_t)(value >> (8u * i));
}

static int dp_portable_ct_equal_32(const uint8_t a[32],
                                   const uint8_t b[32]) {
    uint8_t diff = 0u;
    for (size_t i = 0; i < 32u; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static int dp_portable_is_power_of_two(size_t value) {
    return value != 0u && (value & (value - 1u)) == 0u;
}

static void dp_portable_hmac_key_init(dp_portable_hmac_key_t *key_state,
                                      const uint8_t *key,
                                      size_t key_len) {
    uint8_t key_block[DP_PORTABLE_HMAC_BLOCK_LEN];
    uint8_t inner_block[DP_PORTABLE_HMAC_BLOCK_LEN];
    uint8_t outer_block[DP_PORTABLE_HMAC_BLOCK_LEN];

    memset(key_block, 0, sizeof(key_block));
    if (key_len > sizeof(key_block)) {
        dp_sha256(key, key_len, key_block);
    } else if (key_len != 0u) {
        memcpy(key_block, key, key_len);
    }

    for (size_t i = 0; i < sizeof(key_block); ++i) {
        inner_block[i] = (uint8_t)(key_block[i] ^ 0x36u);
        outer_block[i] = (uint8_t)(key_block[i] ^ 0x5cu);
    }

    memcpy(key_state->inner_state, dp_portable_sha256_h0,
           sizeof(key_state->inner_state));
    memcpy(key_state->outer_state, dp_portable_sha256_h0,
           sizeof(key_state->outer_state));
    dp_sha256_compress_scalar(key_state->inner_state, inner_block);
    dp_sha256_compress_scalar(key_state->outer_state, outer_block);

    dp_portable_secure_zero(key_block, sizeof(key_block));
    dp_portable_secure_zero(inner_block, sizeof(inner_block));
    dp_portable_secure_zero(outer_block, sizeof(outer_block));
}

/* DualSwitch Pulse messages are fixed at 46 bytes, so the HMAC inner finish
 * and outer finish each fit in one SHA-256 block after the precomputed key
 * block. */
static int dp_portable_hmac_pulse(const dp_portable_hmac_key_t *key_state,
                                  const char domain[6],
                                  const uint8_t commitment[32],
                                  uint64_t pulse_id,
                                  uint8_t out[32]) {
    uint8_t block[DP_PORTABLE_HMAC_BLOCK_LEN];
    uint8_t inner_digest[32];
    uint32_t state[8];
    const uint64_t inner_bit_len =
        (uint64_t)(DP_PORTABLE_HMAC_BLOCK_LEN + DP_PULSE_MESSAGE_LEN) * 8u;
    const uint64_t outer_bit_len =
        (uint64_t)(DP_PORTABLE_HMAC_BLOCK_LEN + 32u) * 8u;

    if (!key_state || !domain || !commitment || !out) return -1;

    memset(block, 0, sizeof(block));
    memcpy(block, domain, 6u);
    memcpy(block + 6u, commitment, 32u);
    dp_portable_store_u64_le(block + 38u, pulse_id);
    block[DP_PULSE_MESSAGE_LEN] = 0x80u;
    for (unsigned i = 0; i < 8u; ++i)
        block[63u - i] = (uint8_t)(inner_bit_len >> (8u * i));

    memcpy(state, key_state->inner_state, sizeof(state));
    dp_sha256_compress_scalar(state, block);
    for (unsigned i = 0; i < 8u; ++i)
        dp_portable_store_be32(inner_digest + 4u * i, state[i]);

    memset(block, 0, sizeof(block));
    memcpy(block, inner_digest, sizeof(inner_digest));
    block[32] = 0x80u;
    for (unsigned i = 0; i < 8u; ++i)
        block[63u - i] = (uint8_t)(outer_bit_len >> (8u * i));

    memcpy(state, key_state->outer_state, sizeof(state));
    dp_sha256_compress_scalar(state, block);
    for (unsigned i = 0; i < 8u; ++i)
        dp_portable_store_be32(out + 4u * i, state[i]);

    dp_portable_secure_zero(block, sizeof(block));
    dp_portable_secure_zero(inner_digest, sizeof(inner_digest));
    dp_portable_secure_zero(state, sizeof(state));
    return 0;
}

static int dp_portable_packet_commitment(const uint8_t *packet,
                                         size_t packet_len,
                                         uint8_t out[32]) {
    if (!packet || packet_len != DP_PACKET_LEN || !out) return -1;
    /* The commitment input is exactly the first 274 wire bytes:
     * nonce || timestamp || version || suite || ciphertext_field. */
    dp_sha256(packet, DP_PORTABLE_COMMIT_INPUT_LEN, out);
    return 0;
}

int dp_portable_verifier_init(dp_portable_verifier_t *verifier,
                              const uint8_t *hmac_key_a,
                              size_t hmac_key_a_len,
                              const uint8_t *hmac_key_b,
                              size_t hmac_key_b_len,
                              uint64_t *replay_slots,
                              size_t replay_size) {
    if (!verifier ||
        (hmac_key_a_len != 0u && !hmac_key_a) ||
        (hmac_key_b_len != 0u && !hmac_key_b) ||
        hmac_key_a_len > (size_t)INT_MAX ||
        hmac_key_b_len > (size_t)INT_MAX) {
        return -1;
    }
    if ((replay_slots == NULL) != (replay_size == 0u)) return -1;
    if (replay_size != 0u &&
        (replay_size < DP_PORTABLE_REPLAY_MIN_SIZE ||
         !dp_portable_is_power_of_two(replay_size))) {
        return -1;
    }

    memset(verifier, 0, sizeof(*verifier));
    dp_portable_hmac_key_init(&verifier->key_a, hmac_key_a, hmac_key_a_len);
    dp_portable_hmac_key_init(&verifier->key_b, hmac_key_b, hmac_key_b_len);
    if (replay_size != 0u) {
        memset(replay_slots, 0, replay_size * sizeof(*replay_slots));
        verifier->replay_slots = replay_slots;
        verifier->replay_size = replay_size;
        verifier->replay_mask = replay_size - 1u;
        verifier->replay_enabled = 1u;
    }
    verifier->initialized = 1u;
    return 0;
}

void dp_portable_verifier_clear(dp_portable_verifier_t *verifier) {
    if (!verifier) return;
    if (verifier->replay_slots && verifier->replay_size != 0u)
        dp_portable_secure_zero(verifier->replay_slots,
                                verifier->replay_size * sizeof(uint64_t));
    dp_portable_secure_zero(verifier, sizeof(*verifier));
}

dp_portable_verify_outcome_t dp_portable_verify_packet(
    const dp_portable_verifier_t *verifier,
    const uint8_t *packet,
    size_t packet_len,
    uint64_t *out_sequence) {
    uint8_t commitment[32];
    uint8_t digest_a[32];
    uint8_t digest_b[32];
    const uint8_t *wire_a;
    const uint8_t *wire_b;
    uint64_t sequence;
    dp_portable_verify_outcome_t outcome = DP_PORTABLE_VERIFY_INTERNAL_ERROR;

    if (!verifier || !verifier->initialized || !packet ||
        packet_len != DP_PACKET_LEN) {
        return DP_PORTABLE_VERIFY_BAD_LENGTH;
    }

    sequence = dp_portable_load_u64_le(packet);
    if (out_sequence) *out_sequence = sequence;
    if (packet[16] != DP_VERSION)
        return DP_PORTABLE_VERIFY_UNSUPPORTED_VERSION;
    if (packet[17] != DP_ALGO_SUITE)
        return DP_PORTABLE_VERIFY_UNSUPPORTED_SUITE;
    if (dp_portable_packet_commitment(packet, packet_len, commitment) != 0)
        goto done;
    /* Compute both independent pulses before branching on either result.
     * This preserves the dual-HMAC philosophy on the scalar single-packet
     * path and prevents an HMAC-A failure from skipping all Pulse-B work. */
    if (dp_portable_hmac_pulse(&verifier->key_a, DP_DOMAIN_A,
                               commitment, 0u, digest_a) != 0 ||
        dp_portable_hmac_pulse(&verifier->key_b, DP_DOMAIN_B,
                               commitment, 1u, digest_b) != 0)
        goto done;
    wire_a = packet + DP_PORTABLE_COMMIT_INPUT_LEN;
    wire_b = wire_a + 32u;
    {
        const int hmac_a_ok = dp_portable_ct_equal_32(digest_a, wire_a);
        const int hmac_b_ok = dp_portable_ct_equal_32(digest_b, wire_b);
        if (!hmac_a_ok)
            outcome = DP_PORTABLE_VERIFY_HMAC_A_FAILED;
        else if (!hmac_b_ok)
            outcome = DP_PORTABLE_VERIFY_HMAC_B_FAILED;
        else
            outcome = DP_PORTABLE_VERIFY_VALID;
    }

done:
    dp_portable_secure_zero(commitment, sizeof(commitment));
    dp_portable_secure_zero(digest_a, sizeof(digest_a));
    dp_portable_secure_zero(digest_b, sizeof(digest_b));
    return outcome;
}

int dp_portable_commit_sequence_owned(dp_portable_verifier_t *verifier,
                                      uint64_t sequence) {
    size_t slot;
    if (!verifier || !verifier->initialized || !verifier->replay_enabled ||
        !verifier->replay_slots || verifier->replay_size == 0u ||
        sequence == 0u) {
        return -1;
    }

    if (verifier->replay_highest != 0u &&
        sequence <= verifier->replay_highest &&
        verifier->replay_highest - sequence >= (uint64_t)verifier->replay_size) {
        return 1;
    }

    slot = (size_t)(sequence & (uint64_t)verifier->replay_mask);
    if (verifier->replay_slots[slot] == sequence) return 1;
    verifier->replay_slots[slot] = sequence;
    if (sequence > verifier->replay_highest)
        verifier->replay_highest = sequence;
    return 0;
}

dp_portable_verify_outcome_t dp_portable_verify_and_commit_owned(
    dp_portable_verifier_t *verifier,
    const uint8_t *packet,
    size_t packet_len,
    uint64_t *out_sequence) {
    uint64_t sequence = 0u;
    dp_portable_verify_outcome_t outcome =
        dp_portable_verify_packet(verifier, packet, packet_len, &sequence);
    int replay_rc;
    if (out_sequence) *out_sequence = sequence;
    if (outcome != DP_PORTABLE_VERIFY_VALID) return outcome;
    replay_rc = dp_portable_commit_sequence_owned(verifier, sequence);
    if (replay_rc > 0) return DP_PORTABLE_VERIFY_REPLAY;
    if (replay_rc < 0) return DP_PORTABLE_VERIFY_INTERNAL_ERROR;
    return DP_PORTABLE_VERIFY_VALID;
}

const char *dp_portable_verify_outcome_name(
    dp_portable_verify_outcome_t outcome) {
    switch (outcome) {
        case DP_PORTABLE_VERIFY_VALID: return "valid";
        case DP_PORTABLE_VERIFY_REPLAY: return "replay";
        case DP_PORTABLE_VERIFY_HMAC_A_FAILED: return "hmac_a_failed";
        case DP_PORTABLE_VERIFY_HMAC_B_FAILED: return "hmac_b_failed";
        case DP_PORTABLE_VERIFY_BAD_LENGTH: return "bad_length";
        case DP_PORTABLE_VERIFY_UNSUPPORTED_VERSION:
            return "unsupported_version";
        case DP_PORTABLE_VERIFY_UNSUPPORTED_SUITE:
            return "unsupported_suite";
        case DP_PORTABLE_VERIFY_INTERNAL_ERROR: return "internal_error";
        default: return "unknown";
    }
}
