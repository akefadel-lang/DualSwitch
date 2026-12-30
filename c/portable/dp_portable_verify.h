/*
 * DualSwitch v6 target-first portable prefilter.
 *
 * Properties:
 *   - fixed 338-byte wire format
 *   - scalar FIPS 180-4 SHA-256/HMAC only
 *   - no OpenSSL dependency
 *   - no heap allocation
 *   - no pthread/worker/runtime dependency
 *   - caller-owned bounded replay storage
 *
 * The prefilter deliberately separates authentication from replay commit.
 * A caller that also performs AES-GCM/schema validation MUST commit the
 * sequence only after those later checks succeed, so a forged packet cannot
 * burn the authentic packet's replay slot.
 */
#ifndef DOUBLEPULSE_DP_PORTABLE_VERIFY_H
#define DOUBLEPULSE_DP_PORTABLE_VERIFY_H

#include "../dp_packet.h"
#include "../dp_sha256_core.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_PORTABLE_REPLAY_MIN_SIZE 64u

typedef enum {
    DP_PORTABLE_VERIFY_VALID = 0,
    DP_PORTABLE_VERIFY_REPLAY,
    DP_PORTABLE_VERIFY_HMAC_A_FAILED,
    DP_PORTABLE_VERIFY_HMAC_B_FAILED,
    DP_PORTABLE_VERIFY_BAD_LENGTH,
    DP_PORTABLE_VERIFY_UNSUPPORTED_VERSION,
    DP_PORTABLE_VERIFY_UNSUPPORTED_SUITE,
    DP_PORTABLE_VERIFY_INTERNAL_ERROR,
} dp_portable_verify_outcome_t;

typedef struct {
    uint32_t inner_state[8];
    uint32_t outer_state[8];
} dp_portable_hmac_key_t;

typedef struct {
    dp_portable_hmac_key_t key_a;
    dp_portable_hmac_key_t key_b;
    uint64_t *replay_slots;
    size_t replay_size;
    size_t replay_mask;
    uint64_t replay_highest;
    uint8_t replay_enabled;
    uint8_t initialized;
} dp_portable_verifier_t;

/* replay_slots may be NULL only when replay_size is zero. When enabled,
 * replay_size must be a power of two and at least DP_PORTABLE_REPLAY_MIN_SIZE.
 * Storage is zeroed by init and remains owned by the caller. */
int dp_portable_verifier_init(dp_portable_verifier_t *verifier,
                              const uint8_t *hmac_key_a,
                              size_t hmac_key_a_len,
                              const uint8_t *hmac_key_b,
                              size_t hmac_key_b_len,
                              uint64_t *replay_slots,
                              size_t replay_size);

/* Clears key state and replay metadata. Caller-owned replay storage is zeroed
 * before the verifier forgets it. */
void dp_portable_verifier_clear(dp_portable_verifier_t *verifier);

/* Verifies length, version, suite, commitment, Pulse A and Pulse B.
 * Does not alter replay state. */
dp_portable_verify_outcome_t dp_portable_verify_packet(
    const dp_portable_verifier_t *verifier,
    const uint8_t *packet,
    size_t packet_len,
    uint64_t *out_sequence);

/* Single-owner bounded exact replay commit. The caller must serialize access
 * to a verifier instance. Returns 0=new, 1=replay/stale, -1=invalid state. */
int dp_portable_commit_sequence_owned(dp_portable_verifier_t *verifier,
                                      uint64_t sequence);

/* Convenience for applications whose portable prefilter is the final
 * authentication stage. Full DualSwitch receivers that still need AES-GCM
 * and inner-schema checks should use verify_packet(), perform those checks,
 * and only then call commit_sequence_owned(). */
dp_portable_verify_outcome_t dp_portable_verify_and_commit_owned(
    dp_portable_verifier_t *verifier,
    const uint8_t *packet,
    size_t packet_len,
    uint64_t *out_sequence);

const char *dp_portable_verify_outcome_name(
    dp_portable_verify_outcome_t outcome);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_PORTABLE_VERIFY_H */
