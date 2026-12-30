/* Thin target-first single-session runtime over the portable prefilter. */
#ifndef DOUBLEPULSE_DP_SINGLE_RUNTIME_H
#define DOUBLEPULSE_DP_SINGLE_RUNTIME_H

#include "../../portable/dp_portable_verify.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef dp_portable_verifier_t dp_single_runtime_t;
typedef dp_portable_verify_outcome_t dp_single_runtime_outcome_t;

int dp_single_runtime_init(dp_single_runtime_t *runtime,
                           const uint8_t *hmac_key_a,
                           size_t hmac_key_a_len,
                           const uint8_t *hmac_key_b,
                           size_t hmac_key_b_len,
                           uint64_t *replay_slots,
                           size_t replay_size);
void dp_single_runtime_clear(dp_single_runtime_t *runtime);

dp_single_runtime_outcome_t dp_single_runtime_prefilter(
    const dp_single_runtime_t *runtime,
    const uint8_t *packet,
    size_t packet_len,
    uint64_t *out_sequence);

int dp_single_runtime_commit_authenticated(dp_single_runtime_t *runtime,
                                           uint64_t sequence);

#ifdef __cplusplus
}
#endif

#endif
