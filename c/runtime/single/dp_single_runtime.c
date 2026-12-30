#include "dp_single_runtime.h"

int dp_single_runtime_init(dp_single_runtime_t *runtime,
                           const uint8_t *hmac_key_a,
                           size_t hmac_key_a_len,
                           const uint8_t *hmac_key_b,
                           size_t hmac_key_b_len,
                           uint64_t *replay_slots,
                           size_t replay_size) {
    return dp_portable_verifier_init(runtime,
                                     hmac_key_a, hmac_key_a_len,
                                     hmac_key_b, hmac_key_b_len,
                                     replay_slots, replay_size);
}

void dp_single_runtime_clear(dp_single_runtime_t *runtime) {
    dp_portable_verifier_clear(runtime);
}

dp_single_runtime_outcome_t dp_single_runtime_prefilter(
    const dp_single_runtime_t *runtime,
    const uint8_t *packet,
    size_t packet_len,
    uint64_t *out_sequence) {
    return dp_portable_verify_packet(runtime, packet, packet_len, out_sequence);
}

int dp_single_runtime_commit_authenticated(dp_single_runtime_t *runtime,
                                           uint64_t sequence) {
    return dp_portable_commit_sequence_owned(runtime, sequence);
}
