/* DualSwitch v6 prefilter verifier.
 *
 * IMPORTANT: a valid Pulse A/B result is not a final packet acceptance.
 * The verifier deliberately does not consume/commit the packet nonce. The
 * receiver must first authenticate/decrypt AES-GCM and validate the inner
 * schema, then call dp_fast_verifier_commit_nonce(). This ordering prevents a
 * modified ciphertext from burning the nonce of the authentic packet.
 */
#ifndef DOUBLEPULSE_DP_FAST_VERIFY_H
#define DOUBLEPULSE_DP_FAST_VERIFY_H

#include "dp_packet.h"
#include "dp_nonce_set.h"
#include <openssl/hmac.h>
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DP_VERIFY_PREFILTER_VALID = 0,
    DP_VERIFY_REPLAY,
    DP_VERIFY_HMAC_A_FAILED,
    DP_VERIFY_HMAC_B_FAILED,
    DP_VERIFY_BAD_LENGTH,
    DP_VERIFY_UNSUPPORTED_VERSION,
    DP_VERIFY_UNSUPPORTED_SUITE,
    DP_VERIFY_INTERNAL_ERROR,
} dp_verify_outcome_t;

typedef struct {
    HMAC_CTX *base_a;
    HMAC_CTX *base_b;
    pthread_key_t scratch_key;
    int scratch_key_valid;
    dp_nonce_set_t committed_nonces;
} dp_fast_verifier_t;

dp_fast_verifier_t *dp_fast_verifier_new(const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                          const uint8_t *hmac_key_b, size_t hmac_key_b_len);
/* All worker threads that used fv must be joined before this call. */
void dp_fast_verifier_free(dp_fast_verifier_t *fv);

/* Verifies packet length, version/suite and both commitment HMACs.
 * Does not alter replay state. */
dp_verify_outcome_t dp_fast_verify_packet(dp_fast_verifier_t *fv,
                                           const uint8_t *pkt_bytes, size_t pkt_len,
                                           uint64_t *out_nonce);

/* Final atomic replay commit. Return 0=newly committed, 1=replay, -1=error. */
int dp_fast_verifier_commit_nonce(dp_fast_verifier_t *fv, uint64_t nonce);

/* Cheap advisory check only. A caller must still use commit_nonce atomically. */
int dp_fast_verifier_nonce_committed(dp_fast_verifier_t *fv, uint64_t nonce);

#ifdef __cplusplus
}
#endif

#endif
