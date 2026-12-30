#include "dp_fast_verify.h"

#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <openssl/crypto.h>

typedef struct {
    HMAC_CTX *scratch_a;
    HMAC_CTX *scratch_b;
} dp_fast_verify_scratch_t;

static void scratch_destructor(void *ptr) {
    dp_fast_verify_scratch_t *scratch = (dp_fast_verify_scratch_t *)ptr;
    if (!scratch) return;
    HMAC_CTX_free(scratch->scratch_a);
    HMAC_CTX_free(scratch->scratch_b);
    free(scratch);
}

static dp_fast_verify_scratch_t *get_thread_scratch(dp_fast_verifier_t *fv) {
    dp_fast_verify_scratch_t *scratch;
    if (!fv || !fv->scratch_key_valid) return NULL;
    scratch = (dp_fast_verify_scratch_t *)pthread_getspecific(fv->scratch_key);
    if (scratch) return scratch;

    scratch = (dp_fast_verify_scratch_t *)calloc(1, sizeof(*scratch));
    if (!scratch) return NULL;
    scratch->scratch_a = HMAC_CTX_new();
    scratch->scratch_b = HMAC_CTX_new();
    if (!scratch->scratch_a || !scratch->scratch_b ||
        pthread_setspecific(fv->scratch_key, scratch) != 0) {
        scratch_destructor(scratch);
        return NULL;
    }
    return scratch;
}

dp_fast_verifier_t *dp_fast_verifier_new(const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                          const uint8_t *hmac_key_b, size_t hmac_key_b_len) {
    dp_fast_verifier_t *fv;
    if (hmac_key_a_len > INT_MAX || hmac_key_b_len > INT_MAX ||
        (hmac_key_a_len != 0 && hmac_key_a == NULL) ||
        (hmac_key_b_len != 0 && hmac_key_b == NULL)) {
        return NULL;
    }
    fv = (dp_fast_verifier_t *)calloc(1, sizeof(*fv));
    if (!fv) return NULL;
    if (dp_nonce_set_init(&fv->committed_nonces, 1024) != 0) {
        free(fv);
        return NULL;
    }
    if (pthread_key_create(&fv->scratch_key, scratch_destructor) != 0) {
        dp_nonce_set_free(&fv->committed_nonces);
        free(fv);
        return NULL;
    }
    fv->scratch_key_valid = 1;
    fv->base_a = HMAC_CTX_new();
    fv->base_b = HMAC_CTX_new();
    if (!fv->base_a || !fv->base_b ||
        !HMAC_Init_ex(fv->base_a, hmac_key_a, (int)hmac_key_a_len, EVP_sha256(), NULL) ||
        !HMAC_Init_ex(fv->base_b, hmac_key_b, (int)hmac_key_b_len, EVP_sha256(), NULL)) {
        dp_fast_verifier_free(fv);
        return NULL;
    }
    return fv;
}

void dp_fast_verifier_free(dp_fast_verifier_t *fv) {
    if (!fv) return;
    HMAC_CTX_free(fv->base_a);
    HMAC_CTX_free(fv->base_b);
    if (fv->scratch_key_valid) {
        /* pthread_key_delete does not run destructors. The caller must join
         * worker threads before freeing the verifier; clean the current
         * thread's slot explicitly so the common single-thread path leaks no
         * HMAC contexts. Exited workers have already run the key destructor. */
        dp_fast_verify_scratch_t *scratch =
            (dp_fast_verify_scratch_t *)pthread_getspecific(fv->scratch_key);
        if (scratch != NULL) {
            (void)pthread_setspecific(fv->scratch_key, NULL);
            scratch_destructor(scratch);
        }
        pthread_key_delete(fv->scratch_key);
    }
    dp_nonce_set_free(&fv->committed_nonces);
    OPENSSL_cleanse(fv, sizeof(*fv));
    free(fv);
}

static int calculate_hmac(HMAC_CTX *dst,
                          HMAC_CTX *base,
                          const char *domain,
                          const uint8_t commitment[DP_COMMITMENT_LEN],
                          uint64_t pulse_id,
                          uint8_t digest[32]) {
    uint8_t msg[DP_PULSE_MESSAGE_LEN];
    unsigned int digest_len = 0;
    size_t msg_len = dp_build_pulse_message(msg, domain, 6, commitment, pulse_id);
    if (msg_len != DP_PULSE_MESSAGE_LEN) return 0;
    if (!HMAC_CTX_copy(dst, base)) return 0;
    if (!HMAC_Update(dst, msg, msg_len)) return 0;
    if (!HMAC_Final(dst, digest, &digest_len) || digest_len != 32) return 0;
    return 1;
}

dp_verify_outcome_t dp_fast_verify_packet(dp_fast_verifier_t *fv,
                                           const uint8_t *pkt_bytes, size_t pkt_len,
                                           uint64_t *out_nonce) {
    uint8_t commitment[DP_COMMITMENT_LEN];
    uint8_t digest_a[32], digest_b[32];
    dp_fast_verify_scratch_t *scratch;
    const uint8_t *sig_a;
    const uint8_t *sig_b;
    uint64_t nonce;

    if (!fv || !pkt_bytes || pkt_len != DP_PACKET_LEN) return DP_VERIFY_BAD_LENGTH;
    nonce = 0;
    for (int i = 0; i < 8; ++i) nonce |= ((uint64_t)pkt_bytes[i]) << (8 * i);
    if (out_nonce) *out_nonce = nonce;

    if (pkt_bytes[16] != DP_VERSION) return DP_VERIFY_UNSUPPORTED_VERSION;
    if (pkt_bytes[17] != DP_ALGO_SUITE) return DP_VERIFY_UNSUPPORTED_SUITE;
    if (dp_packet_commitment_wire(pkt_bytes, pkt_len, commitment) != 0) return DP_VERIFY_INTERNAL_ERROR;

    scratch = get_thread_scratch(fv);
    if (!scratch) return DP_VERIFY_INTERNAL_ERROR;
    sig_a = pkt_bytes + 18 + DP_CIPHERTEXT_FIELD_LEN;
    sig_b = sig_a + 32;

    if (!calculate_hmac(scratch->scratch_a, fv->base_a, DP_DOMAIN_A,
                        commitment, 0, digest_a)) return DP_VERIFY_INTERNAL_ERROR;
    if (CRYPTO_memcmp(digest_a, sig_a, 32) != 0) return DP_VERIFY_HMAC_A_FAILED;

    if (!calculate_hmac(scratch->scratch_b, fv->base_b, DP_DOMAIN_B,
                        commitment, 1, digest_b)) return DP_VERIFY_INTERNAL_ERROR;
    if (CRYPTO_memcmp(digest_b, sig_b, 32) != 0) return DP_VERIFY_HMAC_B_FAILED;

    return DP_VERIFY_PREFILTER_VALID;
}

int dp_fast_verifier_commit_nonce(dp_fast_verifier_t *fv, uint64_t nonce) {
    if (!fv) return -1;
    return dp_nonce_set_contains_and_add(&fv->committed_nonces, nonce);
}

int dp_fast_verifier_nonce_committed(dp_fast_verifier_t *fv, uint64_t nonce) {
    if (!fv) return 0;
    return dp_nonce_set_contains(&fv->committed_nonces, nonce);
}
