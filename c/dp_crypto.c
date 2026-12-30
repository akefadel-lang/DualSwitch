#include "dp_crypto.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

static int verify_domain(const dp_packet_t *pkt,
                         const char *domain,
                         uint64_t pulse_id,
                         const uint8_t sig[32],
                         const uint8_t *key,
                         size_t key_len) {
    uint8_t commitment[DP_COMMITMENT_LEN];
    uint8_t msg[DP_PULSE_MESSAGE_LEN];
    uint8_t expected[32];
    unsigned int expected_len = 0;
    size_t msg_len;

    if (!pkt || !sig) return 0;
    if (dp_packet_commitment_fields(pkt->nonce, pkt->timestamp,
                                    pkt->version, pkt->algo_suite,
                                    pkt->ciphertext, commitment) != 0) return 0;
    msg_len = dp_build_pulse_message(msg, domain, 6, commitment, pulse_id);
    if (msg_len != DP_PULSE_MESSAGE_LEN) return 0;
    if (!HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len,
              expected, &expected_len)) return 0;
    return expected_len == 32 && CRYPTO_memcmp(expected, sig, 32) == 0;
}

int dp_verify_packet_hmac_a(const dp_packet_t *pkt,
                            const uint8_t *key, size_t key_len) {
    return verify_domain(pkt, DP_DOMAIN_A, 0, pkt ? pkt->hmac_a : NULL, key, key_len);
}

int dp_verify_packet_hmac_b(const dp_packet_t *pkt,
                            const uint8_t *key, size_t key_len) {
    return verify_domain(pkt, DP_DOMAIN_B, 1, pkt ? pkt->hmac_b : NULL, key, key_len);
}

dp_result_t dp_monitor_process(const dp_packet_t *pkt,
                                const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                const uint8_t *hmac_key_b, size_t hmac_key_b_len) {
    dp_result_t r;
    if (!pkt) { r.accepted = 0; r.reason = "Null packet"; return r; }
    if (pkt->version != DP_VERSION) {
        r.accepted = 0; r.reason = "Unsupported packet version"; return r;
    }
    if (pkt->algo_suite != DP_ALGO_SUITE) {
        r.accepted = 0; r.reason = "Unsupported algo suite"; return r;
    }
    if (!dp_verify_packet_hmac_a(pkt, hmac_key_a, hmac_key_a_len)) {
        r.accepted = 0; r.reason = "HMAC-A failed"; return r;
    }
    if (!dp_verify_packet_hmac_b(pkt, hmac_key_b, hmac_key_b_len)) {
        r.accepted = 0; r.reason = "HMAC-B failed"; return r;
    }
    r.accepted = 1;
    r.reason = "Prefilter valid; AES-GCM and replay commit still required";
    return r;
}
