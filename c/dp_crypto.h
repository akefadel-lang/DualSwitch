/* Standalone DualSwitch v6 commitment-HMAC verification. */
#ifndef DOUBLEPULSE_DP_CRYPTO_H
#define DOUBLEPULSE_DP_CRYPTO_H

#include "dp_packet.h"

#ifdef __cplusplus
extern "C" {
#endif

int dp_verify_packet_hmac_a(const dp_packet_t *pkt,
                            const uint8_t *key, size_t key_len);
int dp_verify_packet_hmac_b(const dp_packet_t *pkt,
                            const uint8_t *key, size_t key_len);

typedef struct {
    int accepted; /* prefilter valid only; AES-GCM + replay commit still required */
    const char *reason;
} dp_result_t;

dp_result_t dp_monitor_process(const dp_packet_t *pkt,
                                const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                                const uint8_t *hmac_key_b, size_t hmac_key_b_len);

#ifdef __cplusplus
}
#endif

#endif
