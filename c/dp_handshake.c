
#include "dp_handshake.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/params.h>
#include <openssl/core_names.h>

static const unsigned char HKDF_INFO[] = "doublepulse-handshake-v1";
#define HKDF_INFO_LEN (sizeof(HKDF_INFO) - 1)
#define HKDF_OUTPUT_LEN 96 /* 32 enc_key + 32 hmac_key_a + 32 hmac_key_b */

struct dp_handshake_initiator {
    EVP_PKEY *pkey;
};

dp_handshake_initiator_t *dp_handshake_initiator_new(void) {
    dp_handshake_initiator_t *h = (dp_handshake_initiator_t *)calloc(1, sizeof(*h));
    if (!h) return NULL;

    /* Round 49: X25519 private keys are 32 uniformly random bytes (the
     * standard clamps them internally at scalar-multiplication time, not
     * at storage time -- RFC 7748 -- so raw random bytes are exactly
     * what EVP_PKEY_keygen() would have produced from the RNG anyway).
     * RAND_priv_bytes() draws from a thread-local CTR-DRBG instead of
     * the process-wide shared DRBG that EVP_PKEY_keygen()'s internal
     * fetch dispatch consumes; under N-threaded handshake load the
     * shared DRBG's lock is contended (measured: 61.5% of wall time in
     * futex via strace, 1.27x throughput recovered with RAND_priv_bytes
     * alone in an isolated 12-thread probe on i5-11400F). This changes
     * only how the private scalar is obtained, not what it is: still 32
     * fresh cryptographically-secure random bytes, still ephemeral,
     * still single-use, still cleansed. See CHANGES_ROUND49_HANDSHAKE_FI.md
     * and test_handshake_round49.c (round-trip/uniqueness/low-order-point
     * guard all re-verified against this exact code path). */
    uint8_t priv[32];
    if (RAND_priv_bytes(priv, sizeof(priv)) != 1) {
        OPENSSL_cleanse(priv, sizeof(priv));
        free(h);
        return NULL;
    }

    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                                  priv, sizeof(priv));
    OPENSSL_cleanse(priv, sizeof(priv));
    if (!pkey) {
        free(h);
        return NULL;
    }
    h->pkey = pkey;
    return h;
}

void dp_handshake_initiator_free(dp_handshake_initiator_t *h) {
    if (!h) return;
    EVP_PKEY_free(h->pkey);
    free(h);
}

int dp_handshake_public_bytes(const dp_handshake_initiator_t *h, uint8_t out_public[DP_X25519_PUBLIC_LEN]) {
    if (!h || !h->pkey || !out_public) return -1;
    size_t len = DP_X25519_PUBLIC_LEN;
    if (EVP_PKEY_get_raw_public_key(h->pkey, out_public, &len) != 1 || len != DP_X25519_PUBLIC_LEN) {
        return -1;
    }
    return 0;
}

static int derive_keys(const uint8_t *shared, size_t shared_len, dp_handshake_keys_t *out_keys) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "HKDF", NULL);
    if (!kctx) return -1;

    uint8_t okm[HKDF_OUTPUT_LEN];
    size_t okm_len = HKDF_OUTPUT_LEN;
    int rc = -1;

    OSSL_PARAM params[5];
    int idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA2-256", 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)shared, shared_len);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)HKDF_INFO, HKDF_INFO_LEN);
    /* No salt param => OpenSSL uses a zero-length/zero-filled salt,
     * matching Python's hkdf.HKDF(salt=None, ...). */
    params[idx++] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_derive_init(kctx) <= 0) goto done;
    if (EVP_PKEY_CTX_set_params(kctx, params) <= 0) goto done;
    if (EVP_PKEY_derive(kctx, okm, &okm_len) <= 0 || okm_len != HKDF_OUTPUT_LEN) goto done;

    memcpy(out_keys->enc_key, okm, 32);
    memcpy(out_keys->hmac_key_a, okm + 32, 32);
    memcpy(out_keys->hmac_key_b, okm + 64, 32);
    rc = 0;

done:
    OPENSSL_cleanse(okm, sizeof(okm));
    EVP_PKEY_CTX_free(kctx);
    return rc;
}

int dp_handshake_complete(dp_handshake_initiator_t *h,
                           const uint8_t peer_public[DP_X25519_PUBLIC_LEN],
                           dp_handshake_keys_t *out_keys) {
    int rc = -1;
    if (out_keys) OPENSSL_cleanse(out_keys, sizeof(*out_keys));
    if (!h || !h->pkey || !peer_public || !out_keys) goto cleanup_h;

    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_public, DP_X25519_PUBLIC_LEN);
    if (!peer) goto cleanup_h;

    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(h->pkey, NULL);
    if (!dctx) goto cleanup_peer;

    uint8_t shared[32];
    size_t shared_len = sizeof(shared);
    if (EVP_PKEY_derive_init(dctx) <= 0 ||
        EVP_PKEY_derive_set_peer(dctx, peer) <= 0 ||
        EVP_PKEY_derive(dctx, shared, &shared_len) <= 0 ||
        shared_len != 32) {
        OPENSSL_cleanse(shared, sizeof(shared));
        EVP_PKEY_CTX_free(dctx);
        goto cleanup_peer;
    }
    EVP_PKEY_CTX_free(dctx);

    /* Reject an all-zero shared secret (low-order point attack guard). */
    uint8_t zero_check = 0;
    for (size_t i = 0; i < shared_len; i++) zero_check |= shared[i];
    if (zero_check == 0) {
        OPENSSL_cleanse(shared, sizeof(shared));
        goto cleanup_peer;
    }

    rc = derive_keys(shared, shared_len, out_keys);
    OPENSSL_cleanse(shared, sizeof(shared));

cleanup_peer:
    EVP_PKEY_free(peer);
cleanup_h:
    dp_handshake_initiator_free(h);
    return rc;
}

int dp_perform_handshake(dp_handshake_keys_t *out_client, dp_handshake_keys_t *out_server) {
    if (!out_client || !out_server || out_client == out_server) return -1;
    dp_handshake_initiator_t *client = dp_handshake_initiator_new();
    dp_handshake_initiator_t *server = dp_handshake_initiator_new();
    uint8_t client_pub[DP_X25519_PUBLIC_LEN], server_pub[DP_X25519_PUBLIC_LEN];
    if (dp_handshake_public_bytes(client, client_pub) != 0 ||
        dp_handshake_public_bytes(server, server_pub) != 0) {
        dp_handshake_initiator_free(client);
        dp_handshake_initiator_free(server);
    } else {
        const int a = dp_handshake_complete(client, server_pub, out_client);
        const int b = dp_handshake_complete(server, client_pub, out_server);
        if (!a && !b) return 0;
    }
    OPENSSL_cleanse(out_client, sizeof(*out_client));
    OPENSSL_cleanse(out_server, sizeof(*out_server));
    return -1;
}
