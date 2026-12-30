
#include "dp_engine.h"
#include "dp_packet.h"

#include <pthread.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>

#define GCM_TAG_LEN 16
#define GCM_NONCE_LEN 12

/* Thread-local AES-256-GCM cipher context reuse.
 *
 * dp_engine_build()/dp_engine_verify() used to call EVP_CIPHER_CTX_new()
 * and EVP_CIPHER_CTX_free() on every single packet. That is fine at one
 * thread, but under real multi-thread load it turns every build/verify
 * into a malloc/free pair plus OpenSSL's internal GCM setup -- allocator
 * and lock traffic shared across every worker, which is the dominant
 * reason throughput stopped scaling (and eventually went *below*
 * single-thread throughput) as thread count grew.
 *
 * The fix: one context per thread, created lazily and reused for every
 * call that thread makes, freed only when the thread exits. This is the
 * same pattern already used for HMAC scratch state in dp_fast_verify.c
 * and for the commitment digest in dp_packet.c. EVP_*Init_ex() on an
 * existing context is a full, documented reinitialization -- output is
 * byte-for-byte identical to a freshly allocated context, so this does
 * not change dp_engine_build()/dp_engine_verify()'s signature or
 * behavior, only how the scratch memory is managed.
 *
 * A context is thread-owned scratch, never shared, so this remains safe
 * even when many threads call dp_engine_build()/dp_engine_verify()
 * concurrently on the very same dp_engine_t (as race_test.c's usage
 * pattern exercises for the fast-verify path) -- each thread reuses only
 * its own context; the only state genuinely shared across threads is
 * still the mutex-guarded nonce set, exactly as before. */
static pthread_key_t g_engine_cipher_key;
static pthread_once_t g_engine_cipher_key_once = PTHREAD_ONCE_INIT;
static int g_engine_cipher_key_ok = 0;

static void engine_cipher_ctx_destructor(void *ptr) {
    EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)ptr);
}

static void make_engine_cipher_key(void) {
    g_engine_cipher_key_ok =
        (pthread_key_create(&g_engine_cipher_key, engine_cipher_ctx_destructor) == 0);
}

static EVP_CIPHER_CTX *get_thread_engine_cipher_ctx(void) {
    EVP_CIPHER_CTX *ctx;
    pthread_once(&g_engine_cipher_key_once, make_engine_cipher_key);
    if (!g_engine_cipher_key_ok) return NULL;
    ctx = (EVP_CIPHER_CTX *)pthread_getspecific(g_engine_cipher_key);
    if (ctx) return ctx;
    ctx = EVP_CIPHER_CTX_new();
    if (ctx && pthread_setspecific(g_engine_cipher_key, ctx) != 0) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

int dp_derive_encryption_key(const char *password, size_t password_len,
                              const uint8_t salt[16], uint8_t out_key[32]) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "PBKDF2", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    uint64_t iterations = 480000;
    OSSL_PARAM params[5];
    int idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA2-256", 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)password, password_len);
    params[idx++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, 16);
    params[idx++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER, &iterations);
    params[idx++] = OSSL_PARAM_construct_end();

    int rc = -1;
    if (EVP_KDF_derive(kctx, out_key, 32, params) == 1) rc = 0;

    EVP_KDF_CTX_free(kctx);
    return rc;
}

int dp_engine_init(dp_engine_t *e) {
    if (!e) return -1;
    memset(e, 0, sizeof(*e));
    return dp_nonce_set_init(&e->used_nonces, 1024);
}

void dp_engine_free(dp_engine_t *e) {
    if (!e) return;
    dp_nonce_set_free(&e->used_nonces);
    memset(e, 0, sizeof(*e));
}

static uint64_t now_millis(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
}

uint64_t dp_engine_challenge(dp_engine_t *e) {
    uint64_t timestamp = now_millis();
    e->nonce_counter++;
    return (timestamp << 16) | (uint64_t)e->nonce_counter;
}

static void gcm_nonce_from_challenge(uint64_t nonce, uint8_t out[GCM_NONCE_LEN]) {
    memset(out, 0, GCM_NONCE_LEN);
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(nonce >> (8 * i));
}

int dp_engine_build(uint64_t challenge_nonce,
                     const uint8_t *plaintext, size_t plaintext_len,
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t enc_key[32],
                     const uint8_t *hmac_key_a, size_t hmac_key_a_len,
                     const uint8_t *hmac_key_b, size_t hmac_key_b_len,
                     uint8_t *out_ciphertext, size_t *out_ciphertext_len,
                     uint8_t *out_pkt) {
    if (plaintext_len + GCM_TAG_LEN > DP_CIPHERTEXT_FIELD_LEN) return -1;

    uint8_t gcm_nonce[GCM_NONCE_LEN];
    gcm_nonce_from_challenge(challenge_nonce, gcm_nonce);

    EVP_CIPHER_CTX *ctx = get_thread_engine_cipher_ctx();
    if (!ctx) return -1;

    int rc = -1;
    int len = 0;
    int ct_len = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_NONCE_LEN, NULL) != 1) goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, enc_key, gcm_nonce) != 1) goto done;

    if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto done;

    if (EVP_EncryptUpdate(ctx, out_ciphertext, &len, plaintext, (int)plaintext_len) != 1) goto done;
    ct_len = len;

    if (EVP_EncryptFinal_ex(ctx, out_ciphertext + ct_len, &len) != 1) goto done;
    ct_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN, out_ciphertext + ct_len) != 1) goto done;
    ct_len += GCM_TAG_LEN;

    *out_ciphertext_len = (size_t)ct_len;

    if (dp_build_packet_default(challenge_nonce, out_ciphertext, (size_t)ct_len,
                                 hmac_key_a, hmac_key_a_len, hmac_key_b, hmac_key_b_len,
                                 out_pkt) != 0) {
        goto done;
    }
    rc = 0;

done:
    /* ctx is thread-owned scratch, reused next call; do not free here. */
    return rc;
}

dp_verify_result_t dp_engine_verify(dp_engine_t *e,
                                     uint64_t challenge_nonce, uint64_t bundle_nonce,
                                     const uint8_t *ciphertext, size_t ciphertext_len,
                                     const uint8_t *aad, size_t aad_len,
                                     const uint8_t enc_key[32],
                                     uint8_t *out_plaintext, size_t *out_plaintext_len) {
    dp_verify_result_t r;

    if (bundle_nonce != challenge_nonce) {
        r.accepted = 0; r.reason = "Rejected: Nonce mismatch"; return r;
    }
    if (dp_nonce_set_contains(&e->used_nonces, bundle_nonce)) {
        /* Cheap early-out only, saves a decrypt on an obvious replay --
         * NOT the correctness check, see contains_and_add() below. */
        r.accepted = 0; r.reason = "Rejected: Replay detected"; return r;
    }
    if (ciphertext_len < GCM_TAG_LEN) {
        r.accepted = 0; r.reason = "Rejected: Decryption failed: ciphertext too short"; return r;
    }

    size_t ct_len = ciphertext_len - GCM_TAG_LEN;
    const uint8_t *tag = ciphertext + ct_len;

    uint8_t gcm_nonce[GCM_NONCE_LEN];
    gcm_nonce_from_challenge(bundle_nonce, gcm_nonce);

    EVP_CIPHER_CTX *ctx = get_thread_engine_cipher_ctx();
    if (!ctx) { r.accepted = 0; r.reason = "Rejected: internal error"; return r; }

    int ok = 0;
    int len = 0;
    int pt_len = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_NONCE_LEN, NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, enc_key, gcm_nonce) != 1) goto done;

    if (aad_len > 0 && EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto done;

    if (EVP_DecryptUpdate(ctx, out_plaintext, &len, ciphertext, (int)ct_len) != 1) goto done;
    pt_len = len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN, (void *)tag) != 1) goto done;

    if (EVP_DecryptFinal_ex(ctx, out_plaintext + pt_len, &len) != 1) goto done; /* auth failure lands here */
    pt_len += len;

    ok = 1;
    *out_plaintext_len = (size_t)pt_len;

done:
    /* ctx is thread-owned scratch, reused next call; do not free here. */

    if (!ok) {
        r.accepted = 0; r.reason = "Rejected: Decryption failed"; return r;
    }
    {
        int already_seen = dp_nonce_set_contains_and_add(&e->used_nonces, bundle_nonce);
        if (already_seen != 0) {
            r.accepted = 0;
            r.reason = (already_seen < 0) ? "Rejected: internal error tracking nonce"
                                           : "Rejected: Replay detected";
            return r;
        }
    }
    r.accepted = 1; r.reason = "Accepted";
    return r;
}

