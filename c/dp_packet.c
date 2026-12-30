#include "dp_packet.h"

#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#define DP_COMMIT_INPUT_LEN (8 + 8 + 1 + 1 + DP_CIPHERTEXT_FIELD_LEN)

/* Thread-local EVP_MD_CTX reuse for the commitment SHA-256.
 *
 * dp_packet_commitment_fields() runs on every single build AND every
 * single receive (it is the first hash both dp_engine_build/verify and
 * dp_b240_build_packet/dp_b240_receive_packet compute). The original
 * code called EVP_MD_CTX_new()/free() on every call: harmless at low
 * thread counts, but under real concurrency that is a malloc/free pair
 * (plus OpenSSL's internal setup) contended across every worker thread,
 * which is exactly the kind of allocator/lock traffic that caps
 * multi-thread throughput well below what the CPU can otherwise do.
 *
 * The fix reuses one context per thread, lazily created on first use and
 * freed when the thread exits -- the same pattern dp_fast_verify.c
 * already uses for its per-thread HMAC scratch state (see
 * get_thread_scratch() there). This is a pure implementation-detail
 * change: EVP_DigestInit_ex() on an existing context fully reinitializes
 * it, so the output is byte-for-byte identical to a freshly allocated
 * context. It does not change dp_packet_commitment_fields()'s signature,
 * so no caller anywhere in the tree needs to change. */
static pthread_key_t g_commit_md_key;
static pthread_once_t g_commit_md_key_once = PTHREAD_ONCE_INIT;
static int g_commit_md_key_ok = 0;

static void commit_md_ctx_destructor(void *ptr) {
    EVP_MD_CTX_free((EVP_MD_CTX *)ptr);
}

static void make_commit_md_key(void) {
    g_commit_md_key_ok =
        (pthread_key_create(&g_commit_md_key, commit_md_ctx_destructor) == 0);
}

static EVP_MD_CTX *get_thread_commit_md_ctx(void) {
    EVP_MD_CTX *ctx;
    pthread_once(&g_commit_md_key_once, make_commit_md_key);
    if (!g_commit_md_key_ok) return NULL;
    ctx = (EVP_MD_CTX *)pthread_getspecific(g_commit_md_key);
    if (ctx) return ctx;
    ctx = EVP_MD_CTX_new();
    if (ctx && pthread_setspecific(g_commit_md_key, ctx) != 0) {
        EVP_MD_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* Same reasoning, same pattern, for the two Pulse A/B HMACs computed by
 * dp_build_packet_at() on every build. The one-shot HMAC() convenience
 * function used previously allocates its own HMAC_CTX internally on
 * every call; reusing one thread-local pair of contexts and re-keying
 * them with HMAC_Init_ex() removes that per-call malloc/free without
 * caching key material across calls (still safe if a thread interleaves
 * builds for different sessions/keys back to back). */
typedef struct {
    HMAC_CTX *a;
    HMAC_CTX *b;
} dp_hmac_scratch_pair_t;

static pthread_key_t g_hmac_scratch_key;
static pthread_once_t g_hmac_scratch_key_once = PTHREAD_ONCE_INIT;
static int g_hmac_scratch_key_ok = 0;

static void hmac_scratch_destructor(void *ptr) {
    dp_hmac_scratch_pair_t *pair = (dp_hmac_scratch_pair_t *)ptr;
    if (!pair) return;
    HMAC_CTX_free(pair->a);
    HMAC_CTX_free(pair->b);
    free(pair);
}

static void make_hmac_scratch_key(void) {
    g_hmac_scratch_key_ok =
        (pthread_key_create(&g_hmac_scratch_key, hmac_scratch_destructor) == 0);
}

static dp_hmac_scratch_pair_t *get_thread_hmac_scratch(void) {
    dp_hmac_scratch_pair_t *pair;
    pthread_once(&g_hmac_scratch_key_once, make_hmac_scratch_key);
    if (!g_hmac_scratch_key_ok) return NULL;
    pair = (dp_hmac_scratch_pair_t *)pthread_getspecific(g_hmac_scratch_key);
    if (pair) return pair;
    pair = (dp_hmac_scratch_pair_t *)calloc(1, sizeof(*pair));
    if (!pair) return NULL;
    pair->a = HMAC_CTX_new();
    pair->b = HMAC_CTX_new();
    if (!pair->a || !pair->b || pthread_setspecific(g_hmac_scratch_key, pair) != 0) {
        hmac_scratch_destructor(pair);
        return NULL;
    }
    return pair;
}

static int hmac_sha256_reuse(HMAC_CTX *ctx, const uint8_t *key, int key_len,
                             const uint8_t *msg, size_t msg_len,
                             uint8_t out[32], unsigned int *out_len) {
    return ctx != NULL &&
           HMAC_Init_ex(ctx, key, key_len, EVP_sha256(), NULL) &&
           HMAC_Update(ctx, msg, msg_len) &&
           HMAC_Final(ctx, out, out_len);
}

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_u64_le(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (8 * i);
    return v;
}

static uint64_t now_millis(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) return 0;
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
}

int dp_packet_commitment_fields(uint64_t nonce,
                                uint64_t timestamp,
                                uint8_t version,
                                uint8_t algo_suite,
                                const uint8_t ciphertext_field[DP_CIPHERTEXT_FIELD_LEN],
                                uint8_t out_commitment[DP_COMMITMENT_LEN]) {
    uint8_t input[DP_COMMIT_INPUT_LEN];
    unsigned int out_len = 0;
    EVP_MD_CTX *ctx = NULL;
    int rc = -1;

    if (!ciphertext_field || !out_commitment) return -1;

    put_u64_le(input, nonce);
    put_u64_le(input + 8, timestamp);
    input[16] = version;
    input[17] = algo_suite;
    memcpy(input + 18, ciphertext_field, DP_CIPHERTEXT_FIELD_LEN);

    ctx = get_thread_commit_md_ctx();
    if (!ctx) goto done;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) goto done;
    if (EVP_DigestUpdate(ctx, input, sizeof(input)) != 1) goto done;
    if (EVP_DigestFinal_ex(ctx, out_commitment, &out_len) != 1) goto done;
    if (out_len != DP_COMMITMENT_LEN) goto done;
    rc = 0;

done:
    /* ctx is thread-owned scratch state, reused on the next call and
     * freed by commit_md_ctx_destructor() at thread exit -- do not free
     * it here. */
    return rc;
}

int dp_packet_commitment_wire(const uint8_t *packet_bytes,
                              size_t packet_len,
                              uint8_t out_commitment[DP_COMMITMENT_LEN]) {
    if (!packet_bytes || packet_len != DP_PACKET_LEN || !out_commitment) return -1;
    return dp_packet_commitment_fields(
        get_u64_le(packet_bytes),
        get_u64_le(packet_bytes + 8),
        packet_bytes[16],
        packet_bytes[17],
        packet_bytes + 18,
        out_commitment);
}

size_t dp_build_pulse_message(uint8_t out[DP_PULSE_MESSAGE_LEN],
                              const char *domain,
                              size_t domain_len,
                              const uint8_t commitment[DP_COMMITMENT_LEN],
                              uint64_t pulse_id) {
    size_t off = 0;
    if (!out || !domain || !commitment || domain_len != 6) return 0;
    memcpy(out + off, domain, domain_len); off += domain_len;
    memcpy(out + off, commitment, DP_COMMITMENT_LEN); off += DP_COMMITMENT_LEN;
    put_u64_le(out + off, pulse_id); off += 8;
    return off;
}

int dp_build_packet_at(uint64_t nonce,
                       uint64_t timestamp,
                       const uint8_t *ciphertext,
                       size_t ciphertext_len,
                       const uint8_t *hmac_key_a,
                       size_t hmac_key_a_len,
                       const uint8_t *hmac_key_b,
                       size_t hmac_key_b_len,
                       uint8_t version,
                       uint8_t algo_suite,
                       uint8_t *out_pkt) {
    uint8_t ciphertext_field[DP_CIPHERTEXT_FIELD_LEN];
    uint8_t commitment[DP_COMMITMENT_LEN];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN];
    uint8_t msg_b[DP_PULSE_MESSAGE_LEN];
    uint8_t sig_a[32], sig_b[32];
    unsigned int sig_a_len = 0, sig_b_len = 0;
    size_t msg_a_len, msg_b_len;
    uint8_t *p;

    if (!out_pkt || ciphertext_len > DP_CIPHERTEXT_FIELD_LEN) return -1;
    if (ciphertext_len != 0 && !ciphertext) return -1;
    if (hmac_key_a_len > INT_MAX || hmac_key_b_len > INT_MAX) return -1;
    if ((hmac_key_a_len != 0 && !hmac_key_a) || (hmac_key_b_len != 0 && !hmac_key_b)) return -1;

    memset(ciphertext_field, 0, sizeof(ciphertext_field));
    if (ciphertext_len != 0) memcpy(ciphertext_field, ciphertext, ciphertext_len);

    if (dp_packet_commitment_fields(nonce, timestamp, version, algo_suite,
                                    ciphertext_field, commitment) != 0) return -1;

    msg_a_len = dp_build_pulse_message(msg_a, DP_DOMAIN_A, DP_DOMAIN_A_LEN, commitment, 0);
    msg_b_len = dp_build_pulse_message(msg_b, DP_DOMAIN_B, DP_DOMAIN_B_LEN, commitment, 1);
    if (msg_a_len != DP_PULSE_MESSAGE_LEN || msg_b_len != DP_PULSE_MESSAGE_LEN) return -1;

    {
        dp_hmac_scratch_pair_t *scratch = get_thread_hmac_scratch();
        if (!scratch) return -1;
        if (!hmac_sha256_reuse(scratch->a, hmac_key_a, (int)hmac_key_a_len,
                               msg_a, msg_a_len, sig_a, &sig_a_len)) return -1;
        if (!hmac_sha256_reuse(scratch->b, hmac_key_b, (int)hmac_key_b_len,
                               msg_b, msg_b_len, sig_b, &sig_b_len)) return -1;
    }
    if (sig_a_len != 32 || sig_b_len != 32) return -1;

    p = out_pkt;
    put_u64_le(p, nonce); p += 8;
    put_u64_le(p, timestamp); p += 8;
    *p++ = version;
    *p++ = algo_suite;
    memcpy(p, ciphertext_field, sizeof(ciphertext_field)); p += sizeof(ciphertext_field);
    memcpy(p, sig_a, sizeof(sig_a)); p += sizeof(sig_a);
    memcpy(p, sig_b, sizeof(sig_b));
    return 0;
}

int dp_build_packet(uint64_t nonce,
                    const uint8_t *ciphertext,
                    size_t ciphertext_len,
                    const uint8_t *hmac_key_a,
                    size_t hmac_key_a_len,
                    const uint8_t *hmac_key_b,
                    size_t hmac_key_b_len,
                    uint8_t version,
                    uint8_t algo_suite,
                    uint8_t *out_pkt) {
    return dp_build_packet_at(nonce, now_millis(), ciphertext, ciphertext_len,
                              hmac_key_a, hmac_key_a_len,
                              hmac_key_b, hmac_key_b_len,
                              version, algo_suite, out_pkt);
}

int dp_build_packet_default(uint64_t nonce,
                            const uint8_t *ciphertext,
                            size_t ciphertext_len,
                            const uint8_t *hmac_key_a,
                            size_t hmac_key_a_len,
                            const uint8_t *hmac_key_b,
                            size_t hmac_key_b_len,
                            uint8_t *out_pkt) {
    return dp_build_packet(nonce, ciphertext, ciphertext_len,
                           hmac_key_a, hmac_key_a_len,
                           hmac_key_b, hmac_key_b_len,
                           DP_VERSION, DP_ALGO_SUITE, out_pkt);
}

int dp_unpack_packet(const uint8_t *bytes, size_t len, dp_packet_t *out) {
    const uint8_t *p;
    if (!bytes || len != DP_PACKET_LEN || !out) return -1;
    p = bytes;
    out->nonce = get_u64_le(p); p += 8;
    out->timestamp = get_u64_le(p); p += 8;
    out->version = *p++;
    out->algo_suite = *p++;
    memcpy(out->ciphertext, p, DP_CIPHERTEXT_FIELD_LEN); p += DP_CIPHERTEXT_FIELD_LEN;
    memcpy(out->hmac_a, p, 32); p += 32;
    memcpy(out->hmac_b, p, 32);
    return 0;
}
