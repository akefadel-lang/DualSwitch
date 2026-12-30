#include "dp_block240.h"

#include "dp_avx512_transpose.h"
#include "dp_sha256_core.h"
#include "dp_sha256_multiblock.h"
#include "dp_sha256_shani.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define DP_B240_COMMIT_INPUT_LEN (18u + DP_CIPHERTEXT_FIELD_LEN)
#define DP_B240_SIG_A_OFFSET (18u + DP_CIPHERTEXT_FIELD_LEN)
#define DP_B240_SIG_B_OFFSET (DP_B240_SIG_A_OFFSET + 32u)

static const uint8_t DP_B240_AAD_MAGIC[8] = {'D', 'P', '6', 'B', '2', '4', '0', 0};

typedef struct {
    EVP_CIPHER_CTX *encrypt;
    EVP_CIPHER_CTX *decrypt;
    uint8_t encrypt_key[32];
    uint8_t decrypt_key[32];
    int encrypt_ready;
    int decrypt_ready;
} dp_b240_cipher_pair_t;

static pthread_key_t g_b240_cipher_key;
static pthread_once_t g_b240_cipher_key_once = PTHREAD_ONCE_INIT;
static int g_b240_cipher_key_ok = 0;

static void b240_cipher_pair_destructor(void *ptr) {
    dp_b240_cipher_pair_t *pair = (dp_b240_cipher_pair_t *)ptr;
    if (!pair) return;
    EVP_CIPHER_CTX_free(pair->encrypt);
    EVP_CIPHER_CTX_free(pair->decrypt);
    OPENSSL_cleanse(pair, sizeof(*pair));
    free(pair);
}

static void make_b240_cipher_key(void) {
    g_b240_cipher_key_ok =
        (pthread_key_create(&g_b240_cipher_key, b240_cipher_pair_destructor) == 0);
}

static dp_b240_cipher_pair_t *get_thread_b240_cipher_pair(void) {
    dp_b240_cipher_pair_t *pair;
    pthread_once(&g_b240_cipher_key_once, make_b240_cipher_key);
    if (!g_b240_cipher_key_ok) return NULL;
    pair = (dp_b240_cipher_pair_t *)pthread_getspecific(g_b240_cipher_key);
    if (pair) return pair;
    pair = (dp_b240_cipher_pair_t *)calloc(1, sizeof(*pair));
    if (!pair) return NULL;
    pair->encrypt = EVP_CIPHER_CTX_new();
    pair->decrypt = EVP_CIPHER_CTX_new();
    if (!pair->encrypt || !pair->decrypt ||
        pthread_setspecific(g_b240_cipher_key, pair) != 0) {
        b240_cipher_pair_destructor(pair);
        return NULL;
    }
    return pair;
}

static pthread_key_t g_b240_builder_key;
static pthread_once_t g_b240_builder_key_once = PTHREAD_ONCE_INIT;
static int g_b240_builder_key_ok = 0;

static void b240_builder_destructor(void *ptr) {
    dp_b240_builder_t *builder = (dp_b240_builder_t *)ptr;
    if (!builder) return;
    dp_b240_builder_free(builder);
    free(builder);
}

static void make_b240_builder_key(void) {
    g_b240_builder_key_ok =
        (pthread_key_create(&g_b240_builder_key, b240_builder_destructor) == 0);
}

static dp_b240_builder_t *get_thread_b240_builder(
    const dp_b240_session_config_t *config) {
    dp_b240_builder_t *builder;
    pthread_once(&g_b240_builder_key_once, make_b240_builder_key);
    if (!g_b240_builder_key_ok) return NULL;
    builder = (dp_b240_builder_t *)pthread_getspecific(g_b240_builder_key);
    if (!builder) {
        builder = (dp_b240_builder_t *)calloc(1, sizeof(*builder));
        if (!builder || pthread_setspecific(g_b240_builder_key, builder) != 0) {
            free(builder);
            return NULL;
        }
    }
    if (!builder->initialized || memcmp(&builder->config, config, sizeof(*config)) != 0) {
        dp_b240_builder_free(builder);
        if (dp_b240_builder_init(builder, config) != 0) return NULL;
    }
    return builder;
}

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_u64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static int b240_ranges_overlap(const void *a, size_t a_len,
                               const void *b, size_t b_len) {
    const uintptr_t a0 = (uintptr_t)a;
    const uintptr_t b0 = (uintptr_t)b;
    if (!a || !b || a_len == 0u || b_len == 0u) return 0;
    if (a0 > UINTPTR_MAX - a_len || b0 > UINTPTR_MAX - b_len) return 1;
    return a0 < b0 + b_len && b0 < a0 + a_len;
}

void dp_b240_packed_batch32_bind(
    dp_b240_packed_batch32_t *batch,
    uint8_t *out_packets[DP_B240_BATCH_WIDTH],
    const uint8_t *in_packets[DP_B240_BATCH_WIDTH]) {
    if (!batch) return;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (out_packets) out_packets[lane] = batch->wire[lane];
        if (in_packets) in_packets[lane] = batch->wire[lane];
    }
}

void dp_b240_prefetch_packed32(const dp_b240_packed_batch32_t *batch) {
    if (!batch) return;
    const uint8_t *base = batch->wire[0];
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        const uint8_t *packet = base + lane * DP_PACKET_LEN;
        __builtin_prefetch(packet, 0, 1);
        __builtin_prefetch(packet + 128u, 0, 1);
        __builtin_prefetch(packet + 256u, 0, 1);
    }
}

void dp_b240_build_gcm_nonce(const uint8_t prefix[4],
                             uint64_t sequence,
                             uint8_t out_nonce[12]) {
    if (!prefix || !out_nonce) return;
    memcpy(out_nonce, prefix, 4);
    put_u64_le(out_nonce + 4, sequence);
}

void dp_b240_build_aad(const dp_b240_session_config_t *config,
                       uint64_t sequence,
                       uint64_t timestamp_ms,
                       uint8_t out_aad[DP_B240_AAD_LEN]) {
    if (!config || !out_aad) return;
    memset(out_aad, 0, DP_B240_AAD_LEN);
    memcpy(out_aad + 0, DP_B240_AAD_MAGIC, sizeof(DP_B240_AAD_MAGIC));
    put_u16_le(out_aad + 8, DP_B240_PROFILE_VERSION);
    put_u16_le(out_aad + 10, config->aad_flags);
    put_u64_le(out_aad + 12, config->sender_id);
    put_u64_le(out_aad + 20, config->receiver_id);
    put_u64_le(out_aad + 28, config->session_id);
    put_u64_le(out_aad + 36, sequence);
    put_u64_le(out_aad + 44, timestamp_ms);
    out_aad[52] = DP_VERSION;
    out_aad[53] = DP_ALGO_SUITE;
}

static void build_aad_from_template(
    const uint8_t aad_template[DP_B240_AAD_LEN],
    uint64_t sequence,
    uint64_t timestamp_ms,
    uint8_t out_aad[DP_B240_AAD_LEN]) {
    memcpy(out_aad, aad_template, DP_B240_AAD_LEN);
    put_u64_le(out_aad + 36, sequence);
    put_u64_le(out_aad + 44, timestamp_ms);
}

static int prepare_encrypt_ctx(dp_b240_cipher_pair_t *pair,
                               const uint8_t key[32],
                               const uint8_t nonce[12]) {
    EVP_CIPHER_CTX *ctx = pair->encrypt;
    if (pair->encrypt_ready && CRYPTO_memcmp(pair->encrypt_key, key, 32) == 0) {
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, nonce) == 1) return 0;
        pair->encrypt_ready = 0;
    }
    if (EVP_CIPHER_CTX_reset(ctx) != 1) return -1;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) return -1;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) return -1;
    memcpy(pair->encrypt_key, key, 32);
    pair->encrypt_ready = 1;
    return 0;
}

static int prepare_decrypt_ctx(dp_b240_cipher_pair_t *pair,
                               const uint8_t key[32],
                               const uint8_t nonce[12]) {
    EVP_CIPHER_CTX *ctx = pair->decrypt;
    if (pair->decrypt_ready && CRYPTO_memcmp(pair->decrypt_key, key, 32) == 0) {
        if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, nonce) == 1) return 0;
        pair->decrypt_ready = 0;
    }
    if (EVP_CIPHER_CTX_reset(ctx) != 1) return -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) return -1;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) return -1;
    memcpy(pair->decrypt_key, key, 32);
    pair->decrypt_ready = 1;
    return 0;
}

static int encrypt_payload(const dp_b240_session_config_t *config,
                           uint64_t sequence,
                           uint64_t timestamp_ms,
                           const uint8_t payload[DP_B240_PAYLOAD_LEN],
                           uint8_t out_ciphertext[DP_CIPHERTEXT_FIELD_LEN]) {
    dp_b240_cipher_pair_t *pair;
    uint8_t nonce[12];
    uint8_t aad[DP_B240_AAD_LEN];
    int len = 0, total = 0;

    if (!config || !payload || !out_ciphertext) return -1;
    pair = get_thread_b240_cipher_pair();
    if (!pair) return -1;
    dp_b240_build_gcm_nonce(config->nonce_prefix, sequence, nonce);
    dp_b240_build_aad(config, sequence, timestamp_ms, aad);
    if (prepare_encrypt_ctx(pair, config->encryption_key, nonce) != 0) return -1;
    if (EVP_EncryptUpdate(pair->encrypt, NULL, &len, aad, sizeof(aad)) != 1) return -1;
    if (EVP_EncryptUpdate(pair->encrypt, out_ciphertext, &len, payload,
                          DP_B240_PAYLOAD_LEN) != 1) return -1;
    total = len;
    if (EVP_EncryptFinal_ex(pair->encrypt, out_ciphertext + total, &len) != 1) return -1;
    total += len;
    if (total != DP_B240_PAYLOAD_LEN) return -1;
    if (EVP_CIPHER_CTX_ctrl(pair->encrypt, EVP_CTRL_GCM_GET_TAG,
                            DP_B240_GCM_TAG_LEN,
                            out_ciphertext + DP_B240_PAYLOAD_LEN) != 1) return -1;
    return 0;
}

static int decrypt_payload_ctx_ready(
    EVP_CIPHER_CTX *ctx,
    const uint8_t aad[DP_B240_AAD_LEN],
    const uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN],
    uint8_t out_payload[DP_B240_PAYLOAD_LEN]) {
    int len = 0, total = 0;

    if (!ctx || !aad || !ciphertext || !out_payload) return -1;
    if (EVP_DecryptUpdate(ctx, NULL, &len, aad, DP_B240_AAD_LEN) != 1)
        goto fail;
    if (EVP_DecryptUpdate(ctx, out_payload, &len, ciphertext,
                          DP_B240_PAYLOAD_LEN) != 1)
        goto fail;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            DP_B240_GCM_TAG_LEN,
                            (void *)(ciphertext + DP_B240_PAYLOAD_LEN)) != 1)
        goto fail;
    if (EVP_DecryptFinal_ex(ctx, out_payload + total, &len) != 1) goto fail;
    total += len;
    if (total != DP_B240_PAYLOAD_LEN) goto fail;
    return 0;

fail:
    OPENSSL_cleanse(out_payload, DP_B240_PAYLOAD_LEN);
    return -1;
}

static int decrypt_payload(const dp_b240_session_config_t *config,
                           uint64_t sequence,
                           uint64_t timestamp_ms,
                           const uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN],
                           uint8_t out_payload[DP_B240_PAYLOAD_LEN]) {
    dp_b240_cipher_pair_t *pair;
    uint8_t nonce[12];
    uint8_t aad[DP_B240_AAD_LEN];

    if (!config || !ciphertext || !out_payload) return -1;
    pair = get_thread_b240_cipher_pair();
    if (!pair) return -1;
    dp_b240_build_gcm_nonce(config->nonce_prefix, sequence, nonce);
    dp_b240_build_aad(config, sequence, timestamp_ms, aad);
    if (prepare_decrypt_ctx(pair, config->encryption_key, nonce) != 0)
        goto fail;
    return decrypt_payload_ctx_ready(pair->decrypt, aad, ciphertext,
                                     out_payload);

fail:
    OPENSSL_cleanse(out_payload, DP_B240_PAYLOAD_LEN);
    return -1;
}

static int build_signatures_scalar(dp_b240_builder_t *builder,
                                   uint8_t out_packet[DP_PACKET_LEN]) {
    uint8_t commitment[32];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN];
    uint8_t msg_b[DP_PULSE_MESSAGE_LEN];
    int use_shani = dp_cpu_has_sha_ni();

    if (use_shani) dp_sha256_shani(out_packet, DP_B240_COMMIT_INPUT_LEN, commitment);
    else dp_sha256(out_packet, DP_B240_COMMIT_INPUT_LEN, commitment);
    if (dp_build_pulse_message(msg_a, DP_DOMAIN_A, DP_DOMAIN_A_LEN,
                               commitment, 0) != DP_PULSE_MESSAGE_LEN ||
        dp_build_pulse_message(msg_b, DP_DOMAIN_B, DP_DOMAIN_B_LEN,
                               commitment, 1) != DP_PULSE_MESSAGE_LEN) return -1;
    if (use_shani) {
        if (dp_hmac_sha256_shani(&builder->hmac_a, msg_a, sizeof(msg_a),
                                 out_packet + DP_B240_SIG_A_OFFSET) != 0 ||
            dp_hmac_sha256_shani(&builder->hmac_b, msg_b, sizeof(msg_b),
                                 out_packet + DP_B240_SIG_B_OFFSET) != 0) return -1;
    } else {
        if (dp_hmac_sha256_scalar(&builder->hmac_a, msg_a, sizeof(msg_a),
                                  out_packet + DP_B240_SIG_A_OFFSET) != 0 ||
            dp_hmac_sha256_scalar(&builder->hmac_b, msg_b, sizeof(msg_b),
                                  out_packet + DP_B240_SIG_B_OFFSET) != 0) return -1;
    }
    return 0;
}

int dp_b240_capture_dispatch_snapshot(dp_b240_dispatch_snapshot_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->sha_ni_ready = (uint8_t)(dp_cpu_has_sha_ni() != 0);
    out->avx2_ready = (uint8_t)(dp_cpu_has_avx2() != 0);
    out->avx512f_ready = (uint8_t)(dp_cpu_has_avx512() != 0);
    out->avx512bw_shuffle_ready =
        (uint8_t)(out->avx512f_ready &&
                  dp_avx512bw_shuffle_transpose_enabled());
    out->vaes_vpclmul_mb16_ready =
        (uint8_t)(dp_gcm_mb16_available() != 0);
    return 0;
}

static dp_b240_signature_backend_t resolve_signature_backend(
    dp_b240_signature_backend_t backend,
    const dp_b240_dispatch_snapshot_t *dispatch) {
    const int ready = dispatch && dispatch->avx512bw_shuffle_ready;
    if (backend == DP_B240_SIGNATURE_AUTO)
        return ready ? DP_B240_SIGNATURE_FUSED_AVX512_STATE
                     : DP_B240_SIGNATURE_LEGACY_BYTES;
    if (backend == DP_B240_SIGNATURE_FUSED_AVX512_STATE && !ready)
        return DP_B240_SIGNATURE_LEGACY_BYTES;
    return backend;
}

const char *dp_b240_signature_backend_name(dp_b240_signature_backend_t backend) {
    switch (backend) {
        case DP_B240_SIGNATURE_AUTO: return "auto";
        case DP_B240_SIGNATURE_LEGACY_BYTES: return "legacy-byte-arrays";
        case DP_B240_SIGNATURE_FUSED_AVX512_STATE: return "fused-avx512-state";
    }
    return "unknown";
}

static dp_b240_gcm_backend_t resolve_gcm_backend(
    dp_b240_gcm_backend_t backend, int mb_ready) {
    if (backend == DP_B240_GCM_AUTO)
        return mb_ready ? DP_B240_GCM_VAES_MB16 : DP_B240_GCM_OPENSSL_EVP;
    if (backend == DP_B240_GCM_VAES_MB16 && !mb_ready)
        return DP_B240_GCM_OPENSSL_EVP;
    return backend;
}

static dp_b240_prefilter_backend_t resolve_prefilter_backend(
    dp_b240_prefilter_backend_t backend,
    const dp_b240_dispatch_snapshot_t *dispatch) {
    const int sha = dispatch && dispatch->sha_ni_ready;
    const int avx2 = dispatch && dispatch->avx2_ready;
    const int avx512 = dispatch && dispatch->avx512f_ready;

    switch (backend) {
        case DP_B240_PREFILTER_AUTO:
            if (avx512) return DP_B240_PREFILTER_BATCH32;
            if (avx2) return DP_B240_PREFILTER_BATCH16;
            return sha ? DP_B240_PREFILTER_SHA_NI
                       : DP_B240_PREFILTER_SCALAR;
        case DP_B240_PREFILTER_BATCH32:
            if (avx512) return DP_B240_PREFILTER_BATCH32;
            if (avx2) return DP_B240_PREFILTER_BATCH16;
            return sha ? DP_B240_PREFILTER_SHA_NI
                       : DP_B240_PREFILTER_SCALAR;
        case DP_B240_PREFILTER_BATCH16:
            if (avx2) return DP_B240_PREFILTER_BATCH16;
            return sha ? DP_B240_PREFILTER_SHA_NI
                       : DP_B240_PREFILTER_SCALAR;
        case DP_B240_PREFILTER_SHA_NI:
            return sha ? DP_B240_PREFILTER_SHA_NI
                       : DP_B240_PREFILTER_SCALAR;
        case DP_B240_PREFILTER_SCALAR:
            return DP_B240_PREFILTER_SCALAR;
    }
    return DP_B240_PREFILTER_SCALAR;
}

const char *dp_b240_gcm_backend_name(dp_b240_gcm_backend_t backend) {
    switch (backend) {
        case DP_B240_GCM_AUTO: return "auto";
        case DP_B240_GCM_OPENSSL_EVP: return "openssl-evp";
        case DP_B240_GCM_VAES_MB16: return "vaes-vpclmul-mb16";
    }
    return "unknown";
}

int dp_b240_builder_init(dp_b240_builder_t *builder,
                         const dp_b240_session_config_t *config) {
    if (!builder || !config) return -1;
    memset(builder, 0, sizeof(*builder));
    memcpy(&builder->config, config, sizeof(*config));
    dp_b240_build_aad(config, 0, 0, builder->aad_template);
    dp_hmac_key_init(&builder->hmac_a, config->hmac_key_a,
                     sizeof(config->hmac_key_a));
    dp_hmac_key_init(&builder->hmac_b, config->hmac_key_b,
                     sizeof(config->hmac_key_b));
    builder->gcm_backend = DP_B240_GCM_AUTO;
    builder->signature_backend = DP_B240_SIGNATURE_AUTO;
    if (dp_b240_capture_dispatch_snapshot(&builder->dispatch) != 0)
        return -1;
    if (builder->dispatch.vaes_vpclmul_mb16_ready &&
        dp_gcm_mb_key_init(&builder->gcm_mb, config->encryption_key) == 0)
        builder->gcm_mb_ready = 1;
    builder->resolved_gcm_backend =
        resolve_gcm_backend(builder->gcm_backend, builder->gcm_mb_ready);
    builder->resolved_signature_backend =
        resolve_signature_backend(builder->signature_backend,
                                  &builder->dispatch);
    builder->initialized = 1;
    return 0;
}

void dp_b240_builder_free(dp_b240_builder_t *builder) {
    if (!builder) return;
    if (builder->gcm_mb_ready) dp_gcm_mb_key_clear(&builder->gcm_mb);
    OPENSSL_cleanse(builder, sizeof(*builder));
}

int dp_b240_builder_set_gcm_backend(dp_b240_builder_t *builder,
                                    dp_b240_gcm_backend_t backend) {
    if (!builder || !builder->initialized || backend < DP_B240_GCM_AUTO ||
        backend > DP_B240_GCM_VAES_MB16)
        return -1;
    if (backend == DP_B240_GCM_VAES_MB16 && !builder->gcm_mb_ready) return -1;
    builder->gcm_backend = backend;
    builder->resolved_gcm_backend =
        resolve_gcm_backend(backend, builder->gcm_mb_ready);
    return 0;
}

dp_b240_gcm_backend_t dp_b240_builder_get_gcm_backend(
    const dp_b240_builder_t *builder) {
    if (!builder || !builder->initialized) return DP_B240_GCM_OPENSSL_EVP;
    return builder->resolved_gcm_backend;
}

int dp_b240_builder_set_signature_backend(
    dp_b240_builder_t *builder,
    dp_b240_signature_backend_t backend) {
    if (!builder || !builder->initialized || backend < DP_B240_SIGNATURE_AUTO ||
        backend > DP_B240_SIGNATURE_FUSED_AVX512_STATE)
        return -1;
    if (backend == DP_B240_SIGNATURE_FUSED_AVX512_STATE &&
        !builder->dispatch.avx512bw_shuffle_ready)
        return -1;
    builder->signature_backend = backend;
    builder->resolved_signature_backend =
        resolve_signature_backend(backend, &builder->dispatch);
    return 0;
}

dp_b240_signature_backend_t dp_b240_builder_get_signature_backend(
    const dp_b240_builder_t *builder) {
    if (!builder || !builder->initialized) return DP_B240_SIGNATURE_LEGACY_BYTES;
    return builder->resolved_signature_backend;
}

int dp_b240_builder_build_packet(
    dp_b240_builder_t *builder,
    uint64_t sequence,
    uint64_t timestamp_ms,
    const uint8_t payload[DP_B240_PAYLOAD_LEN],
    uint8_t out_packet[DP_PACKET_LEN]) {
    if (!builder || !builder->initialized || !payload || !out_packet || sequence == 0)
        return -1;
    put_u64_le(out_packet, sequence);
    put_u64_le(out_packet + 8, timestamp_ms);
    out_packet[16] = DP_VERSION;
    out_packet[17] = DP_ALGO_SUITE;
    if (encrypt_payload(&builder->config, sequence, timestamp_ms, payload,
                        out_packet + 18) != 0 ||
        build_signatures_scalar(builder, out_packet) != 0) {
        OPENSSL_cleanse(out_packet, DP_PACKET_LEN);
        return -1;
    }
    return 0;
}

static int encrypt_batch16_mb(
    dp_b240_builder_t *builder,
    size_t base,
    const uint64_t sequences[DP_B240_BATCH_WIDTH],
    const uint64_t timestamps_ms[DP_B240_BATCH_WIDTH],
    const uint8_t *const payloads[DP_B240_BATCH_WIDTH],
    uint8_t *const out_packets[DP_B240_BATCH_WIDTH]) {
    uint8_t nonces[DP_GCM_MB_LANES][DP_GCM_NONCE_LEN];
    uint8_t aads[DP_GCM_MB_LANES][DP_B240_AAD_LEN];
    const uint8_t *nonce_ptrs[DP_GCM_MB_LANES];
    const uint8_t *aad_ptrs[DP_GCM_MB_LANES];
    const uint8_t *plaintext_ptrs[DP_GCM_MB_LANES];
    uint8_t *ciphertext_ptrs[DP_GCM_MB_LANES];
    uint8_t *tag_ptrs[DP_GCM_MB_LANES];

    for (size_t lane = 0; lane < DP_GCM_MB_LANES; ++lane) {
        const size_t i = base + lane;
        dp_b240_build_gcm_nonce(builder->config.nonce_prefix, sequences[i],
                                nonces[lane]);
        build_aad_from_template(builder->aad_template, sequences[i],
                                timestamps_ms[i], aads[lane]);
        nonce_ptrs[lane] = nonces[lane];
        aad_ptrs[lane] = aads[lane];
        plaintext_ptrs[lane] = payloads[i];
        ciphertext_ptrs[lane] = out_packets[i] + 18;
        tag_ptrs[lane] = out_packets[i] + 18 + DP_B240_PAYLOAD_LEN;
    }
    return dp_gcm_mb16_encrypt_block240_prevalidated(&builder->gcm_mb, nonce_ptrs,
                                        aad_ptrs, plaintext_ptrs, ciphertext_ptrs,
                                        tag_ptrs) ==
                   UINT16_MAX
               ? 0
               : -1;
}

int dp_b240_builder_encrypt_stage16(
    dp_b240_builder_t *builder,
    const uint64_t sequences[16],
    const uint64_t timestamps_ms[16],
    const uint8_t *const payloads[16],
    uint8_t *const out_packets[16]) {
    uint8_t nonces[16][DP_GCM_NONCE_LEN];
    uint8_t aads[16][DP_B240_AAD_LEN];
    const uint8_t *nonce_ptrs[16];
    const uint8_t *aad_ptrs[16];
    const uint8_t *plaintext_ptrs[16];
    uint8_t *ciphertext_ptrs[16];
    uint8_t *tag_ptrs[16];

    if (!builder || !builder->initialized || !sequences || !timestamps_ms ||
        !payloads || !out_packets ||
        dp_b240_builder_get_gcm_backend(builder) != DP_B240_GCM_VAES_MB16)
        return -1;
    for (size_t lane = 0; lane < 16; ++lane) {
        if (sequences[lane] == 0 || !payloads[lane] || !out_packets[lane])
            goto fail;
        put_u64_le(out_packets[lane], sequences[lane]);
        put_u64_le(out_packets[lane] + 8, timestamps_ms[lane]);
        out_packets[lane][16] = DP_VERSION;
        out_packets[lane][17] = DP_ALGO_SUITE;
        /* A stage-1 packet is deliberately incomplete. Clear both Pulse
         * fields before encryption so stale authentication bytes from a
         * reused ring slot can never look like a completed packet. */
        memset(out_packets[lane] + DP_B240_SIG_A_OFFSET, 0, 64u);
        dp_b240_build_gcm_nonce(builder->config.nonce_prefix, sequences[lane],
                                nonces[lane]);
        build_aad_from_template(builder->aad_template, sequences[lane],
                                timestamps_ms[lane], aads[lane]);
        nonce_ptrs[lane] = nonces[lane];
        aad_ptrs[lane] = aads[lane];
        plaintext_ptrs[lane] = payloads[lane];
        ciphertext_ptrs[lane] = out_packets[lane] + 18;
        tag_ptrs[lane] = out_packets[lane] + 18 + DP_B240_PAYLOAD_LEN;
    }
    if (dp_gcm_mb16_encrypt_block240_prevalidated(
            &builder->gcm_mb, nonce_ptrs, aad_ptrs,
            plaintext_ptrs, ciphertext_ptrs, tag_ptrs) == UINT16_MAX)
        return 0;
fail:
    for (size_t lane = 0; lane < 16; ++lane)
        if (out_packets && out_packets[lane])
            OPENSSL_cleanse(out_packets[lane], DP_PACKET_LEN);
    return -1;
}

int dp_b240_builder_sign_commitment_stage16(
    dp_b240_builder_t *builder,
    const dp_b240_commitment_state16_t *commitment,
    uint8_t *const packets[16]) {
    _Alignas(64) uint32_t hmac_a[8][16];
    _Alignas(64) uint32_t hmac_b[8][16];
    if (!builder || !builder->initialized || !commitment || !packets ||
        dp_b240_builder_get_signature_backend(builder) !=
            DP_B240_SIGNATURE_FUSED_AVX512_STATE)
        return -1;
    for (size_t lane = 0; lane < 16; ++lane)
        if (!packets[lane]) return -1;
    if (dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &builder->hmac_a, &builder->hmac_b, commitment->words,
            hmac_a, hmac_b) != 0 ||
        dp_hmac_block240_store_pair_states_avx512_16way_prevalidated(
            hmac_a, hmac_b, packets, DP_B240_SIG_A_OFFSET) != 0) {
        for (size_t lane = 0; lane < 16; ++lane)
            OPENSSL_cleanse(packets[lane], DP_PACKET_LEN);
        return -1;
    }
    return 0;
}

int dp_b240_builder_encrypt_commit_stage16(
    dp_b240_builder_t *builder,
    const uint64_t sequences[16],
    const uint64_t timestamps_ms[16],
    const uint8_t *const payloads[16],
    uint8_t *const out_packets[16],
    dp_b240_commitment_state16_t *out_commitment) {
    const uint8_t *packet_in[16];
    if (!out_commitment ||
        dp_b240_builder_encrypt_stage16(builder, sequences, timestamps_ms,
                                         payloads, out_packets) != 0)
        return -1;
    for (size_t lane = 0; lane < 16; ++lane) {
        if (!out_packets[lane]) goto fail;
        packet_in[lane] = out_packets[lane];
    }
    if (dp_sha256_block240_commitment_state_16way(
            packet_in, out_commitment->words) != 0)
        goto fail;
    return 0;
fail:
    OPENSSL_cleanse(out_commitment, sizeof(*out_commitment));
    for (size_t lane = 0; lane < 16; ++lane)
        if (out_packets && out_packets[lane])
            OPENSSL_cleanse(out_packets[lane], DP_PACKET_LEN);
    return -1;
}

int dp_b240_builder_sign_stage16(
    dp_b240_builder_t *builder,
    uint8_t *const packets[16]) {
    const uint8_t *packet_in[16];
    if (!builder || !builder->initialized || !packets) return -1;
    for (size_t lane = 0; lane < 16; ++lane) {
        if (!packets[lane]) return -1;
        packet_in[lane] = packets[lane];
    }
    if (dp_b240_builder_get_signature_backend(builder) ==
        DP_B240_SIGNATURE_FUSED_AVX512_STATE) {
        dp_b240_commitment_state16_t commitment;
        if (dp_sha256_block240_commitment_state_16way(
                packet_in, commitment.words) != 0)
            return -1;
        return dp_b240_builder_sign_commitment_stage16(
            builder, &commitment, packets);
    }
    {
        _Alignas(64) uint8_t commitments[16][32];
        _Alignas(64) uint8_t sig_a[16][32];
        _Alignas(64) uint8_t sig_b[16][32];
        if (dp_sha256_block240_commitment_avx512_16way(packet_in, commitments) != 0 ||
            dp_hmac_block240_pulse_pair_16way(
                &builder->hmac_a, &builder->hmac_b,
                commitments, sig_a, sig_b) != 0)
            return -1;
        for (size_t lane = 0; lane < 16; ++lane) {
            memcpy(packets[lane] + DP_B240_SIG_A_OFFSET, sig_a[lane], 32);
            memcpy(packets[lane] + DP_B240_SIG_B_OFFSET, sig_b[lane], 32);
        }
    }
    return 0;
}

static int sign_batch32_legacy_bytes(
    dp_b240_builder_t *builder,
    uint8_t *const out_packets[DP_B240_BATCH_WIDTH]) {
    _Alignas(64) uint8_t commitments[16][32];
    _Alignas(64) uint8_t sig_a[16][32];
    _Alignas(64) uint8_t sig_b[16][32];
    for (size_t half = 0; half < 2; ++half) {
        const uint8_t *packet_ptrs[16];
        for (size_t lane = 0; lane < 16; ++lane)
            packet_ptrs[lane] = out_packets[half * 16u + lane];
        if (dp_sha256_block240_commitment_avx512_16way(packet_ptrs, commitments) != 0 ||
            dp_hmac_block240_pulse_pair_16way(&builder->hmac_a, &builder->hmac_b,
                                               commitments, sig_a, sig_b) != 0)
            return -1;
        for (size_t lane = 0; lane < 16; ++lane) {
            uint8_t *packet = out_packets[half * 16u + lane];
            memcpy(packet + DP_B240_SIG_A_OFFSET, sig_a[lane], 32);
            memcpy(packet + DP_B240_SIG_B_OFFSET, sig_b[lane], 32);
        }
    }
    return 0;
}

static int sign_batch32_fused_state(
    dp_b240_builder_t *builder,
    uint8_t *const out_packets[DP_B240_BATCH_WIDTH]) {
    _Alignas(64) uint32_t commitment[2][8][16];
    _Alignas(64) uint32_t hmac_a[2][8][16];
    _Alignas(64) uint32_t hmac_b[2][8][16];
    const uint8_t *packet_ptrs[2][16];
    uint8_t *packet_out[2][16];

    for (size_t half = 0; half < 2; ++half) {
        for (size_t lane = 0; lane < 16; ++lane) {
            const size_t i = half * 16u + lane;
            packet_ptrs[half][lane] = out_packets[i];
            packet_out[half][lane] = out_packets[i];
        }
    }

    /* Round 10 software-pipelines the two independent halves by phase. The
     * commitment never becomes a byte array; Pulse A/B remain transposed SHA
     * states until a single 64-byte state-to-wire store per packet. */
    if (dp_sha256_block240_commitment_state_16way(packet_ptrs[0], commitment[0]) != 0 ||
        dp_sha256_block240_commitment_state_16way(packet_ptrs[1], commitment[1]) != 0)
        return -1;
    if (dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &builder->hmac_a, &builder->hmac_b, commitment[0],
            hmac_a[0], hmac_b[0]) != 0 ||
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &builder->hmac_a, &builder->hmac_b, commitment[1],
            hmac_a[1], hmac_b[1]) != 0)
        return -1;
    if (dp_hmac_block240_store_pair_states_avx512_16way_prevalidated(
            hmac_a[0], hmac_b[0], packet_out[0], DP_B240_SIG_A_OFFSET) != 0 ||
        dp_hmac_block240_store_pair_states_avx512_16way_prevalidated(
            hmac_a[1], hmac_b[1], packet_out[1], DP_B240_SIG_A_OFFSET) != 0)
        return -1;
    return 0;
}

int dp_b240_builder_build_batch32(
    dp_b240_builder_t *builder,
    const uint64_t sequences[DP_B240_BATCH_WIDTH],
    const uint64_t timestamps_ms[DP_B240_BATCH_WIDTH],
    const uint8_t *const payloads[DP_B240_BATCH_WIDTH],
    uint8_t *const out_packets[DP_B240_BATCH_WIDTH]) {
    if (!builder || !builder->initialized || !sequences || !timestamps_ms ||
        !payloads || !out_packets) return -1;
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
        if (sequences[i] == 0 || !payloads[i] || !out_packets[i]) return -1;
    }
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
        uint8_t *packet = out_packets[i];
        put_u64_le(packet, sequences[i]);
        put_u64_le(packet + 8, timestamps_ms[i]);
        packet[16] = DP_VERSION;
        packet[17] = DP_ALGO_SUITE;
    }
    if (dp_b240_builder_get_gcm_backend(builder) == DP_B240_GCM_VAES_MB16) {
        if (encrypt_batch16_mb(builder, 0, sequences, timestamps_ms, payloads,
                               out_packets) != 0 ||
            encrypt_batch16_mb(builder, 16, sequences, timestamps_ms, payloads,
                               out_packets) != 0)
            goto fail;
    } else {
        for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
            if (encrypt_payload(&builder->config, sequences[i], timestamps_ms[i],
                                payloads[i], out_packets[i] + 18) != 0)
                goto fail;
        }
    }
    if (dp_b240_builder_get_signature_backend(builder) ==
            DP_B240_SIGNATURE_FUSED_AVX512_STATE) {
        if (sign_batch32_fused_state(builder, out_packets) != 0) goto fail;
    } else {
        if (sign_batch32_legacy_bytes(builder, out_packets) != 0) goto fail;
    }
    return 0;

fail:
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i)
        if (out_packets[i]) OPENSSL_cleanse(out_packets[i], DP_PACKET_LEN);
    return -1;
}

static int sign_batch64_legacy_bytes(
    dp_b240_builder_t *builder,
    uint8_t *const out_packets[DP_B240_SUPERBATCH_WIDTH]) {
    _Alignas(64) uint8_t commitments[16][32];
    _Alignas(64) uint8_t sig_a[16][32];
    _Alignas(64) uint8_t sig_b[16][32];
    for (size_t quarter = 0; quarter < 4; ++quarter) {
        const uint8_t *packet_ptrs[16];
        for (size_t lane = 0; lane < 16; ++lane)
            packet_ptrs[lane] = out_packets[quarter * 16u + lane];
        if (dp_sha256_block240_commitment_avx512_16way(packet_ptrs, commitments) != 0 ||
            dp_hmac_block240_pulse_pair_16way(&builder->hmac_a, &builder->hmac_b,
                                               commitments, sig_a, sig_b) != 0)
            return -1;
        for (size_t lane = 0; lane < 16; ++lane) {
            uint8_t *packet = out_packets[quarter * 16u + lane];
            memcpy(packet + DP_B240_SIG_A_OFFSET, sig_a[lane], 32);
            memcpy(packet + DP_B240_SIG_B_OFFSET, sig_b[lane], 32);
        }
    }
    return 0;
}

static int sign_batch64_fused_state(
    dp_b240_builder_t *builder,
    uint8_t *const out_packets[DP_B240_SUPERBATCH_WIDTH]) {
    _Alignas(64) uint32_t commitment[4][8][16];
    _Alignas(64) uint32_t hmac_a[4][8][16];
    _Alignas(64) uint32_t hmac_b[4][8][16];
    const uint8_t *packet_ptrs[4][16];
    uint8_t *packet_out[4][16];

    for (size_t quarter = 0; quarter < 4; ++quarter) {
        for (size_t lane = 0; lane < 16; ++lane) {
            const size_t i = quarter * 16u + lane;
            packet_ptrs[quarter][lane] = out_packets[i];
            packet_out[quarter][lane] = out_packets[i];
        }
    }

    /* Four independent MB16 groups are advanced phase-by-phase. This keeps
     * the VAES/GHASH and SHA/HMAC phases from alternating every 32 packets,
     * while preserving the exact Round10 state-to-wire transformation. */
    for (size_t quarter = 0; quarter < 4; ++quarter)
        if (dp_sha256_block240_commitment_state_16way(
                packet_ptrs[quarter], commitment[quarter]) != 0)
            return -1;
    for (size_t quarter = 0; quarter < 4; ++quarter)
        if (dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
                &builder->hmac_a, &builder->hmac_b, commitment[quarter],
                hmac_a[quarter], hmac_b[quarter]) != 0)
            return -1;
    for (size_t quarter = 0; quarter < 4; ++quarter)
        if (dp_hmac_block240_store_pair_states_avx512_16way_prevalidated(
                hmac_a[quarter], hmac_b[quarter], packet_out[quarter],
                DP_B240_SIG_A_OFFSET) != 0)
            return -1;
    return 0;
}

int dp_b240_builder_build_batch64(
    dp_b240_builder_t *builder,
    const uint64_t sequences[DP_B240_SUPERBATCH_WIDTH],
    const uint64_t timestamps_ms[DP_B240_SUPERBATCH_WIDTH],
    const uint8_t *const payloads[DP_B240_SUPERBATCH_WIDTH],
    uint8_t *const out_packets[DP_B240_SUPERBATCH_WIDTH]) {
    if (!builder || !builder->initialized || !sequences || !timestamps_ms ||
        !payloads || !out_packets) return -1;
    for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i) {
        if (sequences[i] == 0 || !payloads[i] || !out_packets[i]) return -1;
        put_u64_le(out_packets[i], sequences[i]);
        put_u64_le(out_packets[i] + 8, timestamps_ms[i]);
        out_packets[i][16] = DP_VERSION;
        out_packets[i][17] = DP_ALGO_SUITE;
    }

    if (dp_b240_builder_get_gcm_backend(builder) == DP_B240_GCM_VAES_MB16) {
        for (size_t base = 0; base < DP_B240_SUPERBATCH_WIDTH; base += 16u) {
            if (encrypt_batch16_mb(builder, base, sequences, timestamps_ms,
                                   payloads, out_packets) != 0)
                goto fail;
        }
    } else {
        for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i) {
            if (encrypt_payload(&builder->config, sequences[i], timestamps_ms[i],
                                payloads[i], out_packets[i] + 18) != 0)
                goto fail;
        }
    }

    if (dp_b240_builder_get_signature_backend(builder) ==
        DP_B240_SIGNATURE_FUSED_AVX512_STATE) {
        if (sign_batch64_fused_state(builder, out_packets) != 0) goto fail;
    } else {
        if (sign_batch64_legacy_bytes(builder, out_packets) != 0) goto fail;
    }
    return 0;

fail:
    for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i)
        if (out_packets[i]) OPENSSL_cleanse(out_packets[i], DP_PACKET_LEN);
    return -1;
}

int dp_b240_build_packet(const dp_b240_session_config_t *config,
                         uint64_t sequence,
                         uint64_t timestamp_ms,
                         const uint8_t payload[DP_B240_PAYLOAD_LEN],
                         uint8_t out_packet[DP_PACKET_LEN]) {
    dp_b240_builder_t *builder;
    if (!config) return -1;
    builder = get_thread_b240_builder(config);
    if (!builder) return -1;
    return dp_b240_builder_build_packet(builder, sequence, timestamp_ms,
                                        payload, out_packet);
}

static dp_verify_outcome_t map_batch_outcome(dp_batch_verify_outcome_t outcome) {
    switch (outcome) {
        case DP_BVERIFY_PREFILTER_VALID: return DP_VERIFY_PREFILTER_VALID;
        case DP_BVERIFY_REPLAY: return DP_VERIFY_REPLAY;
        case DP_BVERIFY_HMAC_A_FAILED: return DP_VERIFY_HMAC_A_FAILED;
        case DP_BVERIFY_HMAC_B_FAILED: return DP_VERIFY_HMAC_B_FAILED;
        case DP_BVERIFY_BAD_LENGTH: return DP_VERIFY_BAD_LENGTH;
        case DP_BVERIFY_UNSUPPORTED_VERSION: return DP_VERIFY_UNSUPPORTED_VERSION;
        case DP_BVERIFY_UNSUPPORTED_SUITE: return DP_VERIFY_UNSUPPORTED_SUITE;
        default: return DP_VERIFY_INTERNAL_ERROR;
    }
}

int dp_b240_receiver_init(dp_b240_receiver_t *receiver,
                          const dp_b240_session_config_t *config) {
    if (!receiver || !config) return -1;
    memset(receiver, 0, sizeof(*receiver));
    memcpy(&receiver->config, config, sizeof(*config));
    dp_b240_build_aad(config, 0, 0, receiver->aad_template);
    if (dp_fast_verifier_batch_init(&receiver->prefilter,
                                    config->hmac_key_a, sizeof(config->hmac_key_a),
                                    config->hmac_key_b, sizeof(config->hmac_key_b)) != 0)
        goto fail;
    if (dp_replay_window_init(&receiver->replay_window,
                              DP_REPLAY_WINDOW_DEFAULT_SIZE) != 0) {
        dp_fast_verifier_batch_free(&receiver->prefilter);
        goto fail;
    }
    receiver->prefilter_backend = DP_B240_PREFILTER_AUTO;
    receiver->gcm_backend = DP_B240_GCM_AUTO;
    if (dp_b240_capture_dispatch_snapshot(&receiver->dispatch) != 0)
        goto fail_prefilter_replay;
    /* The verifier's per-worker flags are made consistent with the same
     * context-level Round 11 safety snapshot. */
    receiver->prefilter.avx512_ready = receiver->dispatch.avx512f_ready;
    receiver->prefilter.avx512bw_transpose_ready =
        receiver->dispatch.avx512bw_shuffle_ready;
    if (receiver->dispatch.vaes_vpclmul_mb16_ready &&
        dp_gcm_mb_key_init(&receiver->gcm_mb, config->encryption_key) == 0)
        receiver->gcm_mb_ready = 1;
    receiver->resolved_prefilter_backend =
        resolve_prefilter_backend(receiver->prefilter_backend,
                                  &receiver->dispatch);
    receiver->resolved_gcm_backend =
        resolve_gcm_backend(receiver->gcm_backend, receiver->gcm_mb_ready);
    receiver->initialized = 1;
    return 0;

fail_prefilter_replay:
    dp_fast_verifier_batch_free(&receiver->prefilter);
    dp_replay_window_free(&receiver->replay_window);
fail:
    OPENSSL_cleanse(receiver, sizeof(*receiver));
    return -1;
}

void dp_b240_receiver_free(dp_b240_receiver_t *receiver) {
    if (!receiver) return;
    if (receiver->initialized) {
        dp_fast_verifier_batch_free(&receiver->prefilter);
        dp_replay_window_free(&receiver->replay_window);
        if (receiver->gcm_mb_ready) dp_gcm_mb_key_clear(&receiver->gcm_mb);
    }
    OPENSSL_cleanse(receiver, sizeof(*receiver));
}

int dp_b240_receiver_set_prefilter_backend(
    dp_b240_receiver_t *receiver,
    dp_b240_prefilter_backend_t backend) {
    if (!receiver || !receiver->initialized) return -1;
    if (backend < DP_B240_PREFILTER_AUTO || backend > DP_B240_PREFILTER_BATCH32)
        return -1;
    receiver->prefilter_backend = backend;
    receiver->resolved_prefilter_backend =
        resolve_prefilter_backend(backend, &receiver->dispatch);
    return 0;
}

int dp_b240_receiver_set_gcm_backend(
    dp_b240_receiver_t *receiver,
    dp_b240_gcm_backend_t backend) {
    if (!receiver || !receiver->initialized || backend < DP_B240_GCM_AUTO ||
        backend > DP_B240_GCM_VAES_MB16)
        return -1;
    if (backend == DP_B240_GCM_VAES_MB16 && !receiver->gcm_mb_ready) return -1;
    receiver->gcm_backend = backend;
    receiver->resolved_gcm_backend =
        resolve_gcm_backend(backend, receiver->gcm_mb_ready);
    return 0;
}

dp_b240_gcm_backend_t dp_b240_receiver_get_gcm_backend(
    const dp_b240_receiver_t *receiver) {
    if (!receiver || !receiver->initialized) return DP_B240_GCM_OPENSSL_EVP;
    return receiver->resolved_gcm_backend;
}

dp_b240_prefilter_backend_t dp_b240_receiver_get_prefilter_backend(
    const dp_b240_receiver_t *receiver) {
    if (!receiver || !receiver->initialized) return DP_B240_PREFILTER_AUTO;
    return receiver->resolved_prefilter_backend;
}

const char *dp_b240_prefilter_backend_name(dp_b240_prefilter_backend_t backend) {
    switch (backend) {
        case DP_B240_PREFILTER_AUTO: return "auto";
        case DP_B240_PREFILTER_SCALAR: return "scalar";
        case DP_B240_PREFILTER_SHA_NI: return "sha-ni";
        case DP_B240_PREFILTER_BATCH16: return "batch16";
        case DP_B240_PREFILTER_BATCH32: return "batch32";
    }
    return "unknown";
}

static void verify_single_resolved(
    dp_b240_receiver_t *receiver, const uint8_t *packet, size_t packet_len,
    dp_batch_verify_outcome_t *outcome, uint64_t *out_nonce) {
    if (receiver &&
        receiver->resolved_prefilter_backend == DP_B240_PREFILTER_SCALAR)
        dp_fast_verify_single_scalar(&receiver->prefilter, packet, packet_len,
                                     outcome, out_nonce);
    else
        dp_fast_verify_single_shani(&receiver->prefilter, packet, packet_len,
                                    outcome, out_nonce);
}

static dp_b240_receive_result_t make_result(dp_b240_receive_status_t status,
                                             dp_verify_outcome_t prefilter,
                                             const char *reason) {
    dp_b240_receive_result_t result;
    result.status = status;
    result.prefilter_outcome = prefilter;
    result.reason = reason;
    return result;
}

static dp_b240_receive_result_t commit_authenticated_payload(
    dp_b240_receiver_t *receiver,
    uint64_t sequence,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN],
    int owned_replay) {
    const int replay_rc = owned_replay
        ? dp_replay_window_commit_owned(&receiver->replay_window, sequence)
        : dp_replay_window_commit(&receiver->replay_window, sequence);
    if (replay_rc != 0) {
        OPENSSL_cleanse(out_payload, DP_B240_PAYLOAD_LEN);
        if (replay_rc > 0)
            return make_result(DP_B240_RECEIVE_REPLAY,
                               DP_VERIFY_PREFILTER_VALID,
                               "Replay or stale sequence detected after authentication");
        return make_result(DP_B240_RECEIVE_INTERNAL_ERROR,
                           DP_VERIFY_PREFILTER_VALID,
                           "Replay commit failed");
    }
    return make_result(DP_B240_RECEIVE_ACCEPTED,
                       DP_VERIFY_PREFILTER_VALID, "Accepted");
}

static size_t commit_authenticated_batch_owned(
    dp_b240_receiver_t *receiver,
    const uint64_t *sequences,
    size_t count,
    uint64_t authenticated_mask,
    uint8_t *const *out_payloads,
    dp_b240_receive_result_t *results) {
    uint64_t accepted_mask = 0, replay_mask = 0, error_mask = 0;
    size_t accepted = 0;

    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, count, authenticated_mask,
            &accepted_mask, &replay_mask, &error_mask) != 0) {
        error_mask = authenticated_mask;
    }
    for (size_t i = 0; i < count; ++i) {
        const uint64_t bit = UINT64_C(1) << i;
        if ((authenticated_mask & bit) == 0u) continue;
        if ((accepted_mask & bit) != 0u) {
            results[i] = make_result(DP_B240_RECEIVE_ACCEPTED,
                                     DP_VERIFY_PREFILTER_VALID, "Accepted");
            ++accepted;
        } else {
            OPENSSL_cleanse(out_payloads[i], DP_B240_PAYLOAD_LEN);
            if ((replay_mask & bit) != 0u) {
                results[i] = make_result(
                    DP_B240_RECEIVE_REPLAY, DP_VERIFY_PREFILTER_VALID,
                    "Replay or stale sequence detected after authentication");
            } else {
                results[i] = make_result(DP_B240_RECEIVE_INTERNAL_ERROR,
                                         DP_VERIFY_PREFILTER_VALID,
                                         "Replay batch commit failed");
            }
        }
    }
    return accepted;
}

static dp_b240_receive_result_t receive_verified_packet(
    dp_b240_receiver_t *receiver,
    const uint8_t *packet,
    uint64_t sequence,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN],
    int owned_replay) {
    uint64_t timestamp;
    if (sequence == 0 || get_u64_le(packet) != sequence)
        return make_result(DP_B240_RECEIVE_GCM_FAILED,
                           DP_VERIFY_PREFILTER_VALID,
                           "Reserved or inconsistent sequence");
    timestamp = get_u64_le(packet + 8);
    if (decrypt_payload(&receiver->config, sequence, timestamp,
                        packet + 18, out_payload) != 0)
        return make_result(DP_B240_RECEIVE_GCM_FAILED,
                           DP_VERIFY_PREFILTER_VALID,
                           "AES-GCM authentication failed");
    return commit_authenticated_payload(receiver, sequence, out_payload,
                                        owned_replay);
}

static dp_b240_receive_result_t receive_packet_common(
    dp_b240_receiver_t *receiver,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN],
    int owned_replay) {
    dp_batch_verify_outcome_t batch_outcome = DP_BVERIFY_BAD_LENGTH;
    uint64_t nonce = 0;
    dp_verify_outcome_t outcome;

    if (!receiver || !receiver->initialized || !packet || !out_payload)
        return make_result(DP_B240_RECEIVE_INTERNAL_ERROR,
                           DP_VERIFY_INTERNAL_ERROR, "Invalid receiver arguments");
    if (packet_len != DP_PACKET_LEN)
        return make_result(DP_B240_RECEIVE_BAD_LENGTH,
                           DP_VERIFY_BAD_LENGTH, "Bad packet length");

    verify_single_resolved(receiver, packet, packet_len,
                           &batch_outcome, &nonce);
    outcome = map_batch_outcome(batch_outcome);
    if (outcome != DP_VERIFY_PREFILTER_VALID)
        return make_result(DP_B240_RECEIVE_PREFILTER_REJECTED, outcome,
                           "Packet commitment prefilter rejected");
    return receive_verified_packet(receiver, packet, nonce, out_payload, owned_replay);
}

dp_b240_receive_result_t dp_b240_receive_packet(
    dp_b240_receiver_t *receiver,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN]) {
    return receive_packet_common(receiver, packet, packet_len, out_payload, 0);
}

dp_b240_receive_result_t dp_b240_receive_packet_owned(
    dp_b240_receiver_t *receiver,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN]) {
    return receive_packet_common(receiver, packet, packet_len, out_payload, 1);
}

static uint16_t decrypt_batch16_mb(
    dp_b240_receiver_t *receiver,
    size_t base,
    uint16_t active_mask,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    const uint64_t sequences[DP_B240_BATCH_WIDTH]) {
    uint8_t nonces[DP_GCM_MB_LANES][DP_GCM_NONCE_LEN];
    uint8_t aads[DP_GCM_MB_LANES][DP_B240_AAD_LEN];
    const uint8_t *nonce_ptrs[DP_GCM_MB_LANES] = {0};
    const uint8_t *aad_ptrs[DP_GCM_MB_LANES] = {0};
    const uint8_t *ciphertext_ptrs[DP_GCM_MB_LANES] = {0};
    const uint8_t *tag_ptrs[DP_GCM_MB_LANES] = {0};
    uint8_t *plaintext_ptrs[DP_GCM_MB_LANES] = {0};

    for (size_t lane = 0; lane < DP_GCM_MB_LANES; ++lane) {
        const size_t i = base + lane;
        if ((active_mask & (uint16_t)(1u << lane)) == 0) continue;
        dp_b240_build_gcm_nonce(receiver->config.nonce_prefix, sequences[i],
                                nonces[lane]);
        build_aad_from_template(receiver->aad_template, sequences[i],
                                get_u64_le(packets[i] + 8), aads[lane]);
        nonce_ptrs[lane] = nonces[lane];
        aad_ptrs[lane] = aads[lane];
        ciphertext_ptrs[lane] = packets[i] + 18;
        tag_ptrs[lane] = packets[i] + 18 + DP_B240_PAYLOAD_LEN;
        plaintext_ptrs[lane] = out_payloads[i];
    }
    if (active_mask == UINT16_MAX) {
        return dp_gcm_mb16_decrypt_block240_prevalidated(
            &receiver->gcm_mb, nonce_ptrs, aad_ptrs, ciphertext_ptrs,
            tag_ptrs, plaintext_ptrs);
    }
    return dp_gcm_mb16_decrypt_block240(&receiver->gcm_mb, active_mask,
                                        nonce_ptrs, aad_ptrs,
                                        ciphertext_ptrs, tag_ptrs,
                                        plaintext_ptrs);
}

static size_t receive_batch32_common(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH],
    int owned_replay) {
    uint64_t nonces[DP_B240_BATCH_WIDTH];
    const uint8_t *verified_packets[DP_B240_BATCH_WIDTH];
    const uint8_t zero_packet[DP_PACKET_LEN] = {0};
    uint32_t valid_mask = 0u;
    size_t accepted = 0;

    if (!results) return 0;
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i)
        results[i] = make_result(DP_B240_RECEIVE_INTERNAL_ERROR,
                                 DP_VERIFY_INTERNAL_ERROR,
                                 "Invalid batch arguments");
    if (!receiver || !receiver->initialized || !packets || !out_payloads) return 0;
    /* Never pass a null lane into a SIMD backend. Invalid lanes use an all-zero
     * packet for the prefilter call and are reported as BAD_LENGTH below. */
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i)
        verified_packets[i] = packets[i] ? packets[i] : zero_packet;

    switch (receiver->resolved_prefilter_backend) {
        case DP_B240_PREFILTER_SCALAR:
        case DP_B240_PREFILTER_SHA_NI:
            valid_mask = 0u;
            for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
                dp_batch_verify_outcome_t detail = DP_BVERIFY_BAD_LENGTH;
                verify_single_resolved(receiver, verified_packets[i],
                                   DP_PACKET_LEN, &detail, &nonces[i]);
                if (detail == DP_BVERIFY_PREFILTER_VALID)
                    valid_mask |= (uint32_t)1u << i;
            }
            break;
        case DP_B240_PREFILTER_BATCH16: {
            const uint16_t low = dp_fast_verify_batch16_mask(
                &receiver->prefilter, verified_packets, DP_PACKET_LEN, nonces);
            const uint16_t high = dp_fast_verify_batch16_mask(
                &receiver->prefilter, verified_packets + 16, DP_PACKET_LEN, nonces + 16);
            valid_mask = (uint32_t)low | ((uint32_t)high << 16);
            break;
        }
        case DP_B240_PREFILTER_BATCH32:
        case DP_B240_PREFILTER_AUTO:
            valid_mask = dp_fast_verify_batch32_mask(&receiver->prefilter, verified_packets,
                                                     DP_PACKET_LEN, nonces);
            break;
    }
    if (dp_b240_receiver_get_gcm_backend(receiver) == DP_B240_GCM_OPENSSL_EVP) {
        for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
            if (!packets[i] || !out_payloads[i]) {
                results[i] = make_result(DP_B240_RECEIVE_BAD_LENGTH,
                                         DP_VERIFY_BAD_LENGTH,
                                         "Null packet or output lane");
                continue;
            }
            if ((valid_mask & (1u << i)) == 0u) {
                dp_batch_verify_outcome_t detail = DP_BVERIFY_BAD_LENGTH;
                uint64_t ignored = 0;
                verify_single_resolved(receiver, packets[i],
                                   DP_PACKET_LEN, &detail, &ignored);
                results[i] = make_result(DP_B240_RECEIVE_PREFILTER_REJECTED,
                                         map_batch_outcome(detail),
                                         "Packet commitment prefilter rejected");
                continue;
            }
            results[i] = receive_verified_packet(receiver, packets[i], nonces[i],
                                                  out_payloads[i], owned_replay);
            if (results[i].status == DP_B240_RECEIVE_ACCEPTED) ++accepted;
        }
        return accepted;
    }

    {
        uint16_t active[2] = {0, 0};
        uint16_t authenticated[2] = {0, 0};
        for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
            if (!packets[i] || !out_payloads[i]) {
                results[i] = make_result(DP_B240_RECEIVE_BAD_LENGTH,
                                         DP_VERIFY_BAD_LENGTH,
                                         "Null packet or output lane");
                continue;
            }
            if ((valid_mask & (1u << i)) == 0u) {
                dp_batch_verify_outcome_t detail = DP_BVERIFY_BAD_LENGTH;
                uint64_t ignored = 0;
                verify_single_resolved(receiver, packets[i],
                                   DP_PACKET_LEN, &detail, &ignored);
                results[i] = make_result(DP_B240_RECEIVE_PREFILTER_REJECTED,
                                         map_batch_outcome(detail),
                                         "Packet commitment prefilter rejected");
                continue;
            }
            if (nonces[i] == 0 || get_u64_le(packets[i]) != nonces[i]) {
                results[i] = make_result(DP_B240_RECEIVE_GCM_FAILED,
                                         DP_VERIFY_PREFILTER_VALID,
                                         "Reserved or inconsistent sequence");
                continue;
            }
            active[i / 16u] |= (uint16_t)(1u << (i % 16u));
        }
        if (active[0])
            authenticated[0] = decrypt_batch16_mb(receiver, 0, active[0], packets,
                                                   out_payloads, nonces);
        if (active[1])
            authenticated[1] = decrypt_batch16_mb(receiver, 16, active[1], packets,
                                                   out_payloads, nonces);
        {
            const uint32_t authenticated_mask =
                (uint32_t)authenticated[0] | ((uint32_t)authenticated[1] << 16);
            for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
                const uint16_t bit = (uint16_t)(1u << (i % 16u));
                if ((active[i / 16u] & bit) != 0u &&
                    (authenticated[i / 16u] & bit) == 0u) {
                    results[i] = make_result(DP_B240_RECEIVE_GCM_FAILED,
                                             DP_VERIFY_PREFILTER_VALID,
                                             "AES-GCM authentication failed");
                }
            }
            if (owned_replay) {
                accepted += commit_authenticated_batch_owned(
                    receiver, nonces, DP_B240_BATCH_WIDTH,
                    (uint64_t)authenticated_mask, out_payloads, results);
            } else {
                for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
                    if ((authenticated_mask & ((uint32_t)1u << i)) == 0u)
                        continue;
                    results[i] = commit_authenticated_payload(
                        receiver, nonces[i], out_payloads[i], 0);
                    if (results[i].status == DP_B240_RECEIVE_ACCEPTED) ++accepted;
                }
            }
        }
    }
    return accepted;
}

size_t dp_b240_receive_batch32(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH]) {
    return receive_batch32_common(receiver, packets, out_payloads, results, 0);
}

size_t dp_b240_receive_batch32_owned(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH]) {
    return receive_batch32_common(receiver, packets, out_payloads, results, 1);
}

/* Round 21 cold reject helpers.  They are deliberately noinline so the
 * Round 17 all-valid count-only receive functions retain their compact hot
 * instruction footprint. */
__attribute__((noinline, cold))
static size_t commit_batch32_count_masked(
    dp_b240_receiver_t *receiver,
    const uint64_t sequences[DP_B240_BATCH_WIDTH],
    uint32_t authenticated_mask,
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH]) {
    uint64_t accepted_mask = 0u, replay_mask = 0u, error_mask = 0u;
    if (authenticated_mask == 0u) return 0u;
    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, DP_B240_BATCH_WIDTH,
            (uint64_t)authenticated_mask, &accepted_mask,
            &replay_mask, &error_mask) != 0) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        return 0u;
    }
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    (void)replay_mask;
    (void)error_mask;
    return (size_t)__builtin_popcountll(accepted_mask);
}

__attribute__((noinline, cold))
static size_t receive_batch32_count_masked_prefilter(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    uint64_t sequences[DP_B240_BATCH_WIDTH],
    uint32_t valid_mask) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        const uint32_t bit = (uint32_t)1u << lane;
        if ((valid_mask & bit) != 0u &&
            (sequences[lane] == 0u ||
             get_u64_le(packets[lane]) != sequences[lane]))
            valid_mask &= ~bit;
        if ((valid_mask & bit) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    if (valid_mask == 0u) return 0u;

    const uint16_t low_active = (uint16_t)valid_mask;
    const uint16_t high_active = (uint16_t)(valid_mask >> 16);
    const uint16_t low = low_active
        ? decrypt_batch16_mb(receiver, 0, low_active, packets,
                             out_payloads, sequences)
        : 0u;
    const uint16_t high = high_active
        ? decrypt_batch16_mb(receiver, 16, high_active, packets,
                             out_payloads, sequences)
        : 0u;
    const uint32_t authenticated =
        (uint32_t)low | ((uint32_t)high << 16);
    return commit_batch32_count_masked(
        receiver, sequences, authenticated, out_payloads);
}

size_t dp_b240_receive_batch32_owned_count(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH]) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint16_t authenticated_low, authenticated_high;
    uint64_t accepted_mask = 0, replay_mask = 0, error_mask = 0;
    dp_b240_receive_result_t fallback_results[DP_B240_BATCH_WIDTH];

    if (!receiver || !receiver->initialized || !packets || !out_payloads)
        return 0;
    const dp_b240_prefilter_backend_t prefilter_backend =
        receiver->resolved_prefilter_backend;
    if (receiver->resolved_gcm_backend != DP_B240_GCM_VAES_MB16 ||
        (prefilter_backend != DP_B240_PREFILTER_BATCH16 &&
         prefilter_backend != DP_B240_PREFILTER_BATCH32))
        return dp_b240_receive_batch32_owned(receiver, packets, out_payloads,
                                              fallback_results);
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (!packets[lane] || !out_payloads[lane])
            return dp_b240_receive_batch32_owned(receiver, packets, out_payloads,
                                                  fallback_results);
    }
    uint32_t valid_mask;
    if (prefilter_backend == DP_B240_PREFILTER_BATCH32) {
        valid_mask = dp_fast_verify_batch32_mask(
            &receiver->prefilter, packets, DP_PACKET_LEN, sequences);
    } else {
        const uint16_t low = dp_fast_verify_batch16_mask(
            &receiver->prefilter, packets, DP_PACKET_LEN, sequences);
        const uint16_t high = dp_fast_verify_batch16_mask(
            &receiver->prefilter, packets + 16, DP_PACKET_LEN, sequences + 16);
        valid_mask = (uint32_t)low | ((uint32_t)high << 16);
    }
    if (__builtin_expect(valid_mask != UINT32_MAX, 0))
        return receive_batch32_count_masked_prefilter(
            receiver, packets, out_payloads, sequences, valid_mask);
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (sequences[lane] == 0u || get_u64_le(packets[lane]) != sequences[lane])
            return dp_b240_receive_batch32_owned(receiver, packets, out_payloads,
                                                  fallback_results);
    }

    authenticated_low = decrypt_batch16_mb(receiver, 0, UINT16_MAX, packets,
                                            out_payloads, sequences);
    authenticated_high = decrypt_batch16_mb(receiver, 16, UINT16_MAX, packets,
                                             out_payloads, sequences);
    if (__builtin_expect(authenticated_low != UINT16_MAX ||
                         authenticated_high != UINT16_MAX, 0)) {
        const uint32_t authenticated_mask =
            (uint32_t)authenticated_low |
            ((uint32_t)authenticated_high << 16);
        return commit_batch32_count_masked(
            receiver, sequences, authenticated_mask, out_payloads);
    }

    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, DP_B240_BATCH_WIDTH,
            UINT32_MAX, &accepted_mask, &replay_mask, &error_mask) != 0) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        return 0;
    }
    if (accepted_mask != UINT32_MAX) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
            if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
                OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        }
    }
    (void)replay_mask;
    (void)error_mask;
    return (size_t)__builtin_popcountll(accepted_mask);
}

static uint32_t receive_packed32_detailed_fallback(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    const uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *output_ptrs[DP_B240_BATCH_WIDTH];
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        packet_ptrs[lane] = packets->wire[lane];
        output_ptrs[lane] = out_payloads[lane];
    }
    uint32_t accepted = 0u;
    dp_b240_receive_batch32_owned(
        receiver, packet_ptrs, output_ptrs, results);
    /* The packed count-only contract is stricter than the diagnostic API:
     * no rejected lane may expose stale caller bytes. Preserve that contract
     * even when a malformed fixed header forces the per-lane cold path. */
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (results[lane].status == DP_B240_RECEIVE_ACCEPTED)
            accepted |= UINT32_C(1) << lane;
        else
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    return accepted;
}

__attribute__((noinline, cold))
static uint32_t commit_packed32_masked(
    dp_b240_receiver_t *receiver,
    const uint64_t sequences[DP_B240_BATCH_WIDTH],
    uint32_t authenticated_mask,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    uint64_t accepted_mask = 0u, replay_mask = 0u, error_mask = 0u;
    if (authenticated_mask == 0u) {
        OPENSSL_cleanse(out_payloads, DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return 0u;
    }
    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, DP_B240_BATCH_WIDTH,
            (uint64_t)authenticated_mask, &accepted_mask,
            &replay_mask, &error_mask) != 0) {
        OPENSSL_cleanse(out_payloads,
                        DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return 0u;
    }
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    (void)replay_mask;
    (void)error_mask;
    return (uint32_t)accepted_mask;
}

__attribute__((noinline, cold))
static uint16_t decrypt_packed16_count_partial(
    dp_b240_receiver_t *receiver,
    size_t base,
    uint16_t active_mask,
    const dp_b240_packed_batch32_t *packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    const uint64_t sequences[DP_B240_BATCH_WIDTH]) {
    uint8_t nonces[DP_GCM_MB_LANES][DP_GCM_NONCE_LEN];
    uint8_t aads[DP_GCM_MB_LANES][DP_B240_AAD_LEN];
    const uint8_t *nonce_ptrs[DP_GCM_MB_LANES] = {0};
    const uint8_t *aad_ptrs[DP_GCM_MB_LANES] = {0};
    const uint8_t *ciphertext_ptrs[DP_GCM_MB_LANES] = {0};
    const uint8_t *tag_ptrs[DP_GCM_MB_LANES] = {0};
    uint8_t *plaintext_ptrs[DP_GCM_MB_LANES] = {0};

    for (size_t lane = 0; lane < DP_GCM_MB_LANES; ++lane) {
        const size_t i = base + lane;
        if ((active_mask & (uint16_t)(1u << lane)) == 0u) continue;
        dp_b240_build_gcm_nonce(receiver->config.nonce_prefix, sequences[i],
                                nonces[lane]);
        build_aad_from_template(receiver->aad_template, sequences[i],
                                get_u64_le(packets->wire[i] + 8), aads[lane]);
        nonce_ptrs[lane] = nonces[lane];
        aad_ptrs[lane] = aads[lane];
        ciphertext_ptrs[lane] = packets->wire[i] + 18;
        tag_ptrs[lane] = packets->wire[i] + 18 + DP_B240_PAYLOAD_LEN;
        plaintext_ptrs[lane] = out_payloads[i];
    }
    return dp_gcm_mb16_decrypt_block240(
        &receiver->gcm_mb, active_mask, nonce_ptrs, aad_ptrs,
        ciphertext_ptrs, tag_ptrs, plaintext_ptrs);
}

/* Round 34 exact-32 OpenSSL fallback. The packed count-only API must not
 * fall back to the diagnostic result-materialization path merely because the
 * native VAES MB16 backend is unavailable. Keep the same fail-closed order:
 * commitment + dual HMAC prefilter, AES-GCM authentication, then one owned
 * replay batch commit. Invalid or unauthenticated plaintext lanes are always
 * cleansed before returning. */
static uint32_t receive_packed32_openssl_owned_mask(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    const uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint64_t sequences[DP_B240_BATCH_WIDTH] = {0};
    uint64_t accepted_mask = 0u, replay_mask = 0u, error_mask = 0u;
    uint32_t valid_mask = 0u;
    uint32_t authenticated_mask = 0u;

    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane)
        packet_ptrs[lane] = packets->wire[lane];

    switch (receiver->resolved_prefilter_backend) {
        case DP_B240_PREFILTER_SCALAR:
        case DP_B240_PREFILTER_SHA_NI:
            for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
                dp_batch_verify_outcome_t outcome = DP_BVERIFY_BAD_LENGTH;
                verify_single_resolved(receiver, packets->wire[lane],
                                       DP_PACKET_LEN, &outcome,
                                       &sequences[lane]);
                if (outcome == DP_BVERIFY_PREFILTER_VALID)
                    valid_mask |= (uint32_t)1u << lane;
            }
            break;
        case DP_B240_PREFILTER_BATCH16: {
            const uint16_t low = dp_fast_verify_batch16_mask(
                &receiver->prefilter, packet_ptrs, DP_PACKET_LEN, sequences);
            const uint16_t high = dp_fast_verify_batch16_mask(
                &receiver->prefilter, packet_ptrs + 16, DP_PACKET_LEN,
                sequences + 16);
            valid_mask = (uint32_t)low | ((uint32_t)high << 16);
            break;
        }
        case DP_B240_PREFILTER_BATCH32:
            /* The packed32 AVX-512 verifier intentionally assumes one fixed
             * record shape for the entire batch. Preserve per-lane reject
             * semantics for malformed version/suite fields by taking the
             * diagnostic cold path before entering that structural fast path.
             * All-valid batches remain unchanged. */
            for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
                if (packets->wire[lane][16] != DP_VERSION ||
                    packets->wire[lane][17] != DP_ALGO_SUITE) {
                    return receive_packed32_detailed_fallback(
                        receiver, packets, out_payloads);
                }
            }
            valid_mask = dp_fast_verify_packed32_mask(
                &receiver->prefilter, packets->wire[0], DP_PACKET_LEN,
                DP_PACKET_LEN, sequences);
            break;
        case DP_B240_PREFILTER_AUTO:
            return receive_packed32_detailed_fallback(
                receiver, packets, out_payloads);
    }

    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        const uint32_t bit = (uint32_t)1u << lane;
        if ((valid_mask & bit) != 0u &&
            (sequences[lane] == 0u ||
             get_u64_le(packets->wire[lane]) != sequences[lane]))
            valid_mask &= ~bit;
        if ((valid_mask & bit) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    if (valid_mask == 0u) return 0u;

    dp_b240_cipher_pair_t *pair = get_thread_b240_cipher_pair();
    int decrypt_ctx_ready = 0;
    if (!pair) {
        OPENSSL_cleanse(out_payloads,
                        DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return 0u;
    }
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        const uint32_t bit = (uint32_t)1u << lane;
        uint8_t nonce[12];
        uint8_t aad[DP_B240_AAD_LEN];
        if ((valid_mask & bit) == 0u) continue;
        const uint64_t timestamp = get_u64_le(packets->wire[lane] + 8u);
        dp_b240_build_gcm_nonce(receiver->config.nonce_prefix,
                                sequences[lane], nonce);
        build_aad_from_template(receiver->aad_template, sequences[lane],
                                timestamp, aad);
        if (!decrypt_ctx_ready) {
            if (prepare_decrypt_ctx(pair, receiver->config.encryption_key,
                                    nonce) != 0) {
                OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
                continue;
            }
            decrypt_ctx_ready = 1;
        } else if (EVP_DecryptInit_ex(pair->decrypt, NULL, NULL, NULL,
                                      nonce) != 1) {
            pair->decrypt_ready = 0;
            decrypt_ctx_ready = 0;
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
            continue;
        }
        if (decrypt_payload_ctx_ready(pair->decrypt, aad,
                                      packets->wire[lane] + 18u,
                                      out_payloads[lane]) == 0) {
            authenticated_mask |= bit;
        }
    }
    if (authenticated_mask == 0u) {
        OPENSSL_cleanse(out_payloads, DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return 0u;
    }

    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, DP_B240_BATCH_WIDTH,
            (uint64_t)authenticated_mask, &accepted_mask,
            &replay_mask, &error_mask) != 0) {
        accepted_mask = 0u;
        error_mask = authenticated_mask;
    }
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    (void)replay_mask;
    (void)error_mask;
    return (uint32_t)accepted_mask;
}

__attribute__((noinline, cold))
static uint32_t receive_packed32_masked_prefilter(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
    uint64_t sequences[DP_B240_BATCH_WIDTH],
    uint32_t valid_mask) {
    /* A partial packed mask can also indicate a malformed fixed header. Keep
     * the exact Round 17 mixed-header behavior in that case. */
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (packets->wire[lane][16] != DP_VERSION ||
            packets->wire[lane][17] != DP_ALGO_SUITE)
            return receive_packed32_detailed_fallback(
                receiver, packets, out_payloads);
    }
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        const uint32_t bit = (uint32_t)1u << lane;
        if ((valid_mask & bit) != 0u && sequences[lane] == 0u)
            valid_mask &= ~bit;
        if ((valid_mask & bit) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    if (valid_mask == 0u) return 0u;

    const uint16_t low_active = (uint16_t)valid_mask;
    const uint16_t high_active = (uint16_t)(valid_mask >> 16);
    uint16_t low = 0u, high = 0u;
    if (low_active == UINT16_MAX) {
        low = dp_gcm_mb16_decrypt_block240_packed_trusted(
            &receiver->gcm_mb, receiver->config.nonce_prefix,
            receiver->aad_template, packets->wire[0], DP_PACKET_LEN,
            18u, 18u + DP_B240_PAYLOAD_LEN, out_payloads[0],
            DP_B240_PAYLOAD_LEN);
    } else if (low_active != 0u) {
        low = decrypt_packed16_count_partial(
            receiver, 0, low_active, packets, out_payloads, sequences);
    }
    if (high_active == UINT16_MAX) {
        high = dp_gcm_mb16_decrypt_block240_packed_trusted(
            &receiver->gcm_mb, receiver->config.nonce_prefix,
            receiver->aad_template, packets->wire[16], DP_PACKET_LEN,
            18u, 18u + DP_B240_PAYLOAD_LEN, out_payloads[16],
            DP_B240_PAYLOAD_LEN);
    } else if (high_active != 0u) {
        high = decrypt_packed16_count_partial(
            receiver, 16, high_active, packets, out_payloads, sequences);
    }
    const uint32_t authenticated =
        (uint32_t)low | ((uint32_t)high << 16);
    return commit_packed32_masked(
        receiver, sequences, authenticated, out_payloads);
}


/* Round 39 native Batch32 half-pipeline.
 *
 * The previous all-valid order completed both 16-lane prefilter halves before
 * starting either VAES-GCM half.  That forced the already verified low half to
 * wait behind the entire high-half commitment + dual-HMAC chain.  On the
 * native Batch32/VAES path the two halves are independent until the single
 * replay commit, so keep each half cache-local and advance it immediately:
 *
 *   low prefilter -> low GCM -> high prefilter -> high GCM -> replay32
 *
 * Plaintext remains provisional until the final replay commit.  Any partial
 * prefilter result is deliberately sent to the existing detailed cold path;
 * this helper is only the all-valid native fast path.  No replay state is
 * changed before both halves have authenticated.
 */
static uint32_t receive_packed32_native_half_pipeline(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    const dp_b240_packed_batch32_t *next_packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t accepted_mask = 0u, replay_mask = 0u, error_mask = 0u;

    const uint16_t valid_low = dp_fast_verify_packed16_mask(
        &receiver->prefilter, packets->wire[0], DP_PACKET_LEN,
        DP_PACKET_LEN, sequences);
    if (__builtin_expect(valid_low != UINT16_MAX, 0))
        return receive_packed32_detailed_fallback(
            receiver, packets, out_payloads);
    for (size_t lane = 0u; lane < 16u; ++lane) {
        if (__builtin_expect(sequences[lane] == 0u, 0))
            return receive_packed32_detailed_fallback(
                receiver, packets, out_payloads);
    }

    /* Fetch the two high-half cache lines needed first while VAES consumes
     * the low half.  Two lines won the Round 39 native A/B matrix: one line
     * left input latency visible, while three increased cache pressure. */
    for (size_t lane = 16u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        __builtin_prefetch(packets->wire[lane], 0, 1);
        __builtin_prefetch(packets->wire[lane] + 128u, 0, 1);
    }

    const uint16_t authenticated_low =
        dp_gcm_mb16_decrypt_block240_packed_trusted(
            &receiver->gcm_mb, receiver->config.nonce_prefix,
            receiver->aad_template, packets->wire[0], DP_PACKET_LEN,
            18u, 18u + DP_B240_PAYLOAD_LEN, out_payloads[0],
            DP_B240_PAYLOAD_LEN);

    const uint16_t valid_high = dp_fast_verify_packed16_mask(
        &receiver->prefilter, packets->wire[16], DP_PACKET_LEN,
        DP_PACKET_LEN, sequences + 16);
    if (__builtin_expect(valid_high != UINT16_MAX, 0)) {
        /* Low plaintext is authenticated but not replay-committed.  Cleanse it
         * before entering the per-lane cold path so no provisional bytes can
         * survive a fallback or future refactor. */
        OPENSSL_cleanse(out_payloads,
                        DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return receive_packed32_detailed_fallback(
            receiver, packets, out_payloads);
    }
    for (size_t lane = 16u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (__builtin_expect(sequences[lane] == 0u, 0)) {
            OPENSSL_cleanse(out_payloads,
                            DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
            return receive_packed32_detailed_fallback(
                receiver, packets, out_payloads);
        }
    }

    /* Round 40 cross-batch software pipeline. The next batch is immutable
     * look-ahead only: issue the two cache lines needed first by its low16
     * prefilter immediately before current high16 VAES-GCM. The memory fetch
     * can progress while VAES/VPCLMUL consumes the current high half. No byte
     * from next_packets is parsed and no next-batch replay state changes. */
#ifndef DP_ROUND40_NEXT_PREFETCH_LINES
#define DP_ROUND40_NEXT_PREFETCH_LINES 2
#endif
    if (next_packets) {
        for (size_t lane = 0u; lane < 16u; ++lane) {
#if DP_ROUND40_NEXT_PREFETCH_LINES >= 1
            __builtin_prefetch(next_packets->wire[lane], 0, 1);
#endif
#if DP_ROUND40_NEXT_PREFETCH_LINES >= 2
            __builtin_prefetch(next_packets->wire[lane] + 128u, 0, 1);
#endif
#if DP_ROUND40_NEXT_PREFETCH_LINES >= 3
            __builtin_prefetch(next_packets->wire[lane] + 256u, 0, 1);
#endif
        }
    }

    const uint16_t authenticated_high =
        dp_gcm_mb16_decrypt_block240_packed_trusted(
            &receiver->gcm_mb, receiver->config.nonce_prefix,
            receiver->aad_template, packets->wire[16], DP_PACKET_LEN,
            18u, 18u + DP_B240_PAYLOAD_LEN, out_payloads[16],
            DP_B240_PAYLOAD_LEN);

    const uint32_t authenticated_mask =
        (uint32_t)authenticated_low |
        ((uint32_t)authenticated_high << 16);
    if (__builtin_expect(authenticated_mask != UINT32_MAX, 0)) {
        return commit_packed32_masked(
            receiver, sequences, authenticated_mask, out_payloads);
    }

    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, DP_B240_BATCH_WIDTH,
            UINT32_MAX, &accepted_mask, &replay_mask, &error_mask) != 0) {
        OPENSSL_cleanse(out_payloads,
                        DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return 0u;
    }
    if (__builtin_expect(accepted_mask != UINT32_MAX, 0)) {
        for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
            if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
                OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        }
    }
    (void)replay_mask;
    (void)error_mask;
    return (uint32_t)accepted_mask;
}

uint32_t dp_b240_receive_packed32_owned_mask_prefetch_next(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    const dp_b240_packed_batch32_t *next_packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t accepted_mask = 0u, replay_mask = 0u, error_mask = 0u;
    uint16_t authenticated_low, authenticated_high;
    uint32_t valid_mask;

    if (!receiver || !receiver->initialized || !packets || !out_payloads)
        return 0u;

    const dp_b240_prefilter_backend_t prefilter_backend =
        receiver->resolved_prefilter_backend;
    if (b240_ranges_overlap(packets, sizeof(*packets), out_payloads,
                            DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN)) {
        return receive_packed32_detailed_fallback(
            receiver, packets, out_payloads);
    }
    if (receiver->resolved_gcm_backend == DP_B240_GCM_OPENSSL_EVP) {
        return receive_packed32_openssl_owned_mask(
            receiver, packets, out_payloads);
    }
    if (receiver->resolved_gcm_backend != DP_B240_GCM_VAES_MB16 ||
        (prefilter_backend != DP_B240_PREFILTER_BATCH16 &&
         prefilter_backend != DP_B240_PREFILTER_BATCH32)) {
        return receive_packed32_detailed_fallback(
            receiver, packets, out_payloads);
    }

    if (prefilter_backend == DP_B240_PREFILTER_BATCH32) {
        return receive_packed32_native_half_pipeline(
            receiver, packets, next_packets, out_payloads);
    }

    const uint16_t low = dp_fast_verify_packed16_mask(
        &receiver->prefilter, packets->wire[0], DP_PACKET_LEN,
        DP_PACKET_LEN, sequences);
    const uint16_t high = dp_fast_verify_packed16_mask(
        &receiver->prefilter, packets->wire[16], DP_PACKET_LEN,
        DP_PACKET_LEN, sequences + 16);
    valid_mask = (uint32_t)low | ((uint32_t)high << 16);
    if (__builtin_expect(valid_mask != UINT32_MAX, 0))
        return receive_packed32_masked_prefilter(
            receiver, packets, out_payloads, sequences, valid_mask);
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        if (sequences[lane] == 0u)
            return receive_packed32_detailed_fallback(
                receiver, packets, out_payloads);
    }

    authenticated_low = dp_gcm_mb16_decrypt_block240_packed_trusted(
        &receiver->gcm_mb, receiver->config.nonce_prefix,
        receiver->aad_template, packets->wire[0], DP_PACKET_LEN,
        18u, 18u + DP_B240_PAYLOAD_LEN, out_payloads[0],
        DP_B240_PAYLOAD_LEN);
    authenticated_high = dp_gcm_mb16_decrypt_block240_packed_trusted(
        &receiver->gcm_mb, receiver->config.nonce_prefix,
        receiver->aad_template, packets->wire[16], DP_PACKET_LEN,
        18u, 18u + DP_B240_PAYLOAD_LEN, out_payloads[16],
        DP_B240_PAYLOAD_LEN);
    if (__builtin_expect(authenticated_low != UINT16_MAX ||
                         authenticated_high != UINT16_MAX, 0)) {
        const uint32_t authenticated_mask =
            (uint32_t)authenticated_low |
            ((uint32_t)authenticated_high << 16);
        return commit_packed32_masked(
            receiver, sequences, authenticated_mask, out_payloads);
    }

    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, DP_B240_BATCH_WIDTH,
            UINT32_MAX, &accepted_mask, &replay_mask, &error_mask) != 0) {
        OPENSSL_cleanse(out_payloads,
                        DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        return 0u;
    }
    if (accepted_mask != UINT32_MAX) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
            if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
                OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        }
    }
    (void)replay_mask;
    (void)error_mask;
    return (uint32_t)accepted_mask;
}

static uint32_t prefix_mask32(size_t count) {
    return count >= 32u ? UINT32_MAX : ((uint32_t)1u << count) - 1u;
}

size_t dp_b240_receive_packed32_owned_count(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    return (size_t)__builtin_popcount(dp_b240_receive_packed32_owned_mask_prefetch_next(
        receiver, packets, NULL, out_payloads));
}

size_t dp_b240_receive_packed32_owned_count_prefetch_next(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    const dp_b240_packed_batch32_t *next_packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    return (size_t)__builtin_popcount(dp_b240_receive_packed32_owned_mask_prefetch_next(
        receiver, packets, next_packets, out_payloads));
}

uint32_t dp_b240_receive_packed_owned_mask_n(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    size_t packet_count,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    const uint8_t zero_packet[DP_PACKET_LEN] = {0};
    const uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *output_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t scratch[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint64_t sequences[DP_B240_BATCH_WIDTH] = {0};
    uint64_t accepted_mask = 0u, replay_mask = 0u, error_mask = 0u;
    uint32_t valid_mask = 0u;
    uint32_t authenticated_mask = 0u;

    if (!receiver || !receiver->initialized || !packets || !out_payloads ||
        packet_count == 0u || packet_count > DP_B240_BATCH_WIDTH)
        return 0u;
    if (packet_count == DP_B240_BATCH_WIDTH)
        return dp_b240_receive_packed32_owned_mask_prefetch_next(
            receiver, packets, NULL, out_payloads);
    if (b240_ranges_overlap(packets, packet_count * DP_PACKET_LEN,
                            out_payloads,
                            packet_count * DP_B240_PAYLOAD_LEN))
        return 0u;

    /* Low-occupancy latency path. On the measured CPU-standard full
     * receiver, SHA-NI single + EVP is faster per packet than partial
     * Batch4/Batch8 plus masked MB16 GCM. Keep those kernels available for
     * prefilter use, but avoid dummy-lane overhead for exact prefixes <= 8. */
    if (packet_count <= 8u) {
        uint32_t mask = 0u;
        for (size_t lane = 0u; lane < packet_count; ++lane) {
            const dp_b240_receive_result_t result =
                dp_b240_receive_packet_owned(
                    receiver, packets->wire[lane], DP_PACKET_LEN,
                    out_payloads[lane]);
            if (result.status == DP_B240_RECEIVE_ACCEPTED)
                mask |= UINT32_C(1) << lane;
            else
                OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        }
        return mask;
    }

    memset(scratch, 0, sizeof(scratch));
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        packet_ptrs[lane] = lane < packet_count
            ? packets->wire[lane] : zero_packet;
        output_ptrs[lane] = lane < packet_count
            ? out_payloads[lane] : scratch[lane];
    }

    const dp_b240_prefilter_backend_t backend =
        receiver->resolved_prefilter_backend;
    if (backend == DP_B240_PREFILTER_SCALAR ||
        backend == DP_B240_PREFILTER_SHA_NI) {
        for (size_t lane = 0u; lane < packet_count; ++lane) {
            dp_batch_verify_outcome_t outcome = DP_BVERIFY_BAD_LENGTH;
            verify_single_resolved(receiver, packet_ptrs[lane], DP_PACKET_LEN,
                                   &outcome, &sequences[lane]);
            if (outcome == DP_BVERIFY_PREFILTER_VALID)
                valid_mask |= (uint32_t)1u << lane;
        }
    } else if (packet_count <= 16u) {
        valid_mask = (uint32_t)dp_fast_verify_batch16_mask(
            &receiver->prefilter, packet_ptrs, DP_PACKET_LEN, sequences);
    } else {
        valid_mask = dp_fast_verify_batch32_mask(
            &receiver->prefilter, packet_ptrs, DP_PACKET_LEN, sequences);
    }
    valid_mask &= prefix_mask32(packet_count);

    for (size_t lane = 0u; lane < packet_count; ++lane) {
        const uint32_t bit = (uint32_t)1u << lane;
        if ((valid_mask & bit) != 0u &&
            (sequences[lane] == 0u ||
             get_u64_le(packet_ptrs[lane]) != sequences[lane]))
            valid_mask &= ~bit;
        if ((valid_mask & bit) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    if (valid_mask == 0u) return 0u;

    if (receiver->resolved_gcm_backend == DP_B240_GCM_VAES_MB16) {
        const uint16_t low_active = (uint16_t)valid_mask;
        const uint16_t high_active = (uint16_t)(valid_mask >> 16);
        const uint16_t low = low_active
            ? decrypt_batch16_mb(receiver, 0u, low_active, packet_ptrs,
                                 output_ptrs, sequences)
            : 0u;
        const uint16_t high = high_active
            ? decrypt_batch16_mb(receiver, 16u, high_active, packet_ptrs,
                                 output_ptrs, sequences)
            : 0u;
        authenticated_mask = (uint32_t)low | ((uint32_t)high << 16);
    } else {
        for (size_t lane = 0u; lane < packet_count; ++lane) {
            const uint32_t bit = (uint32_t)1u << lane;
            if ((valid_mask & bit) == 0u) continue;
            const uint64_t timestamp = get_u64_le(packet_ptrs[lane] + 8u);
            if (decrypt_payload(&receiver->config, sequences[lane], timestamp,
                                packet_ptrs[lane] + 18u,
                                out_payloads[lane]) == 0)
                authenticated_mask |= bit;
            else
                OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
        }
    }
    authenticated_mask &= prefix_mask32(packet_count);
    if (authenticated_mask == 0u) {
        OPENSSL_cleanse(out_payloads, packet_count * DP_B240_PAYLOAD_LEN);
        return 0u;
    }

    if (dp_replay_window_commit_batch_owned(
            &receiver->replay_window, sequences, packet_count,
            (uint64_t)authenticated_mask, &accepted_mask,
            &replay_mask, &error_mask) != 0) {
        accepted_mask = 0u;
        error_mask = authenticated_mask;
    }
    for (size_t lane = 0u; lane < packet_count; ++lane) {
        if ((accepted_mask & (UINT64_C(1) << lane)) == 0u)
            OPENSSL_cleanse(out_payloads[lane], DP_B240_PAYLOAD_LEN);
    }
    (void)replay_mask;
    (void)error_mask;
    return (uint32_t)accepted_mask;
}

size_t dp_b240_receive_packed_owned_count_n(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    size_t packet_count,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]) {
    if (packet_count == DP_B240_BATCH_WIDTH)
        return dp_b240_receive_packed32_owned_count(receiver, packets, out_payloads);
    const uint32_t mask = dp_b240_receive_packed_owned_mask_n(
        receiver, packets, packet_count, out_payloads);
    return (size_t)__builtin_popcount(mask);
}

size_t dp_b240_receive_batch64_owned(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_SUPERBATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_SUPERBATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_SUPERBATCH_WIDTH]) {
    uint64_t nonces[DP_B240_SUPERBATCH_WIDTH];
    const uint8_t *verified[DP_B240_SUPERBATCH_WIDTH];
    const uint8_t zero_packet[DP_PACKET_LEN] = {0};
    uint32_t valid[2] = {0, 0};
    uint16_t active[4] = {0, 0, 0, 0};
    uint16_t authenticated[4] = {0, 0, 0, 0};
    size_t accepted = 0;

    if (!results) return 0;
    for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i)
        results[i] = make_result(DP_B240_RECEIVE_INTERNAL_ERROR,
                                 DP_VERIFY_INTERNAL_ERROR,
                                 "Invalid batch arguments");
    if (!receiver || !receiver->initialized || !packets || !out_payloads)
        return 0;

    /* EVP and non-batch32 prefilters keep the fully tested batch32 behavior. */
    if (dp_b240_receiver_get_gcm_backend(receiver) != DP_B240_GCM_VAES_MB16 ||
        receiver->resolved_prefilter_backend !=
            DP_B240_PREFILTER_BATCH32) {
        accepted = dp_b240_receive_batch32_owned(
            receiver, packets, out_payloads, results);
        accepted += dp_b240_receive_batch32_owned(
            receiver, packets + DP_B240_BATCH_WIDTH,
            out_payloads + DP_B240_BATCH_WIDTH,
            results + DP_B240_BATCH_WIDTH);
        return accepted;
    }

    for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i)
        verified[i] = packets[i] ? packets[i] : zero_packet;

    /* Prefilter both batch32 halves first, then run all four MB16 decrypt
     * groups, and only after that commit replay state. This is the receive-side
     * counterpart to the true phase-pipelined batch64 builder. */
    valid[0] = dp_fast_verify_batch32_mask(
        &receiver->prefilter, verified, DP_PACKET_LEN, nonces);
    valid[1] = dp_fast_verify_batch32_mask(
        &receiver->prefilter, verified + DP_B240_BATCH_WIDTH,
        DP_PACKET_LEN, nonces + DP_B240_BATCH_WIDTH);

    for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i) {
        const uint32_t bit32 = (uint32_t)1u << (i % 32u);
        if (!packets[i] || !out_payloads[i]) {
            results[i] = make_result(DP_B240_RECEIVE_BAD_LENGTH,
                                     DP_VERIFY_BAD_LENGTH,
                                     "Null packet or output lane");
            continue;
        }
        if ((valid[i / 32u] & bit32) == 0u) {
            dp_batch_verify_outcome_t detail = DP_BVERIFY_BAD_LENGTH;
            uint64_t ignored = 0;
            verify_single_resolved(receiver, packets[i],
                                   DP_PACKET_LEN, &detail, &ignored);
            results[i] = make_result(DP_B240_RECEIVE_PREFILTER_REJECTED,
                                     map_batch_outcome(detail),
                                     "Packet commitment prefilter rejected");
            continue;
        }
        if (nonces[i] == 0 || get_u64_le(packets[i]) != nonces[i]) {
            results[i] = make_result(DP_B240_RECEIVE_GCM_FAILED,
                                     DP_VERIFY_PREFILTER_VALID,
                                     "Reserved or inconsistent sequence");
            continue;
        }
        active[i / 16u] |= (uint16_t)(1u << (i % 16u));
    }

    for (size_t quarter = 0; quarter < 4; ++quarter) {
        if (active[quarter])
            authenticated[quarter] = decrypt_batch16_mb(
                receiver, quarter * 16u, active[quarter], packets,
                out_payloads, nonces);
    }

    {
        uint64_t authenticated_mask = 0;
        for (size_t quarter = 0; quarter < 4; ++quarter)
            authenticated_mask |= (uint64_t)authenticated[quarter] << (quarter * 16u);
        for (size_t i = 0; i < DP_B240_SUPERBATCH_WIDTH; ++i) {
            const uint16_t bit = (uint16_t)(1u << (i % 16u));
            const size_t quarter = i / 16u;
            if ((active[quarter] & bit) != 0u &&
                (authenticated[quarter] & bit) == 0u) {
                results[i] = make_result(DP_B240_RECEIVE_GCM_FAILED,
                                         DP_VERIFY_PREFILTER_VALID,
                                         "AES-GCM authentication failed");
            }
        }
        accepted = commit_authenticated_batch_owned(
            receiver, nonces, DP_B240_SUPERBATCH_WIDTH, authenticated_mask,
            out_payloads, results);
    }
    return accepted;
}


static int self_test_receiver_init(
    dp_b240_receiver_t *receiver,
    const dp_b240_session_config_t *config,
    dp_b240_prefilter_backend_t prefilter_backend,
    dp_b240_gcm_backend_t gcm_backend) {
    if (dp_b240_receiver_init(receiver, config) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(receiver, prefilter_backend) != 0 ||
        dp_b240_receiver_set_gcm_backend(receiver, gcm_backend) != 0) {
        dp_b240_receiver_free(receiver);
        return -1;
    }
    return 0;
}

int dp_b240_run_backend_self_test(
    const dp_b240_session_config_t *config,
    dp_b240_prefilter_backend_t prefilter_backend,
    dp_b240_gcm_backend_t gcm_backend,
    dp_b240_backend_self_test_result_t *out_result) {
    if (!config || !out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));
    out_result->requested_prefilter_backend = prefilter_backend;
    out_result->requested_gcm_backend = gcm_backend;

    dp_b240_builder_t builder;
    dp_b240_receiver_t scalar_receiver, accelerated_receiver;
    dp_b240_receiver_t hmac_a_receiver, hmac_b_receiver, gcm_receiver;
    memset(&builder, 0, sizeof(builder));
    memset(&scalar_receiver, 0, sizeof(scalar_receiver));
    memset(&accelerated_receiver, 0, sizeof(accelerated_receiver));
    memset(&hmac_a_receiver, 0, sizeof(hmac_a_receiver));
    memset(&hmac_b_receiver, 0, sizeof(hmac_b_receiver));
    memset(&gcm_receiver, 0, sizeof(gcm_receiver));

    dp_b240_packed_batch32_t batch, tampered;
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t scalar_out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t accelerated_out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t reject_out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    int rc = -1;

    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = UINT64_C(0x70000000) + lane + 1u;
        timestamps[lane] = UINT64_C(0x1700000000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payloads[lane][i] = (uint8_t)(lane * 19u + i * 7u + 3u);
        payload_ptrs[lane] = payloads[lane];
        packet_ptrs[lane] = batch.wire[lane];
    }

    if (dp_b240_builder_init(&builder, config) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, gcm_backend) != 0 ||
        dp_b240_builder_build_batch32(&builder, sequences, timestamps,
                                      payload_ptrs, packet_ptrs) != 0 ||
        self_test_receiver_init(&scalar_receiver, config,
                                DP_B240_PREFILTER_SCALAR,
                                DP_B240_GCM_OPENSSL_EVP) != 0 ||
        self_test_receiver_init(&accelerated_receiver, config,
                                prefilter_backend, gcm_backend) != 0)
        goto cleanup;

    out_result->dispatch = accelerated_receiver.dispatch;
    out_result->resolved_prefilter_backend =
        accelerated_receiver.resolved_prefilter_backend;
    out_result->resolved_gcm_backend =
        accelerated_receiver.resolved_gcm_backend;

    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        dp_b240_receive_result_t result = dp_b240_receive_packet_owned(
            &scalar_receiver, batch.wire[lane], DP_PACKET_LEN,
            scalar_out[lane]);
        if (result.status == DP_B240_RECEIVE_ACCEPTED)
            ++out_result->scalar_accepted;
    }
    out_result->accelerated_accepted =
        dp_b240_receive_packed32_owned_count(&accelerated_receiver, &batch,
                                             accelerated_out);
    out_result->payload_parity_ok =
        out_result->scalar_accepted == DP_B240_BATCH_WIDTH &&
        out_result->accelerated_accepted == DP_B240_BATCH_WIDTH &&
        memcmp(scalar_out, accelerated_out, sizeof(scalar_out)) == 0 &&
        memcmp(payloads, accelerated_out, sizeof(payloads)) == 0;

    memset(reject_out, 0, sizeof(reject_out));
    out_result->replay_reject_ok =
        dp_b240_receive_packed32_owned_count(&accelerated_receiver, &batch,
                                             reject_out) == 0u;

    memcpy(&tampered, &batch, sizeof(tampered));
    tampered.wire[0][DP_B240_SIG_A_OFFSET] ^= 1u;
    if (self_test_receiver_init(&hmac_a_receiver, config,
                                prefilter_backend, gcm_backend) != 0)
        goto cleanup;
    out_result->hmac_a_reject_ok =
        dp_b240_receive_packed32_owned_count(&hmac_a_receiver, &tampered,
                                             reject_out) ==
        DP_B240_BATCH_WIDTH - 1u;

    memcpy(&tampered, &batch, sizeof(tampered));
    tampered.wire[0][DP_B240_SIG_B_OFFSET] ^= 1u;
    if (self_test_receiver_init(&hmac_b_receiver, config,
                                prefilter_backend, gcm_backend) != 0)
        goto cleanup;
    out_result->hmac_b_reject_ok =
        dp_b240_receive_packed32_owned_count(&hmac_b_receiver, &tampered,
                                             reject_out) ==
        DP_B240_BATCH_WIDTH - 1u;

    memcpy(&tampered, &batch, sizeof(tampered));
    tampered.wire[0][18u + DP_B240_PAYLOAD_LEN] ^= 1u;
    if (self_test_receiver_init(&gcm_receiver, config,
                                prefilter_backend, gcm_backend) != 0)
        goto cleanup;
    out_result->gcm_reject_ok =
        dp_b240_receive_packed32_owned_count(&gcm_receiver, &tampered,
                                             reject_out) ==
        DP_B240_BATCH_WIDTH - 1u;

    if (!out_result->payload_parity_ok || !out_result->hmac_a_reject_ok ||
        !out_result->hmac_b_reject_ok || !out_result->gcm_reject_ok ||
        !out_result->replay_reject_ok)
        goto cleanup;
    rc = 0;

cleanup:
    dp_b240_receiver_free(&gcm_receiver);
    dp_b240_receiver_free(&hmac_b_receiver);
    dp_b240_receiver_free(&hmac_a_receiver);
    dp_b240_receiver_free(&accelerated_receiver);
    dp_b240_receiver_free(&scalar_receiver);
    dp_b240_builder_free(&builder);
    OPENSSL_cleanse(&tampered, sizeof(tampered));
    OPENSSL_cleanse(scalar_out, sizeof(scalar_out));
    OPENSSL_cleanse(accelerated_out, sizeof(accelerated_out));
    OPENSSL_cleanse(reject_out, sizeof(reject_out));
    return rc;
}
