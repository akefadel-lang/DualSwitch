#include "dp_gcm_mb.h"

#include <assert.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = UINT64_C(0x6a09e667f3bcc909);
static uint64_t rng64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}
static void random_bytes(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)rng64();
}

static int ref_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, total = 0, ok = 0;
    if (!ctx) return 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) goto out;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto out;
    if (aad_len && EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto out;
    len = 0;
    if (pt_len && EVP_EncryptUpdate(ctx, ct, &len, pt, (int)pt_len) != 1) goto out;
    total = len;
    if (EVP_EncryptFinal_ex(ctx, ct + total, &len) != 1) goto out;
    total += len;
    if ((size_t)total != pt_len) goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) goto out;
    ok = 1;
out:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}


static void run_nist_aes256_gcm_kat(void) {
    static const uint8_t expected_ciphertext[16] = {
        0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,
        0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18};
    static const uint8_t expected_tag[16] = {
        0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,
        0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    uint8_t key[32] = {0};
    uint8_t nonce[16][12] = {{0}};
    uint8_t aad_dummy[16][1] = {{0}};
    uint8_t plaintext[16][16] = {{0}};
    uint8_t ciphertext[16][16] = {{0}};
    uint8_t recovered[16][16] = {{0}};
    uint8_t tags[16][16] = {{0}};
    const uint8_t *nonce_p[16], *aad_p[16], *plain_p[16], *cipher_p[16], *tag_p[16];
    uint8_t *cipher_out[16], *plain_out[16], *tag_out[16];
    dp_gcm_mb_key_t mb;

    assert(dp_gcm_mb_key_init(&mb, key) == 0);
    for (unsigned lane = 0; lane < 16; ++lane) {
        nonce_p[lane] = nonce[lane];
        aad_p[lane] = aad_dummy[lane];
        plain_p[lane] = plaintext[lane];
        cipher_p[lane] = ciphertext[lane];
        tag_p[lane] = tags[lane];
        cipher_out[lane] = ciphertext[lane];
        plain_out[lane] = recovered[lane];
        tag_out[lane] = tags[lane];
    }
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 0u, plain_p, 16u,
                               cipher_out, tag_out) == 1u);
    assert(memcmp(ciphertext[0], expected_ciphertext, sizeof(expected_ciphertext)) == 0);
    assert(memcmp(tags[0], expected_tag, sizeof(expected_tag)) == 0);
    assert(dp_gcm_mb16_decrypt(&mb, 1u, nonce_p, aad_p, 0u, cipher_p, 16u,
                               tag_p, plain_out) == 1u);
    assert(memcmp(recovered[0], plaintext[0], sizeof(plaintext[0])) == 0);
    dp_gcm_mb_key_clear(&mb);
}

static void run_case(size_t aad_len, size_t text_len, uint16_t mask) {
    uint8_t key[32];
    uint8_t nonces[16][12], aads[16][64], pts[16][256];
    uint8_t ct[16][256], tags[16][16], ref_ct[16][256], ref_tags[16][16];
    uint8_t recovered[16][256];
    const uint8_t *nonce_ptrs[16], *aad_ptrs[16], *pt_ptrs[16], *ct_ptrs[16], *tag_ptrs[16];
    uint8_t *ct_out[16], *tag_out[16], *pt_out[16];
    dp_gcm_mb_key_t mb;

    random_bytes(key, sizeof(key));
    assert(dp_gcm_mb_key_init(&mb, key) == 0);
    memset(ct, 0xa5, sizeof(ct));
    memset(tags, 0xa5, sizeof(tags));
    memset(recovered, 0xa5, sizeof(recovered));
    for (unsigned i = 0; i < 16; ++i) {
        random_bytes(nonces[i], 12);
        random_bytes(aads[i], sizeof(aads[i]));
        random_bytes(pts[i], sizeof(pts[i]));
        nonce_ptrs[i] = nonces[i];
        aad_ptrs[i] = aads[i];
        pt_ptrs[i] = pts[i];
        ct_out[i] = ct[i];
        tag_out[i] = tags[i];
        pt_out[i] = recovered[i];
        if (mask & (uint16_t)(1u << i)) {
            if (!ref_encrypt(key, nonces[i], aads[i], aad_len, pts[i], text_len,
                             ref_ct[i], ref_tags[i])) {
                fprintf(stderr, "OpenSSL ref failed aad=%zu text=%zu lane=%u\n", aad_len, text_len, i);
                abort();
            }
        }
    }
    assert(dp_gcm_mb16_encrypt(&mb, mask, nonce_ptrs, aad_ptrs, aad_len,
                               pt_ptrs, text_len, ct_out, tag_out) == mask);
    for (unsigned i = 0; i < 16; ++i) {
        if (!(mask & (uint16_t)(1u << i))) continue;
        assert(memcmp(ct[i], ref_ct[i], text_len) == 0);
        if (memcmp(tags[i], ref_tags[i], 16) != 0) {
            fprintf(stderr, "tag mismatch aad=%zu text=%zu mask=%04x lane=%u\n", aad_len, text_len, mask, i);
            for (unsigned z=0; z<16; ++z) fprintf(stderr, "%02x", tags[i][z]);
            fputc('\n', stderr);
            for (unsigned z=0; z<16; ++z) fprintf(stderr, "%02x", ref_tags[i][z]);
            fputc('\n', stderr);
            abort();
        }
        ct_ptrs[i] = ct[i];
        tag_ptrs[i] = tags[i];
    }
    for (unsigned i = 0; i < 16; ++i) {
        if (!(mask & (uint16_t)(1u << i))) {
            ct_ptrs[i] = ct[i];
            tag_ptrs[i] = tags[i];
        }
    }
    assert(dp_gcm_mb16_decrypt(&mb, mask, nonce_ptrs, aad_ptrs, aad_len,
                               ct_ptrs, text_len, tag_ptrs, pt_out) == mask);
    for (unsigned i = 0; i < 16; ++i) {
        if (mask & (uint16_t)(1u << i))
            assert(memcmp(recovered[i], pts[i], text_len) == 0);
    }

    if (mask) {
        unsigned lane = 0;
        while (!(mask & (uint16_t)(1u << lane))) ++lane;
        tags[lane][7] ^= 0x40;
        memset(recovered[lane], 0xa5, text_len);
        uint16_t expected = (uint16_t)(mask & ~(uint16_t)(1u << lane));
        assert(dp_gcm_mb16_decrypt(&mb, mask, nonce_ptrs, aad_ptrs, aad_len,
                                   ct_ptrs, text_len, tag_ptrs, pt_out) == expected);
        for (size_t i = 0; i < text_len; ++i) assert(recovered[lane][i] == 0);
        tags[lane][7] ^= 0x40;
    }
    dp_gcm_mb_key_clear(&mb);
    OPENSSL_cleanse(key, sizeof(key));
}



static void run_block240_fastpath_fuzz(void) {
    for (unsigned iteration = 0; iteration < 200; ++iteration) {
        uint8_t key[32];
        uint8_t nonces[16][12], aads[16][56], pts[16][240];
        uint8_t ct[16][240], tags[16][16], ref_ct[16][240], ref_tags[16][16];
        uint8_t recovered[16][240];
        const uint8_t *nonce_ptrs[16], *aad_ptrs[16], *pt_ptrs[16];
        const uint8_t *ct_ptrs[16], *tag_ptrs[16];
        uint8_t *ct_out[16], *tag_out[16], *pt_out[16];
        dp_gcm_mb_key_t mb;
        uint16_t expected_mask = UINT16_MAX;

        random_bytes(key, sizeof(key));
        assert(dp_gcm_mb_key_init(&mb, key) == 0);
        assert(dp_gcm_mb_key_set_block240_schedule(
                   &mb, DP_GCM_BLOCK240_PAIRWISE8) == 0);
        for (unsigned lane = 0; lane < 16; ++lane) {
            random_bytes(nonces[lane], sizeof(nonces[lane]));
            random_bytes(aads[lane], sizeof(aads[lane]));
            random_bytes(pts[lane], sizeof(pts[lane]));
            assert(ref_encrypt(key, nonces[lane], aads[lane], sizeof(aads[lane]),
                               pts[lane], sizeof(pts[lane]), ref_ct[lane],
                               ref_tags[lane]));
            nonce_ptrs[lane] = nonces[lane];
            aad_ptrs[lane] = aads[lane];
            pt_ptrs[lane] = pts[lane];
            ct_out[lane] = ct[lane];
            tag_out[lane] = tags[lane];
            ct_ptrs[lane] = ct[lane];
            tag_ptrs[lane] = tags[lane];
            pt_out[lane] = recovered[lane];
        }
        assert(dp_gcm_mb16_encrypt_block240(&mb, UINT16_MAX, nonce_ptrs,
                                             aad_ptrs, pt_ptrs, ct_out,
                                             tag_out) == UINT16_MAX);
        for (unsigned lane = 0; lane < 16; ++lane) {
            assert(memcmp(ct[lane], ref_ct[lane], sizeof(ct[lane])) == 0);
            assert(memcmp(tags[lane], ref_tags[lane], sizeof(tags[lane])) == 0);
        }
        memset(recovered, 0xa5, sizeof(recovered));
        assert(dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_ptrs,
                                             aad_ptrs, ct_ptrs, tag_ptrs,
                                             pt_out) == UINT16_MAX);
        for (unsigned lane = 0; lane < 16; ++lane)
            assert(memcmp(recovered[lane], pts[lane], sizeof(pts[lane])) == 0);

        /* Tamper a deterministic non-empty subset and require exact lane
         * isolation plus zeroized output only for failed tags. */
        for (unsigned lane = 0; lane < 16; ++lane) {
            if (((rng64() >> (lane & 7u)) & 1u) != 0) {
                tags[lane][(iteration + lane) & 15u] ^=
                    (uint8_t)(1u << ((iteration + lane) & 7u));
                expected_mask &= (uint16_t)~(UINT16_C(1) << lane);
            }
        }
        if (expected_mask == UINT16_MAX) {
            tags[iteration & 15u][iteration & 15u] ^= 1u;
            expected_mask &= (uint16_t)~(UINT16_C(1) << (iteration & 15u));
        }
        memset(recovered, 0xa5, sizeof(recovered));
        assert(dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_ptrs,
                                             aad_ptrs, ct_ptrs, tag_ptrs,
                                             pt_out) == expected_mask);
        for (unsigned lane = 0; lane < 16; ++lane) {
            if (expected_mask & (uint16_t)(UINT16_C(1) << lane))
                assert(memcmp(recovered[lane], pts[lane], sizeof(pts[lane])) == 0);
            else
                for (size_t i = 0; i < sizeof(recovered[lane]); ++i)
                    assert(recovered[lane][i] == 0);
        }
        dp_gcm_mb_key_clear(&mb);
        OPENSSL_cleanse(key, sizeof(key));
    }
}


static void run_block240_tamper_matrix(void) {
    uint8_t key[32], nonce[16][12], aad[16][64], plain[16][256];
    uint8_t cipher[16][256], tags[16][16], trial_tags[16][16];
    uint8_t recovered[16][256];
    const uint8_t *nonce_p[16], *aad_p[16], *plain_p[16], *cipher_p[16], *tag_p[16];
    uint8_t *cipher_out[16], *tag_out[16], *plain_out[16];
    dp_gcm_mb_key_t mb;
    random_bytes(key, sizeof(key));
    assert(dp_gcm_mb_key_init(&mb, key) == 0);
    assert(dp_gcm_mb_key_set_block240_schedule(
               &mb, DP_GCM_BLOCK240_PAIRWISE8) == 0);
    for (unsigned i = 0; i < 16; ++i) {
        random_bytes(nonce[i], sizeof(nonce[i]));
        random_bytes(aad[i], sizeof(aad[i]));
        random_bytes(plain[i], sizeof(plain[i]));
        nonce_p[i] = nonce[i]; aad_p[i] = aad[i]; plain_p[i] = plain[i];
        cipher_p[i] = cipher[i]; cipher_out[i] = cipher[i];
        tag_out[i] = tags[i]; plain_out[i] = recovered[i];
    }
    assert(dp_gcm_mb16_encrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p,
                                         plain_p, cipher_out, tag_out) == UINT16_MAX);
    for (unsigned bit = 0; bit < 128; ++bit) {
        memcpy(trial_tags, tags, sizeof(tags));
        trial_tags[5][bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        for (unsigned i = 0; i < 16; ++i) tag_p[i] = trial_tags[i];
        memset(recovered, 0xa5, sizeof(recovered));
        assert(dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p,
                                             cipher_p, tag_p, plain_out) ==
               (uint16_t)(UINT16_MAX & ~(uint16_t)(1u << 5)));
        for (size_t i = 0; i < 240; ++i) assert(recovered[5][i] == 0);
    }
    for (unsigned i = 0; i < 16; ++i) tag_p[i] = tags[i];

    cipher[7][91] ^= 0x04u;
    assert((dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p,
                                          cipher_p, tag_p, plain_out) & (1u << 7)) == 0);
    cipher[7][91] ^= 0x04u;
    aad[8][13] ^= 0x20u;
    assert((dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p,
                                          cipher_p, tag_p, plain_out) & (1u << 8)) == 0);
    aad[8][13] ^= 0x20u;
    nonce[9][3] ^= 0x80u;
    assert((dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p,
                                          cipher_p, tag_p, plain_out) & (1u << 9)) == 0);
    nonce[9][3] ^= 0x80u;
    assert(dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p,
                                         cipher_p, tag_p, plain_out) == UINT16_MAX);
    for (unsigned i = 0; i < 16; ++i)
        assert(memcmp(recovered[i], plain[i], 240) == 0);
    dp_gcm_mb_key_clear(&mb);
    OPENSSL_cleanse(key, sizeof(key));
}

static void run_invalid_input_tests(void) {
    uint8_t key[32] = {0};
    uint8_t nonce[16][12] = {{0}}, aad[16][64] = {{0}};
    uint8_t buf[16][256] = {{0}}, out[16][256] = {{0}}, tag[16][16] = {{0}};
    const uint8_t *nonce_p[16], *aad_p[16], *in_p[16], *tag_p[16];
    uint8_t *out_p[16], *tag_out[16];
    dp_gcm_mb_key_t mb;
    assert(dp_gcm_mb_key_init(&mb, key) == 0);
    for (unsigned i = 0; i < 16; ++i) {
        nonce_p[i] = nonce[i]; aad_p[i] = aad[i]; in_p[i] = buf[i];
        out_p[i] = out[i]; tag_out[i] = tag[i]; tag_p[i] = tag[i];
    }
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 56u,
                               in_p, 240u, out_p, tag_out) == 1u);
    /* Exact and partial overlap must fail closed. */
    out_p[0] = buf[0];
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 56u,
                               in_p, 240u, out_p, tag_out) == 0u);
    out_p[0] = buf[0] + 1;
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 56u,
                               in_p, 239u, out_p, tag_out) == 0u);
    out_p[0] = out[0];
    in_p[0] = NULL;
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 56u,
                               in_p, 240u, out_p, tag_out) == 0u);
    in_p[0] = buf[0];
    tag_p[0] = NULL;
    assert(dp_gcm_mb16_decrypt(&mb, 1u, nonce_p, aad_p, 56u,
                               in_p, 240u, tag_p, out_p) == 0u);
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 65u,
                               in_p, 240u, out_p, tag_out) == 0u);
    assert(dp_gcm_mb16_encrypt(&mb, 1u, nonce_p, aad_p, 56u,
                               in_p, 257u, out_p, tag_out) == 0u);
    dp_gcm_mb_key_clear(&mb);
}

int main(void) {
    if (!dp_gcm_mb16_available()) {
        puts("SKIP: resolved VAES/VPCLMUL MB16 backend unavailable");
        return 0;
    }
    run_nist_aes256_gcm_kat();
    run_invalid_input_tests();
    run_block240_tamper_matrix();
    run_block240_fastpath_fuzz();
    const size_t aad_lengths[] = {0,1,15,16,17,55,56,64};
    const size_t text_lengths[] = {0,1,15,16,17,239,240,241,256};
    const uint16_t masks[] = {0x0001u,0x000fu,0x5555u,0xaaaau,0x7fffu,0xffffu};
    for (size_t a = 0; a < sizeof(aad_lengths)/sizeof(aad_lengths[0]); ++a)
        for (size_t t = 0; t < sizeof(text_lengths)/sizeof(text_lengths[0]); ++t)
            for (size_t m = 0; m < sizeof(masks)/sizeof(masks[0]); ++m)
                run_case(aad_lengths[a], text_lengths[t], masks[m]);
    for (unsigned i = 0; i < 200; ++i)
        run_case((size_t)(rng64() % 65u), (size_t)(rng64() % 257u),
                 (uint16_t)(rng64() | 1u));
    puts("PASS: VAES/VPCLMULQDQ AES-256-GCM MB16 matches OpenSSL");
    return 0;
}
