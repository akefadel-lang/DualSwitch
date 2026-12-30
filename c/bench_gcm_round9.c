#define _GNU_SOURCE
#include "dp_gcm_mb.h"

#include <openssl/evp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define AAD_LEN 56u
#define TEXT_LEN 240u


static int pin_first_allowed_cpu(void) {
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &allowed)) continue;
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(cpu, &one);
        return sched_setaffinity(0, sizeof(one), &one) == 0;
    }
    return 0;
}

static void store_be64(uint8_t out[8], uint64_t value) {
    for (unsigned i = 0; i < 8; ++i)
        out[7u - i] = (uint8_t)(value >> (i * 8u));
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int evp_encrypt(EVP_CIPHER_CTX *ctx,
                       const uint8_t nonce[12], const uint8_t aad[AAD_LEN],
                       const uint8_t in[TEXT_LEN], uint8_t out[TEXT_LEN],
                       uint8_t tag[16]) {
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, nonce) != 1) return -1;
    if (EVP_EncryptUpdate(ctx, NULL, &len, aad, AAD_LEN) != 1) return -1;
    if (EVP_EncryptUpdate(ctx, out, &len, in, TEXT_LEN) != 1) return -1;
    total = len;
    if (EVP_EncryptFinal_ex(ctx, out + total, &len) != 1) return -1;
    total += len;
    if (total != TEXT_LEN) return -1;
    return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1 ? 0 : -1;
}

static int evp_decrypt(EVP_CIPHER_CTX *ctx,
                       const uint8_t nonce[12], const uint8_t aad[AAD_LEN],
                       const uint8_t in[TEXT_LEN], const uint8_t tag[16],
                       uint8_t out[TEXT_LEN]) {
    int len = 0, total = 0;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, nonce) != 1) return -1;
    if (EVP_DecryptUpdate(ctx, NULL, &len, aad, AAD_LEN) != 1) return -1;
    if (EVP_DecryptUpdate(ctx, out, &len, in, TEXT_LEN) != 1) return -1;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) != 1) return -1;
    if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1) return -1;
    return total + len == TEXT_LEN ? 0 : -1;
}

int main(int argc, char **argv) {
    const size_t batches = argc > 1 ? (size_t)strtoull(argv[1], NULL, 10) : 200000u;
    const int pairwise = argc > 2 && strcmp(argv[2], "pairwise") == 0;
    uint8_t key[32];
    uint8_t nonce[16][12], aad[16][AAD_LEN], plain[16][TEXT_LEN];
    uint8_t cipher[16][TEXT_LEN], output[16][TEXT_LEN], tags[16][16];
    const uint8_t *nonce_p[16], *aad_p[16], *plain_p[16], *cipher_p[16], *tag_p[16];
    uint8_t *cipher_out[16], *plain_out[16], *tag_out[16];
    dp_gcm_mb_key_t mb;
    EVP_CIPHER_CTX *enc = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *dec = EVP_CIPHER_CTX_new();
    volatile uint64_t checksum = 0;
    double t0, elapsed;

    if (!enc || !dec || batches == 0) return 2;
    const int affinity_ok = pin_first_allowed_cpu();
    printf("benchmark=round9_gcm affinity=%s batches=%zu\n",
           affinity_ok ? "PASS" : "FAIL", batches);
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (uint8_t)(i * 7u + 3u);
    for (size_t lane = 0; lane < 16; ++lane) {
        for (size_t i = 0; i < 12; ++i) nonce[lane][i] = (uint8_t)(lane * 13u + i);
        for (size_t i = 0; i < AAD_LEN; ++i) aad[lane][i] = (uint8_t)(lane + i * 5u);
        for (size_t i = 0; i < TEXT_LEN; ++i) plain[lane][i] = (uint8_t)(lane * 11u + i * 17u);
        nonce_p[lane] = nonce[lane]; aad_p[lane] = aad[lane]; plain_p[lane] = plain[lane];
        cipher_p[lane] = cipher[lane]; tag_p[lane] = tags[lane];
        cipher_out[lane] = cipher[lane]; plain_out[lane] = output[lane]; tag_out[lane] = tags[lane];
    }
    if (dp_gcm_mb_key_init(&mb, key) != 0) {
        fprintf(stderr, "MB16 unavailable\n"); return 3;
    }
    if (dp_gcm_mb_key_set_block240_schedule(
            &mb, pairwise ? DP_GCM_BLOCK240_PAIRWISE8
                          : DP_GCM_BLOCK240_SERIAL4) != 0)
        return 3;
    printf("block240_schedule=%s\n", pairwise ? "pairwise8" : "serial4");
    if (EVP_EncryptInit_ex(enc, EVP_aes_256_gcm(), NULL, key, nonce[0]) != 1 ||
        EVP_DecryptInit_ex(dec, EVP_aes_256_gcm(), NULL, key, nonce[0]) != 1)
        return 3;
    if (dp_gcm_mb16_encrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p, plain_p,
                                     cipher_out, tag_out) != UINT16_MAX) return 4;

    t0 = now_sec();
    for (size_t n = 0; n < batches; ++n) {
        for (size_t lane = 0; lane < 16; ++lane) {
            store_be64(nonce[lane] + 4, ((uint64_t)n << 4) | lane);
            if (evp_encrypt(enc, nonce[lane], aad[lane], plain[lane],
                            cipher[lane], tags[lane]) != 0) return 5;
        }
        checksum += cipher[n & 15u][n % TEXT_LEN];
    }
    elapsed = now_sec() - t0;
    printf("op=encrypt backend=evp batches=%zu seconds=%.6f mpps=%.3f payload_gbps=%.3f\n",
           batches, elapsed, batches * 16.0 / elapsed / 1e6,
           batches * 16.0 * TEXT_LEN * 8.0 / elapsed / 1e9);

    t0 = now_sec();
    for (size_t n = 0; n < batches; ++n) {
        for (size_t lane = 0; lane < 16; ++lane)
            store_be64(nonce[lane] + 4, ((uint64_t)n << 4) | lane);
        if (dp_gcm_mb16_encrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p, plain_p,
                                     cipher_out, tag_out) != UINT16_MAX) return 6;
        checksum += cipher[n & 15u][n % TEXT_LEN];
    }
    elapsed = now_sec() - t0;
    printf("op=encrypt backend=mb16 batches=%zu seconds=%.6f mpps=%.3f payload_gbps=%.3f\n",
           batches, elapsed, batches * 16.0 / elapsed / 1e6,
           batches * 16.0 * TEXT_LEN * 8.0 / elapsed / 1e9);

    /* Refresh one coherent ciphertext/tag set for decrypt loops. */
    for (size_t lane = 0; lane < 16; ++lane) {
        nonce[lane][11] = (uint8_t)lane;
        if (evp_encrypt(enc, nonce[lane], aad[lane], plain[lane],
                        cipher[lane], tags[lane]) != 0) return 7;
    }
    t0 = now_sec();
    for (size_t n = 0; n < batches; ++n) {
        for (size_t lane = 0; lane < 16; ++lane) {
            if (evp_decrypt(dec, nonce[lane], aad[lane], cipher[lane], tags[lane],
                            output[lane]) != 0) return 8;
        }
        checksum += output[n & 15u][n % TEXT_LEN];
    }
    elapsed = now_sec() - t0;
    printf("op=decrypt backend=evp batches=%zu seconds=%.6f mpps=%.3f payload_gbps=%.3f\n",
           batches, elapsed, batches * 16.0 / elapsed / 1e6,
           batches * 16.0 * TEXT_LEN * 8.0 / elapsed / 1e9);

    t0 = now_sec();
    for (size_t n = 0; n < batches; ++n) {
        if (dp_gcm_mb16_decrypt_block240(&mb, UINT16_MAX, nonce_p, aad_p, cipher_p,
                                     tag_p, plain_out) != UINT16_MAX) return 9;
        checksum += output[n & 15u][n % TEXT_LEN];
    }
    elapsed = now_sec() - t0;
    printf("op=decrypt backend=mb16 batches=%zu seconds=%.6f mpps=%.3f payload_gbps=%.3f\n",
           batches, elapsed, batches * 16.0 / elapsed / 1e6,
           batches * 16.0 * TEXT_LEN * 8.0 / elapsed / 1e9);
    printf("checksum=%llu\n", (unsigned long long)checksum);

    dp_gcm_mb_key_clear(&mb); EVP_CIPHER_CTX_free(enc); EVP_CIPHER_CTX_free(dec);
    return 0;
}
