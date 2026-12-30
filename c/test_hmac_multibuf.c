/* Reference values in test_vectors_generated.h were generated with
 * Python's standard-library hmac/hashlib implementations. */
#include "dp_hmac_multibuf.h"
#include "dp_sha256_core.h"
#include "dp_sha256_shani.h"
#include "test_vectors_generated.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    int ok = 1;
    int total = 0;

    for (int base = 0; base + 8 <= DP_TV_HMAC_COUNT; base += 8) {
        dp_hmac_key_t keys_storage[8];
        const dp_hmac_key_t *keys[8];
        const uint8_t *msgs[8];
        size_t msglens[8];

        for (int lane = 0; lane < 8; lane++) {
            int idx = base + lane;
            dp_hmac_key_init(&keys_storage[lane], dp_tv_hmac_key[idx], dp_tv_hmac_keylen[idx]);
            keys[lane] = &keys_storage[lane];
            msgs[lane] = dp_tv_hmac_msg[idx];
            msglens[lane] = 30;
        }

        uint8_t out[8][32];
        if (dp_hmac_sha256_8way(keys, msgs, msglens, out) != 0) {
            printf("  FAIL batch starting at %d: dp_hmac_sha256_8way rejected valid 30-byte core vectors\n", base);
            ok = 0;
            continue;
        }

        for (int lane = 0; lane < 8; lane++) {
            int idx = base + lane;
            total++;
            if (memcmp(out[lane], dp_tv_hmac_mac[idx], 32) != 0) {
                printf("  FAIL vector %d\n", idx);
                ok = 0;
            }
        }
    }

    printf("[hmac-multibuf] vs Python hmac.new(...,hashlib.sha256), %d digests "
           "across %d batches of 8, 30-byte core regression vectors: %s\n",
           total, total / 8, ok ? "PASS" : "FAIL");

    {
        int ok16 = 1;
        int total16 = 0;
        for (int base = 0; base + 16 <= DP_TV_HMAC_COUNT; base += 16) {
            dp_hmac_key_t keys_storage[16];
            const dp_hmac_key_t *keys[16];
            const uint8_t *msgs[16];
            size_t msglens[16];

            for (int lane = 0; lane < 16; lane++) {
                int idx = base + lane;
                dp_hmac_key_init(&keys_storage[lane], dp_tv_hmac_key[idx], dp_tv_hmac_keylen[idx]);
                keys[lane] = &keys_storage[lane];
                msgs[lane] = dp_tv_hmac_msg[idx];
                msglens[lane] = 30;
            }

            uint8_t out[16][32];
            if (dp_hmac_sha256_16way(keys, msgs, msglens, out) != 0) {
                printf("  FAIL batch starting at %d: dp_hmac_sha256_16way rejected valid 30-byte core vectors\n", base);
                ok16 = 0;
                continue;
            }

            for (int lane = 0; lane < 16; lane++) {
                int idx = base + lane;
                total16++;
                if (memcmp(out[lane], dp_tv_hmac_mac[idx], 32) != 0) {
                    printf("  FAIL vector %d (16way)\n", idx);
                    ok16 = 0;
                }
            }
        }
        printf("[hmac-16way]    vs Python hmac.new(...,hashlib.sha256), %d digests "
               "across %d batches of 16, backend=%s: %s\n",
               total16, total16 / 16, dp_cpu_has_avx512() ? "avx512-16way" : "avx2-8way-fallback",
               ok16 ? "PASS" : "FAIL");
        ok &= ok16;
    }

    int ok2 = 1;
    for (int i = 0; i < DP_TV_HMAC_COUNT; i++) {
        dp_hmac_key_t hk;
        dp_hmac_key_init(&hk, dp_tv_hmac_key[i], dp_tv_hmac_keylen[i]);
        uint8_t out[32];
        if (dp_hmac_sha256_scalar(&hk, dp_tv_hmac_msg[i], 30, out) != 0) {
            printf("  FAIL (scalar) vector %d: rejected a valid 30-byte core vector\n", i);
            ok2 = 0;
            continue;
        }
        if (memcmp(out, dp_tv_hmac_mac[i], 32) != 0) {
            printf("  FAIL (scalar) vector %d\n", i);
            ok2 = 0;
        }
    }
    printf("[hmac-scalar]   vs Python hmac.new(...,hashlib.sha256), %d digests: %s\n",
           DP_TV_HMAC_COUNT, ok2 ? "PASS" : "FAIL");

    ok &= ok2;

    if (dp_cpu_has_sha_ni()) {
        int ok4 = 1;
        for (int i = 0; i < DP_TV_HMAC_COUNT; i++) {
            dp_hmac_key_t hk;
            dp_hmac_key_init(&hk, dp_tv_hmac_key[i], dp_tv_hmac_keylen[i]);
            uint8_t out[32];
            if (dp_hmac_sha256_shani(&hk, dp_tv_hmac_msg[i], 30, out) != 0) {
                printf("  FAIL (sha-ni) vector %d: rejected a valid 30-byte core vector\n", i);
                ok4 = 0;
                continue;
            }
            if (memcmp(out, dp_tv_hmac_mac[i], 32) != 0) {
                printf("  FAIL (sha-ni) vector %d\n", i);
                ok4 = 0;
            }
        }
        printf("[hmac-shani]    vs Python hmac.new(...,hashlib.sha256), %d digests: %s\n",
               DP_TV_HMAC_COUNT, ok4 ? "PASS" : "FAIL");
        ok &= ok4;
    } else {
        printf("[hmac-shani]    CPUID.7.0:EBX.SHA not set on this CPU -- SKIPPED, not executed.\n");
    }

    /* Padding-guard regression test: the whole point of the guard is
     * that dp_hmac_sha256_scalar()/dp_hmac_sha256_8way() must reject
     * (return -1, touch nothing) any message that wouldn't fit padding
     * into the single remaining 64-byte block, instead of silently
     * corrupting the digest (56-63 bytes) or writing past the stack
     * block buffer (>= 64 bytes, see dp_hmac_multibuf.c). */
    {
        int ok3 = 1;
        dp_hmac_key_t hk;
        dp_hmac_key_init(&hk, (const uint8_t *)"guard-test-key", 15);
        uint8_t msg[64];
        memset(msg, 'A', sizeof(msg));
        uint8_t out[32];

        if (dp_hmac_sha256_scalar(&hk, msg, DP_HMAC_MAX_MSG_LEN, out) != 0) {
            printf("  FAIL padding-guard: rejected the boundary length (%d bytes), should be accepted\n",
                   DP_HMAC_MAX_MSG_LEN);
            ok3 = 0;
        }
        if (dp_hmac_sha256_scalar(&hk, msg, DP_HMAC_MAX_MSG_LEN + 1, out) != -1) {
            printf("  FAIL padding-guard: accepted %d bytes (one over the limit)\n", DP_HMAC_MAX_MSG_LEN + 1);
            ok3 = 0;
        }
        if (dp_hmac_sha256_scalar(&hk, msg, 64, out) != -1) {
            printf("  FAIL padding-guard: accepted 64 bytes (would have overflowed the block buffer)\n");
            ok3 = 0;
        }

        if (dp_cpu_has_sha_ni()) {
            if (dp_hmac_sha256_shani(&hk, msg, DP_HMAC_MAX_MSG_LEN, out) != 0) {
                printf("  FAIL padding-guard (sha-ni): rejected the boundary length (%d bytes), should be accepted\n",
                       DP_HMAC_MAX_MSG_LEN);
                ok3 = 0;
            }
            if (dp_hmac_sha256_shani(&hk, msg, DP_HMAC_MAX_MSG_LEN + 1, out) != -1) {
                printf("  FAIL padding-guard (sha-ni): accepted %d bytes (one over the limit)\n", DP_HMAC_MAX_MSG_LEN + 1);
                ok3 = 0;
            }
            if (dp_hmac_sha256_shani(&hk, msg, 64, out) != -1) {
                printf("  FAIL padding-guard (sha-ni): accepted 64 bytes (would have overflowed the block buffer)\n");
                ok3 = 0;
            }
        }

        dp_hmac_key_t keys8[8];
        const dp_hmac_key_t *keyp[8];
        const uint8_t *msgs8[8];
        size_t lens8[8];
        for (int i = 0; i < 8; i++) {
            dp_hmac_key_init(&keys8[i], (const uint8_t *)"guard-test-key", 15);
            keyp[i] = &keys8[i];
            msgs8[i] = msg;
            lens8[i] = DP_HMAC_MAX_MSG_LEN;
        }
        uint8_t out8[8][32];
        if (dp_hmac_sha256_8way(keyp, msgs8, lens8, out8) != 0) {
            printf("  FAIL padding-guard (8way): rejected all-boundary-length lanes, should be accepted\n");
            ok3 = 0;
        }
        lens8[3] = 64; /* one lane over the limit should fail the whole batch */
        if (dp_hmac_sha256_8way(keyp, msgs8, lens8, out8) != -1) {
            printf("  FAIL padding-guard (8way): accepted a batch with one over-length lane\n");
            ok3 = 0;
        }

        dp_hmac_key_t keys16[16];
        const dp_hmac_key_t *keyp16[16];
        const uint8_t *msgs16[16];
        size_t lens16[16];
        for (int i = 0; i < 16; i++) {
            dp_hmac_key_init(&keys16[i], (const uint8_t *)"guard-test-key", 15);
            keyp16[i] = &keys16[i];
            msgs16[i] = msg;
            lens16[i] = DP_HMAC_MAX_MSG_LEN;
        }
        uint8_t out16[16][32];
        if (dp_hmac_sha256_16way(keyp16, msgs16, lens16, out16) != 0) {
            printf("  FAIL padding-guard (16way): rejected all-boundary-length lanes, should be accepted\n");
            ok3 = 0;
        }
        lens16[11] = 64; /* one lane over the limit should fail the whole batch */
        if (dp_hmac_sha256_16way(keyp16, msgs16, lens16, out16) != -1) {
            printf("  FAIL padding-guard (16way): accepted a batch with one over-length lane\n");
            ok3 = 0;
        }

        printf("[padding-guard] boundary (%d ok, %d+1/64 rejected, scalar+8way+16way%s): %s\n",
               DP_HMAC_MAX_MSG_LEN, DP_HMAC_MAX_MSG_LEN,
               dp_cpu_has_sha_ni() ? "+sha-ni" : "", ok3 ? "PASS" : "FAIL");
        ok &= ok3;
    }
    return ok ? 0 : 1;
}
