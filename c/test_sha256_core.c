/* This sandbox pass has no network access, so libssl-dev (headers) is
 * not installable and this test can't link OpenSSL directly (only the
 * already-installed runtime libssl3 .so is present, no headers). The
 * reference values below come from test_vectors_generated.h, produced
 * by a Python script using the stdlib hashlib/hmac modules -- an
 * independent implementation from dp_sha256_core.c, and Python's
 * hashlib works here because it only needs the runtime .so, not the
 * -dev headers. See that header's own comment for how it was made. */
#include "dp_sha256_core.h"
#include "dp_sha256_shani.h"
#include "dp_sha256_avx2.h"
#include "dp_sha256_avx512.h"
#include "test_vectors_generated.h"

#include <stdio.h>
#include <string.h>

static void hex(const uint8_t *d, size_t n, char *out) {
    static const char *hx = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2*i] = hx[d[i]>>4]; out[2*i+1] = hx[d[i]&0xF]; }
    out[2*n] = 0;
}

/* NIST/FIPS 180-4 published test vectors (empty string, "abc", the
 * standard 56-byte two-block message), hardcoded independently of the
 * generated-vectors file. */
static int test_nist_vectors(void) {
    struct { const char *msg; size_t len; const char *want_hex; } vecs[] = {
        { "", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
    };
    int ok = 1;
    for (size_t i = 0; i < sizeof(vecs)/sizeof(vecs[0]); i++) {
        uint8_t out[32]; char outhex[65];
        dp_sha256((const uint8_t *)vecs[i].msg, vecs[i].len, out);
        hex(out, 32, outhex);
        if (strcmp(outhex, vecs[i].want_hex) != 0) {
            printf("  FAIL vector %zu: got %s want %s\n", i, outhex, vecs[i].want_hex);
            ok = 0;
        }
    }
    printf("[scalar] NIST test vectors: %s\n", ok ? "PASS" : "FAIL");
    return ok;
}

static int test_scalar_vs_python(void) {
    int ok = 1;
    for (int i = 0; i < DP_TV_SHA256_COUNT; i++) {
        uint8_t got[32];
        dp_sha256(dp_tv_sha256_msg[i], dp_tv_sha256_len[i], got);
        if (memcmp(got, dp_tv_sha256_digest[i], 32) != 0) {
            printf("  FAIL at vector %d, len=%zu\n", i, dp_tv_sha256_len[i]);
            ok = 0;
        }
    }
    printf("[scalar] vs Python hashlib.sha256, %d random lengths 0..300: %s\n",
           DP_TV_SHA256_COUNT, ok ? "PASS" : "FAIL");
    return ok;
}

static int test_avx2_vs_python_and_scalar(void) {
    int ok = 1;
    int checked = 0;
    for (int base = 0; base + 8 <= DP_TV_SHA256_SHORT_COUNT; base += 8) {
        const uint8_t *msgs[8];
        size_t lens[8];
        for (int lane = 0; lane < 8; lane++) {
            msgs[lane] = dp_tv_sha256_short_msg[base + lane];
            lens[lane] = dp_tv_sha256_short_len[base + lane];
        }

        uint8_t out[8][32];
        if (dp_sha256_8way(msgs, lens, out) != 0) {
            printf("  FAIL batch base=%d: dp_sha256_8way rejected a vector documented as <=55 bytes\n", base);
            ok = 0;
            continue;
        }

        for (int lane = 0; lane < 8; lane++) {
            checked++;
            if (memcmp(out[lane], dp_tv_sha256_short_digest[base + lane], 32) != 0) {
                printf("  FAIL batch base=%d lane=%d\n", base, lane);
                ok = 0;
            }
        }
    }
    printf("[avx2-8way] vs Python hashlib.sha256, %d single-block (<=55 byte) vectors: %s\n",
           checked, ok ? "PASS" : "FAIL");

    {
        /* Padding-guard regression test for dp_sha256_8way() itself
         * (independent of the HMAC-layer guard in test_hmac_multibuf.c):
         * 55 bytes must succeed, 56+ must be rejected before any lane's
         * padding is written. */
        uint8_t msgbuf[55];
        memset(msgbuf, 'Z', sizeof(msgbuf));
        const uint8_t *msgs[8];
        size_t lens[8];
        for (int lane = 0; lane < 8; lane++) { msgs[lane] = msgbuf; lens[lane] = 55; }
        uint8_t out[8][32];

        int guard_ok = 1;
        if (dp_sha256_8way(msgs, lens, out) != 0) {
            printf("  FAIL padding-guard: rejected the boundary length (55 bytes)\n");
            guard_ok = 0;
        }
        lens[5] = 56;
        if (dp_sha256_8way(msgs, lens, out) != -1) {
            printf("  FAIL padding-guard: accepted a batch with a 56-byte lane\n");
            guard_ok = 0;
        }
        printf("[padding-guard] dp_sha256_8way boundary (55 ok, 56 rejected): %s\n",
               guard_ok ? "PASS" : "FAIL");
        ok &= guard_ok;
    }
    return ok;
}

static int test_avx512_vs_python_and_scalar(void) {
    if (!dp_cpu_has_avx512()) {
        printf("\n[avx512-16way] CPUID.7.0:EBX.AVX512F not set on this CPU -- SKIPPED, not executed.\n");
        return 1;
    }
    int ok = 1;
    int checked = 0;
    for (int base = 0; base + 16 <= DP_TV_SHA256_SHORT_COUNT; base += 16) {
        const uint8_t *msgs[16];
        size_t lens[16];
        for (int lane = 0; lane < 16; lane++) {
            msgs[lane] = dp_tv_sha256_short_msg[base + lane];
            lens[lane] = dp_tv_sha256_short_len[base + lane];
        }

        uint8_t out[16][32];
        if (dp_sha256_16way(msgs, lens, out) != 0) {
            printf("  FAIL batch base=%d: dp_sha256_16way rejected a vector documented as <=55 bytes\n", base);
            ok = 0;
            continue;
        }

        for (int lane = 0; lane < 16; lane++) {
            checked++;
            if (memcmp(out[lane], dp_tv_sha256_short_digest[base + lane], 32) != 0) {
                printf("  FAIL batch base=%d lane=%d\n", base, lane);
                ok = 0;
            }
        }
    }
    printf("\n[avx512-16way] vs Python hashlib.sha256, %d single-block (<=55 byte) vectors: %s\n",
           checked, ok ? "PASS" : "FAIL");

    {
        /* Same boundary padding-guard test as the AVX2 8-way one, at
         * 16 lanes: 55 bytes must succeed, 56+ must be rejected before
         * any lane's padding is written. */
        uint8_t msgbuf[55];
        memset(msgbuf, 'Z', sizeof(msgbuf));
        const uint8_t *msgs[16];
        size_t lens[16];
        for (int lane = 0; lane < 16; lane++) { msgs[lane] = msgbuf; lens[lane] = 55; }
        uint8_t out[16][32];

        int guard_ok = 1;
        if (dp_sha256_16way(msgs, lens, out) != 0) {
            printf("  FAIL padding-guard: rejected the boundary length (55 bytes)\n");
            guard_ok = 0;
        }
        lens[9] = 56;
        if (dp_sha256_16way(msgs, lens, out) != -1) {
            printf("  FAIL padding-guard: accepted a batch with a 56-byte lane\n");
            guard_ok = 0;
        }
        printf("[padding-guard] dp_sha256_16way boundary (55 ok, 56 rejected): %s\n",
               guard_ok ? "PASS" : "FAIL");
        ok &= guard_ok;
    }

    /* Cross-check against the AVX2 8-way backend too (not just Python),
     * since both are this project's own vectorized code -- catches a
     * bug that happened to also match the reference vectors' lengths. */
    {
        int cross_ok = 1;
        for (int base = 0; base + 16 <= DP_TV_SHA256_SHORT_COUNT; base += 16) {
            const uint8_t *msgs16[16];
            size_t lens16[16];
            for (int lane = 0; lane < 16; lane++) {
                msgs16[lane] = dp_tv_sha256_short_msg[base + lane];
                lens16[lane] = dp_tv_sha256_short_len[base + lane];
            }
            uint8_t out16[16][32];
            if (dp_sha256_16way(msgs16, lens16, out16) != 0) { cross_ok = 0; continue; }

            for (int half = 0; half < 2; half++) {
                const uint8_t *msgs8[8];
                size_t lens8[8];
                for (int lane = 0; lane < 8; lane++) {
                    msgs8[lane] = msgs16[half * 8 + lane];
                    lens8[lane] = lens16[half * 8 + lane];
                }
                uint8_t out8[8][32];
                if (dp_sha256_8way(msgs8, lens8, out8) != 0) { cross_ok = 0; continue; }
                for (int lane = 0; lane < 8; lane++) {
                    if (memcmp(out8[lane], out16[half * 8 + lane], 32) != 0) cross_ok = 0;
                }
            }
        }
        printf("[avx512-16way] vs avx2-8way (same inputs, independent backends): %s\n",
               cross_ok ? "PASS" : "FAIL");
        ok &= cross_ok;
    }
    return ok;
}

static int test_shani_if_available(void) {
    if (!dp_cpu_has_sha_ni()) {
        printf("\n[sha-ni] CPUID.7.0:EBX.SHA not set on this CPU -- SKIPPED, not executed.\n");
        printf("[sha-ni] Code exists in dp_sha256_shani.c but is UNVALIDATED until run on SHA-NI hardware.\n");
        return 1;
    }
    int ok = 1;
    for (int i = 0; i < DP_TV_SHA256_SHORT_COUNT; i++) {
        size_t len = dp_tv_sha256_short_len[i];

        uint8_t block[64];
        memset(block, 0, 64);
        memcpy(block, dp_tv_sha256_short_msg[i], len);
        block[len] = 0x80;
        uint64_t bitlen = (uint64_t)len * 8;
        for (int b = 0; b < 8; b++) block[63 - b] = (uint8_t)(bitlen >> (8 * b));

        uint32_t st_scalar[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        uint32_t st_shani[8];
        memcpy(st_shani, st_scalar, sizeof(st_scalar));

        dp_sha256_compress_scalar(st_scalar, block);
        dp_sha256_compress_shani(st_shani, block);

        if (memcmp(st_scalar, st_shani, sizeof(st_scalar)) != 0) ok = 0;
    }
    printf("\n[sha-ni] vs scalar, single-block generated vectors: %s\n", ok ? "PASS" : "FAIL");

    /* dp_sha256_shani() -- the one-shot multi-block function, layered
     * on top of the single-block compressor just checked above -- vs
     * dp_sha256() (scalar) across the same 300 Python-hashlib vectors
     * used for [scalar], covering lengths 0..300 including several
     * multi-block messages. */
    {
        int ok2 = 1;
        for (int i = 0; i < DP_TV_SHA256_COUNT; i++) {
            uint8_t got[32];
            dp_sha256_shani(dp_tv_sha256_msg[i], dp_tv_sha256_len[i], got);
            if (memcmp(got, dp_tv_sha256_digest[i], 32) != 0) {
                printf("  FAIL (sha-ni multiblock) vector %d, len=%zu\n", i, dp_tv_sha256_len[i]);
                ok2 = 0;
            }
        }
        printf("[sha-ni] dp_sha256_shani() vs Python hashlib.sha256, %d random lengths 0..300: %s\n",
               DP_TV_SHA256_COUNT, ok2 ? "PASS" : "FAIL");
        ok &= ok2;
    }

    /* Same block-count boundary lengths as test_multiblock.c, including
     * the exact 274-byte COMMIT_INPUT_LEN this project actually hashes
     * per packet -- checked against dp_sha256() (scalar), which is
     * independently checked against NIST vectors and Python above. */
    {
        static const size_t lengths[] = {
            0, 1, 54, 55, 56, 57, 63, 64, 65, 100, 119, 120, 121, 127, 128, 129,
            200, 255, 256, 273, 274, 275, 300, 320, 383, 384, 385, 500, 1000,
        };
        int nlen = (int)(sizeof(lengths) / sizeof(lengths[0]));
        int ok3 = 1;
        uint8_t buf[1000];
        for (int i = 0; i < 1000; i++) buf[i] = (uint8_t)((i * 2654435761u) >> 13);

        for (int i = 0; i < nlen; i++) {
            size_t len = lengths[i];
            uint8_t want[32], got[32];
            dp_sha256(buf, len, want);
            dp_sha256_shani(buf, len, got);
            if (memcmp(want, got, 32) != 0) {
                printf("  FAIL (sha-ni multiblock, boundary) len=%zu\n", len);
                ok3 = 0;
            }
        }
        printf("[sha-ni] dp_sha256_shani() vs scalar dp_sha256(), %d boundary lengths incl. 274 (production commit length): %s\n",
               nlen, ok3 ? "PASS" : "FAIL");
        ok &= ok3;
    }
    return ok;
}

int main(void) {
    printf("dp_sha256_best_backend_name() -> %s\n\n", dp_sha256_best_backend_name());

    int ok = 1;
    ok &= test_nist_vectors();
    ok &= test_scalar_vs_python();
    printf("\n");
    ok &= test_avx2_vs_python_and_scalar();
    ok &= test_avx512_vs_python_and_scalar();

    ok &= test_shani_if_available();

    printf("\n==== %s ====\n", ok ? "ALL EXECUTED TESTS PASSED" : "SOME TESTS FAILED");
    return ok ? 0 : 1;
}
