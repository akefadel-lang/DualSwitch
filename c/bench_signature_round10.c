#define _GNU_SOURCE
#include "dp_avx512_transpose.h"
#include "dp_sha256_core.h"
#include "dp_sha256_multiblock.h"
#include "dp_hmac_multibuf.h"

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LANES 16
#define PACKET_LEN 338u
#define SIG_OFFSET 274u

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int pin_cpu0(void) {
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
    return 1;
#endif
}

static void init_packet_rows(uint8_t packets[LANES][PACKET_LEN],
                             const uint8_t *packet_ptrs[LANES],
                             uint8_t *packet_out[LANES]) {
    for (int lane = 0; lane < LANES; ++lane) {
        for (size_t i = 0; i < SIG_OFFSET; ++i)
            packets[lane][i] = (uint8_t)((i * 29u + (unsigned)lane * 17u + 11u) & 0xffu);
        memset(packets[lane] + SIG_OFFSET, 0, PACKET_LEN - SIG_OFFSET);
        packet_ptrs[lane] = packets[lane];
        packet_out[lane] = packets[lane];
    }
}

static int sign_legacy(const dp_hmac_key_t *ka, const dp_hmac_key_t *kb,
                       const uint8_t *packet_ptrs[LANES],
                       uint8_t *packet_out[LANES]) {
    _Alignas(64) uint8_t commitments[LANES][32];
    _Alignas(64) uint8_t sig_a[LANES][32];
    _Alignas(64) uint8_t sig_b[LANES][32];
    if (dp_sha256_block240_commitment_avx512_16way(packet_ptrs, commitments) != 0 ||
        dp_hmac_block240_pulse_pair_16way(ka, kb, commitments, sig_a, sig_b) != 0)
        return -1;
    for (int lane = 0; lane < LANES; ++lane) {
        memcpy(packet_out[lane] + SIG_OFFSET, sig_a[lane], 32);
        memcpy(packet_out[lane] + SIG_OFFSET + 32u, sig_b[lane], 32);
    }
    return 0;
}

static int sign_fused(const dp_hmac_key_t *ka, const dp_hmac_key_t *kb,
                      const uint8_t *packet_ptrs[LANES],
                      uint8_t *packet_out[LANES]) {
    _Alignas(64) uint32_t commitment[8][LANES];
    _Alignas(64) uint32_t hmac_a[8][LANES];
    _Alignas(64) uint32_t hmac_b[8][LANES];
    if (dp_sha256_block240_commitment_state_16way(packet_ptrs, commitment) != 0 ||
        dp_hmac_block240_pulse_pair_state_avx512_16way(
            ka, kb, commitment, hmac_a, hmac_b) != 0 ||
        dp_hmac_block240_store_pair_states_avx512_16way(
            hmac_a, hmac_b, packet_out, SIG_OFFSET) != 0)
        return -1;
    return 0;
}

typedef int (*sign_fn)(const dp_hmac_key_t *, const dp_hmac_key_t *,
                       const uint8_t *[LANES], uint8_t *[LANES]);

static double run_one(const char *name, sign_fn fn,
                      const dp_hmac_key_t *ka, const dp_hmac_key_t *kb,
                      const uint8_t *packet_ptrs[LANES],
                      uint8_t *packet_out[LANES], size_t iterations) {
    for (size_t i = 0; i < 256; ++i)
        if (fn(ka, kb, packet_ptrs, packet_out) != 0) abort();
    const double start = now_sec();
    for (size_t i = 0; i < iterations; ++i) {
        /* Vary one authenticated byte so every digest is data-dependent while
         * keeping setup outside the measured path. */
        packet_out[i & 15u][15] ^= (uint8_t)(i + 1u);
        if (fn(ka, kb, packet_ptrs, packet_out) != 0) abort();
    }
    const double elapsed = now_sec() - start;
    const double packets = (double)iterations * LANES;
    const double pps = packets / elapsed;
    const double gbps = pps * PACKET_LEN * 8.0 / 1e9;
    printf("mode=signature16 backend=%s affinity=PASS packets=%.0f seconds=%.6f ops_s=%.0f gbps=%.3f\n",
           name, packets, elapsed, pps, gbps);
    return gbps;
}

int main(int argc, char **argv) {
    const size_t iterations = argc > 1 ? (size_t)strtoull(argv[1], NULL, 10) : 200000u;
    if (!dp_avx512bw_shuffle_transpose_enabled()) {
        puts("SKIP: AVX-512BW unavailable");
        return 0;
    }
    if (!pin_cpu0()) {
        fputs("CPU affinity failed\n", stderr);
        return 2;
    }

    uint8_t key_a[32], key_b[32];
    for (size_t i = 0; i < 32; ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x40u + i);
    }
    dp_hmac_key_t ka, kb;
    dp_hmac_key_init(&ka, key_a, sizeof(key_a));
    dp_hmac_key_init(&kb, key_b, sizeof(key_b));

    _Alignas(64) uint8_t legacy_packets[LANES][PACKET_LEN];
    _Alignas(64) uint8_t fused_packets[LANES][PACKET_LEN];
    const uint8_t *legacy_in[LANES], *fused_in[LANES];
    uint8_t *legacy_out[LANES], *fused_out[LANES];
    init_packet_rows(legacy_packets, legacy_in, legacy_out);
    init_packet_rows(fused_packets, fused_in, fused_out);

    if (sign_legacy(&ka, &kb, legacy_in, legacy_out) != 0 ||
        sign_fused(&ka, &kb, fused_in, fused_out) != 0)
        return 3;
    for (int lane = 0; lane < LANES; ++lane) {
        if (memcmp(legacy_packets[lane] + SIG_OFFSET,
                   fused_packets[lane] + SIG_OFFSET, 64) != 0) {
            fprintf(stderr, "byte mismatch lane %d\n", lane);
            return 4;
        }
    }

    const int reverse = argc > 2 && strcmp(argv[2], "reverse") == 0;
    if (reverse) {
        run_one("fused-avx512-state", sign_fused, &ka, &kb,
                fused_in, fused_out, iterations);
        run_one("legacy-byte-arrays", sign_legacy, &ka, &kb,
                legacy_in, legacy_out, iterations);
    } else {
        run_one("legacy-byte-arrays", sign_legacy, &ka, &kb,
                legacy_in, legacy_out, iterations);
        run_one("fused-avx512-state", sign_fused, &ka, &kb,
                fused_in, fused_out, iterations);
    }
    return 0;
}
