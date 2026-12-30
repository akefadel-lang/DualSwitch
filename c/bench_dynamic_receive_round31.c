#define _POSIX_C_SOURCE 200809L
#include "dp_block240.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t ns_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
}

static size_t parse_size(const char *text, const char *name) {
    char *end = NULL;
    errno = 0;
    const unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || !end || *end != '\0' || value == 0u ||
        value > SIZE_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (size_t)value;
}

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x3100000000000001);
    cfg->receiver_id = UINT64_C(0x3200000000000001);
    cfg->session_id = UINT64_C(0x3300000000000001);
    cfg->aad_flags = 0x3101u;
    cfg->nonce_prefix[0] = 0x31u;
    cfg->nonce_prefix[1] = 0x42u;
    cfg->nonce_prefix[2] = 0x53u;
    cfg->nonce_prefix[3] = 0x64u;
    for (size_t i = 0u; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x11u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x41u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x81u + i);
    }
}

static int build_batches(dp_b240_builder_t *builder,
                         dp_b240_packed_batch32_t *batches,
                         size_t groups, size_t width) {
    for (size_t group = 0u; group < groups; ++group) {
        memset(&batches[group], 0, sizeof(batches[group]));
        for (size_t lane = 0u; lane < width; ++lane) {
            const uint64_t sequence = UINT64_C(1000000) +
                (uint64_t)group * DP_B240_BATCH_WIDTH + lane + 1u;
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            for (size_t i = 0u; i < sizeof(payload); ++i)
                payload[i] = (uint8_t)((sequence + i * 17u) & 0xffu);
            if (dp_b240_builder_build_packet(
                    builder, sequence, UINT64_C(31000000) + sequence,
                    payload, batches[group].wire[lane]) != 0)
                return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    size_t groups = 8192u;
    size_t repeats = 5u;
    if (argc > 1) groups = parse_size(argv[1], "groups");
    if (argc > 2) repeats = parse_size(argv[2], "repeats");
    if (argc > 3) {
        fprintf(stderr, "usage: %s [groups] [repeats]\n", argv[0]);
        return 2;
    }

    static const size_t widths[] = {1u, 4u, 8u, 16u, 32u};
    dp_b240_session_config_t cfg;
    make_config(&cfg);
    dp_b240_builder_t builder;
    if (dp_b240_builder_init(&builder, &cfg) != 0) return 1;

    dp_b240_packed_batch32_t warmup;
    dp_b240_packed_batch32_t *batches = NULL;
    if (posix_memalign((void **)&batches, 64u,
                       groups * sizeof(*batches)) != 0 || !batches) {
        dp_b240_builder_free(&builder);
        return 1;
    }
    uint8_t (*plaintext)[DP_B240_PAYLOAD_LEN] = NULL;
    if (posix_memalign((void **)&plaintext, 64u,
                       DP_B240_BATCH_WIDTH * sizeof(*plaintext)) != 0 ||
        !plaintext) {
        free(batches);
        dp_b240_builder_free(&builder);
        return 1;
    }

    printf("ROUND31_DYNAMIC_RECEIVER groups=%zu repeats=%zu "
           "wire_bytes=%u\n", groups, repeats, (unsigned)DP_PACKET_LEN);

    for (size_t wi = 0u; wi < sizeof(widths) / sizeof(widths[0]); ++wi) {
        const size_t width = widths[wi];
        if (build_batches(&builder, batches, groups, width) != 0) return 1;
        for (size_t repeat = 0u; repeat < repeats; ++repeat) {
            dp_b240_receiver_t receiver;
            if (dp_b240_receiver_init(&receiver, &cfg) != 0) return 1;
            if (dp_b240_receiver_set_prefilter_backend(
                    &receiver, DP_B240_PREFILTER_BATCH32) != 0 ||
                dp_b240_receiver_set_gcm_backend(
                    &receiver, DP_B240_GCM_VAES_MB16) != 0) {
                dp_b240_receiver_free(&receiver);
                fprintf(stderr, "accelerated backend unavailable\n");
                return 3;
            }

            /* Untimed sustained warmup removes first-run CPU frequency and
             * instruction-cache ramp without replaying timed sequences. */
            for (size_t warm_group = 0u; warm_group < 256u; ++warm_group) {
                memset(&warmup, 0, sizeof(warmup));
                for (size_t lane = 0u; lane < width; ++lane) {
                    const uint64_t sequence =
                        (uint64_t)warm_group * DP_B240_BATCH_WIDTH + lane + 1u;
                    uint8_t payload[DP_B240_PAYLOAD_LEN];
                    memset(payload, (int)(lane + 1u), sizeof(payload));
                    if (dp_b240_builder_build_packet(
                            &builder, sequence,
                            UINT64_C(30000000) + sequence, payload,
                            warmup.wire[lane]) != 0) {
                        dp_b240_receiver_free(&receiver);
                        return 4;
                    }
                }
                if (dp_b240_receive_packed_owned_count_n(
                        &receiver, &warmup, width, plaintext) != width) {
                    dp_b240_receiver_free(&receiver);
                    return 4;
                }
            }
            size_t accepted = 0u;
            const uint64_t start = ns_now();
            for (size_t group = 0u; group < groups; ++group) {
                accepted += dp_b240_receive_packed_owned_count_n(
                    &receiver, &batches[group], width, plaintext);
            }
            const uint64_t end = ns_now();
            dp_b240_receiver_free(&receiver);
            const size_t packets = groups * width;
            if (accepted != packets || end <= start) {
                fprintf(stderr,
                        "width=%zu repeat=%zu accepted=%zu expected=%zu\n",
                        width, repeat, accepted, packets);
                return 4;
            }
            const double elapsed_ns = (double)(end - start);
            const double mpps = (double)packets * 1000.0 / elapsed_ns;
            const double wire_gbps =
                mpps * (double)DP_PACKET_LEN * 8.0 / 1000.0;
            const double ns_per_packet = elapsed_ns / (double)packets;
            printf("width=%zu repeat=%zu packets=%zu elapsed_ns=%" PRIu64
                   " mpps=%.9f wire_gbps=%.9f ns_per_packet=%.3f\n",
                   width, repeat, packets, end - start, mpps, wire_gbps,
                   ns_per_packet);
        }
    }

    OPENSSL_cleanse(plaintext,
                    DP_B240_BATCH_WIDTH * sizeof(*plaintext));
    free(plaintext);
    OPENSSL_cleanse(batches, groups * sizeof(*batches));
    free(batches);
    dp_b240_builder_free(&builder);
    return 0;
}
