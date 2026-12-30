#define _POSIX_C_SOURCE 200809L
#include "dp_portable_verify.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define REPLAY_SIZE 4096u
#define DEFAULT_OPERATIONS 1000000u

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static size_t parse_size(const char *text) {
    char *end = NULL;
    unsigned long long value;
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno || !end || *end != '\0' || value == 0u || value > SIZE_MAX) {
        fprintf(stderr, "invalid operation count: %s\n", text);
        exit(2);
    }
    return (size_t)value;
}

static void init_keys(uint8_t key_a[32], uint8_t key_b[32]) {
    for (unsigned i = 0; i < 32u; ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x40u + i);
    }
}

int main(int argc, char **argv) {
    size_t operations = DEFAULT_OPERATIONS;
    const char *json_path = NULL;
    uint64_t replay_slots[REPLAY_SIZE];
    uint8_t key_a[32], key_b[32];
    dp_portable_verifier_t verifier;
    uint64_t start, end, new_ns, replay_ns;
    uint64_t last_sequence;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--operations") == 0 && i + 1 < argc)
            operations = parse_size(argv[++i]);
        else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc)
            json_path = argv[++i];
        else {
            fprintf(stderr, "usage: %s [--operations N] [--json FILE]\n", argv[0]);
            return 2;
        }
    }

    init_keys(key_a, key_b);
    if (dp_portable_verifier_init(&verifier, key_a, sizeof(key_a),
                                  key_b, sizeof(key_b),
                                  replay_slots, REPLAY_SIZE) != 0) {
        fprintf(stderr, "verifier init failed\n");
        return 1;
    }

    start = now_ns();
    for (size_t i = 0; i < operations; ++i) {
        if (dp_portable_commit_sequence_owned(&verifier, (uint64_t)i + 1u) != 0) {
            fprintf(stderr, "new sequence commit failed at %zu\n", i);
            return 1;
        }
    }
    end = now_ns();
    if (end < start) return 1;
    new_ns = end - start;
    last_sequence = (uint64_t)operations;

    start = now_ns();
    for (size_t i = 0; i < operations; ++i) {
        if (dp_portable_commit_sequence_owned(&verifier, last_sequence) != 1) {
            fprintf(stderr, "replay detection failed at %zu\n", i);
            return 1;
        }
    }
    end = now_ns();
    if (end < start) return 1;
    replay_ns = end - start;

    printf("portable replay window: size=%u storage_bytes=%zu\n",
           REPLAY_SIZE, sizeof(replay_slots));
    printf("new_commit     %.3f ns/op %.0f ops/s\n",
           (double)new_ns / (double)operations,
           (double)operations * 1e9 / (double)new_ns);
    printf("replay_reject  %.3f ns/op %.0f ops/s\n",
           (double)replay_ns / (double)operations,
           (double)operations * 1e9 / (double)replay_ns);

    if (json_path) {
        FILE *json = fopen(json_path, "w");
        if (!json) {
            perror(json_path);
            return 1;
        }
        fprintf(json,
                "{\n"
                "  \"format\": \"doublepulse-target-replay-benchmark-v1\",\n"
                "  \"window_size\": %u,\n"
                "  \"storage_bytes\": %zu,\n"
                "  \"operations\": %zu,\n"
                "  \"new_commit_ns_per_operation\": %.6f,\n"
                "  \"replay_reject_ns_per_operation\": %.6f\n"
                "}\n",
                REPLAY_SIZE, sizeof(replay_slots), operations,
                (double)new_ns / (double)operations,
                (double)replay_ns / (double)operations);
        fclose(json);
    }

    dp_portable_verifier_clear(&verifier);
    return 0;
}
