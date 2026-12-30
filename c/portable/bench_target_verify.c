#define _POSIX_C_SOURCE 200809L
#include "dp_portable_verify.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#include <x86intrin.h>
static int cycle_counter_available(void) {
    unsigned eax, ebx, ecx, edx;
    const unsigned max_extended = __get_cpuid_max(0x80000000u, NULL);
    if (max_extended < 0x80000001u) return 0;
    if (!__get_cpuid(0x80000001u, &eax, &ebx, &ecx, &edx)) return 0;
    return (edx & (1u << 27)) != 0u; /* RDTSCP */
}
static uint64_t cycle_counter(void) {
    unsigned aux = 0u;
    return __rdtscp(&aux);
}
#elif defined(__aarch64__) && defined(DP_ENABLE_ARM_CNTVCT)
/* Some kernels/RTOSes disable EL0 access to CNTVCT. Keep it opt-in so the
 * benchmark cannot trap on a valid ARM target merely by starting. */
static int cycle_counter_available(void) { return 1; }
static uint64_t cycle_counter(void) {
    uint64_t value;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(value));
    return value;
}
#else
static int cycle_counter_available(void) { return 0; }
static uint64_t cycle_counter(void) { return 0u; }
#endif

#define DEFAULT_PACKET_PATH "../interop/block240_v6_packet.bin"
#define DEFAULT_SAMPLES 2000u
#define DEFAULT_INNER_LOOPS 32u

typedef struct {
    const char *name;
    uint8_t packet[DP_PACKET_LEN];
    size_t packet_len;
    dp_portable_verify_outcome_t expected;
} bench_case_t;

typedef struct {
    double min_ns;
    double median_ns;
    double p95_ns;
    double p99_ns;
    double max_ns;
    double mean_ns;
    double packets_per_second_p95;
    double median_cycles;
    double p95_cycles;
    uint64_t observed_outcome;
} bench_stats_t;

static uint64_t now_ns(clockid_t clock_id) {
    struct timespec ts;
    if (clock_gettime(clock_id, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int compare_double(const void *lhs, const void *rhs) {
    const double a = *(const double *)lhs;
    const double b = *(const double *)rhs;
    return (a > b) - (a < b);
}

static double percentile_sorted(const double *values, size_t count,
                                double fraction) {
    size_t index;
    if (count == 0u) return 0.0;
    index = (size_t)((double)(count - 1u) * fraction + 0.5);
    if (index >= count) index = count - 1u;
    return values[index];
}

static int load_packet(const char *path, uint8_t packet[DP_PACKET_LEN]) {
    FILE *file = fopen(path, "rb");
    size_t count;
    int extra;
    if (!file) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }
    count = fread(packet, 1, DP_PACKET_LEN, file);
    extra = fgetc(file);
    fclose(file);
    if (count != DP_PACKET_LEN || extra != EOF) {
        fprintf(stderr, "%s: expected exactly %u bytes\n", path,
                (unsigned)DP_PACKET_LEN);
        return -1;
    }
    return 0;
}

static void init_keys(uint8_t key_a[32], uint8_t key_b[32]) {
    for (unsigned i = 0; i < 32u; ++i) {
        key_a[i] = (uint8_t)(0x20u + i);
        key_b[i] = (uint8_t)(0x40u + i);
    }
}

static int run_case(const dp_portable_verifier_t *verifier,
                    const bench_case_t *bench_case,
                    size_t samples,
                    size_t inner_loops,
                    int cycles_available,
                    bench_stats_t *stats) {
    double *ns_samples = calloc(samples, sizeof(*ns_samples));
    double *cycle_samples = calloc(samples, sizeof(*cycle_samples));
    uint64_t sink = 0u;
    double sum = 0.0;
    if (!ns_samples || !cycle_samples) {
        free(ns_samples);
        free(cycle_samples);
        return -1;
    }

    for (size_t warm = 0; warm < 1000u; ++warm) {
        sink += (uint64_t)dp_portable_verify_packet(
            verifier, bench_case->packet, bench_case->packet_len, NULL);
    }

    for (size_t sample = 0; sample < samples; ++sample) {
        const uint64_t cycle_start = cycles_available ? cycle_counter() : 0u;
        const uint64_t start = now_ns(CLOCK_MONOTONIC);
        dp_portable_verify_outcome_t outcome = DP_PORTABLE_VERIFY_INTERNAL_ERROR;
        for (size_t i = 0; i < inner_loops; ++i) {
            outcome = dp_portable_verify_packet(
                verifier, bench_case->packet, bench_case->packet_len, NULL);
            sink += (uint64_t)outcome;
        }
        const uint64_t end = now_ns(CLOCK_MONOTONIC);
        const uint64_t cycle_end = cycles_available ? cycle_counter() : 0u;
        if (outcome != bench_case->expected || end < start ||
            cycle_end < cycle_start) {
            free(ns_samples);
            free(cycle_samples);
            return -1;
        }
        ns_samples[sample] = (double)(end - start) / (double)inner_loops;
        cycle_samples[sample] = cycles_available
            ? (double)(cycle_end - cycle_start) / (double)inner_loops
            : 0.0;
        sum += ns_samples[sample];
    }

    qsort(ns_samples, samples, sizeof(*ns_samples), compare_double);
    qsort(cycle_samples, samples, sizeof(*cycle_samples), compare_double);
    stats->min_ns = ns_samples[0];
    stats->median_ns = percentile_sorted(ns_samples, samples, 0.50);
    stats->p95_ns = percentile_sorted(ns_samples, samples, 0.95);
    stats->p99_ns = percentile_sorted(ns_samples, samples, 0.99);
    stats->max_ns = ns_samples[samples - 1u];
    stats->mean_ns = sum / (double)samples;
    stats->packets_per_second_p95 = stats->p95_ns > 0.0
        ? 1000000000.0 / stats->p95_ns : 0.0;
    stats->median_cycles = cycles_available
        ? percentile_sorted(cycle_samples, samples, 0.50) : 0.0;
    stats->p95_cycles = cycles_available
        ? percentile_sorted(cycle_samples, samples, 0.95) : 0.0;
    stats->observed_outcome = sink;
    free(ns_samples);
    free(cycle_samples);
    return 0;
}

static size_t parse_size(const char *text, const char *name) {
    char *end = NULL;
    unsigned long long value;
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || !end || *end != '\0' || value == 0u ||
        value > (unsigned long long)SIZE_MAX) {
        fprintf(stderr, "invalid %s: %s\n", name, text);
        exit(2);
    }
    return (size_t)value;
}

int main(int argc, char **argv) {
    const char *packet_path = DEFAULT_PACKET_PATH;
    const char *json_path = NULL;
    size_t samples = DEFAULT_SAMPLES;
    size_t inner_loops = DEFAULT_INNER_LOOPS;
    uint8_t golden[DP_PACKET_LEN];
    uint8_t key_a[32], key_b[32];
    dp_portable_verifier_t verifier;
    bench_case_t cases[5];
    bench_stats_t stats[5];
    struct stat binary_stat;
    uint64_t cpu_start_ns, cpu_end_ns;
    const int cycles_available = cycle_counter_available();

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--packet") == 0 && i + 1 < argc)
            packet_path = argv[++i];
        else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc)
            json_path = argv[++i];
        else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc)
            samples = parse_size(argv[++i], "samples");
        else if (strcmp(argv[i], "--inner-loops") == 0 && i + 1 < argc)
            inner_loops = parse_size(argv[++i], "inner-loops");
        else {
            fprintf(stderr,
                    "usage: %s [--packet FILE] [--json FILE] "
                    "[--samples N] [--inner-loops N]\n", argv[0]);
            return 2;
        }
    }

    if (load_packet(packet_path, golden) != 0) return 1;
    init_keys(key_a, key_b);
    if (dp_portable_verifier_init(&verifier, key_a, sizeof(key_a),
                                  key_b, sizeof(key_b), NULL, 0u) != 0) {
        fprintf(stderr, "verifier init failed\n");
        return 1;
    }

    memset(cases, 0, sizeof(cases));
    for (size_t i = 0; i < 5u; ++i) {
        memcpy(cases[i].packet, golden, sizeof(golden));
        cases[i].packet_len = sizeof(golden);
    }
    cases[0].name = "valid";
    cases[0].expected = DP_PORTABLE_VERIFY_VALID;
    cases[1].name = "hmac_a_reject";
    cases[1].packet[18u + DP_CIPHERTEXT_FIELD_LEN] ^= 0x01u;
    cases[1].expected = DP_PORTABLE_VERIFY_HMAC_A_FAILED;
    cases[2].name = "hmac_b_reject";
    cases[2].packet[18u + DP_CIPHERTEXT_FIELD_LEN + 32u] ^= 0x01u;
    cases[2].expected = DP_PORTABLE_VERIFY_HMAC_B_FAILED;
    cases[3].name = "version_reject";
    cases[3].packet[16] ^= 0x01u;
    cases[3].expected = DP_PORTABLE_VERIFY_UNSUPPORTED_VERSION;
    cases[4].name = "suite_reject";
    cases[4].packet[17] ^= 0x01u;
    cases[4].expected = DP_PORTABLE_VERIFY_UNSUPPORTED_SUITE;

    cpu_start_ns = now_ns(CLOCK_PROCESS_CPUTIME_ID);
    for (size_t i = 0; i < 5u; ++i) {
        if (run_case(&verifier, &cases[i], samples, inner_loops,
                     cycles_available, &stats[i]) != 0) {
            fprintf(stderr, "benchmark case failed: %s\n", cases[i].name);
            dp_portable_verifier_clear(&verifier);
            return 1;
        }
    }
    cpu_end_ns = now_ns(CLOCK_PROCESS_CPUTIME_ID);

    printf("DualSwitch target-first portable verifier\n");
    printf("wire_bytes=%u context_bytes=%zu samples=%zu inner_loops=%zu\n",
           (unsigned)DP_PACKET_LEN, sizeof(verifier), samples, inner_loops);
    for (size_t i = 0; i < 5u; ++i) {
        printf("%-16s median=%9.2f ns p95=%9.2f ns p99=%9.2f ns "
               "p95_capacity=%12.0f pkt/s",
               cases[i].name, stats[i].median_ns, stats[i].p95_ns,
               stats[i].p99_ns, stats[i].packets_per_second_p95);
        if (cycles_available)
            printf(" median_cycles=%9.2f p95_cycles=%9.2f",
                   stats[i].median_cycles, stats[i].p95_cycles);
        putchar('\n');
    }

    if (json_path) {
        FILE *json = fopen(json_path, "w");
        long long binary_bytes = -1;
        if (!json) {
            fprintf(stderr, "%s: %s\n", json_path, strerror(errno));
            dp_portable_verifier_clear(&verifier);
            return 1;
        }
        if (stat(argv[0], &binary_stat) == 0)
            binary_bytes = (long long)binary_stat.st_size;
        fprintf(json, "{\n");
        fprintf(json, "  \"format\": \"doublepulse-target-benchmark-v1\",\n");
        fprintf(json, "  \"wire_bytes\": %u,\n", (unsigned)DP_PACKET_LEN);
        fprintf(json, "  \"verifier_context_bytes\": %zu,\n", sizeof(verifier));
        fprintf(json, "  \"binary_bytes\": %lld,\n", binary_bytes);
        fprintf(json, "  \"samples\": %zu,\n", samples);
        fprintf(json, "  \"inner_loops\": %zu,\n", inner_loops);
        fprintf(json, "  \"cycle_counter_available\": %s,\n",
                cycles_available ? "true" : "false");
        fprintf(json, "  \"process_cpu_ns\": %" PRIu64 ",\n",
                cpu_end_ns >= cpu_start_ns ? cpu_end_ns - cpu_start_ns : 0u);
        fprintf(json, "  \"cases\": {\n");
        for (size_t i = 0; i < 5u; ++i) {
            fprintf(json, "    \"%s\": {\n", cases[i].name);
            fprintf(json, "      \"expected_outcome\": \"%s\",\n",
                    dp_portable_verify_outcome_name(cases[i].expected));
            fprintf(json, "      \"min_ns_per_packet\": %.6f,\n", stats[i].min_ns);
            fprintf(json, "      \"median_ns_per_packet\": %.6f,\n", stats[i].median_ns);
            fprintf(json, "      \"mean_ns_per_packet\": %.6f,\n", stats[i].mean_ns);
            fprintf(json, "      \"p95_ns_per_packet\": %.6f,\n", stats[i].p95_ns);
            fprintf(json, "      \"p99_ns_per_packet\": %.6f,\n", stats[i].p99_ns);
            fprintf(json, "      \"max_ns_per_packet\": %.6f,\n", stats[i].max_ns);
            fprintf(json, "      \"p95_packets_per_second\": %.6f,\n",
                    stats[i].packets_per_second_p95);
            fprintf(json, "      \"median_cycles_per_packet\": %.6f,\n",
                    stats[i].median_cycles);
            fprintf(json, "      \"p95_cycles_per_packet\": %.6f\n",
                    stats[i].p95_cycles);
            fprintf(json, "    }%s\n", i + 1u == 5u ? "" : ",");
        }
        fprintf(json, "  }\n}\n");
        fclose(json);
    }

    dp_portable_verifier_clear(&verifier);
    return 0;
}
