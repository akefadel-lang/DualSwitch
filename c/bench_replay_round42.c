#define _GNU_SOURCE
#include "dp_replay_window.h"
#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LANES 32u

typedef enum { P_CONSECUTIVE, P_GAPPED, P_REORDERED, P_SPARSE } pattern_t;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void pin_first_cpu(void) {
#ifdef __linux__
    cpu_set_t allowed, one;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) if (CPU_ISSET(cpu, &allowed)) {
        CPU_ZERO(&one); CPU_SET(cpu, &one);
        (void)sched_setaffinity(0, sizeof(one), &one); return;
    }
#endif
}

static const char *pname(pattern_t p) {
    switch (p) {
    case P_CONSECUTIVE: return "consecutive";
    case P_GAPPED: return "gapped";
    case P_REORDERED: return "reordered";
    case P_SPARSE: return "sparse";
    }
    return "unknown";
}

static uint64_t fill(pattern_t p, uint64_t base, uint64_t seq[LANES]) {
    uint64_t active = UINT64_C(0xffffffff);
    for (size_t i = 0; i < LANES; ++i) {
        if (p == P_CONSECUTIVE) seq[i] = base + i;
        else if (p == P_GAPPED || p == P_SPARSE) seq[i] = base + i * 2u;
        else seq[i] = base + ((i * 17u) % LANES);
        if (p == P_SPARSE && (i & 1u)) active &= ~(UINT64_C(1) << i);
    }
    return active;
}

static uint64_t advance(pattern_t p) {
    return (p == P_GAPPED || p == P_SPARSE) ? 65u : 33u;
}

static int legacy_commit(dp_replay_window_t *w, uint64_t seq) {
    if (!w || !w->initialized || !w->slots || seq == 0u) return -1;
    if (w->highest != 0u && seq <= w->highest &&
        w->highest - seq >= (uint64_t)w->size) return 1;
    const size_t slot = (size_t)(seq & (uint64_t)w->mask);
    if (w->slots[slot] == seq) return 1;
    w->slots[slot] = seq;
    if (seq > w->highest) w->highest = seq;
    return 0;
}

static __attribute__((noinline)) int legacy_batch(
    dp_replay_window_t *w, const uint64_t *seq, size_t count,
    uint64_t active, uint64_t *accepted, uint64_t *replay, uint64_t *error) {
    uint64_t a = 0u, r = 0u, e = 0u;
    const uint64_t valid = count == 64u ? UINT64_MAX :
        ((UINT64_C(1) << count) - 1u);
    active &= valid;
    if (active == valid && count <= w->size && seq[0] != 0u &&
        seq[0] > w->highest && seq[count - 1u] >= seq[0] &&
        seq[count - 1u] - seq[0] == (uint64_t)(count - 1u)) {
        int consecutive = 1;
        for (size_t i = 1; i < count; ++i) if (seq[i] != seq[0] + i) {
            consecutive = 0; break;
        }
        if (consecutive) {
            for (size_t i = 0; i < count; ++i)
                w->slots[(size_t)(seq[i] & (uint64_t)w->mask)] = seq[i];
            w->highest = seq[count - 1u];
            *accepted = valid; *replay = 0u; *error = 0u; return 0;
        }
    }
    for (size_t i = 0; i < count; ++i) {
        const uint64_t bit = UINT64_C(1) << i;
        int rc;
        if ((active & bit) == 0u) continue;
        rc = legacy_commit(w, seq[i]);
        if (rc == 0) a |= bit; else if (rc > 0) r |= bit; else e |= bit;
    }
    *accepted = a; *replay = r; *error = e; return 0;
}

static uint64_t run(pattern_t p, size_t iterations, int use_new,
                    uint64_t *accepted_total) {
    dp_replay_window_t w;
    uint64_t seq[LANES], accepted, replay, error, base = 1u, checksum = 0u;
    if (dp_replay_window_init(&w, 4096u) != 0) abort();
    const uint64_t start = now_ns();
    for (size_t it = 0; it < iterations; ++it) {
        const uint64_t active = fill(p, base, seq);
        const int rc = use_new
            ? dp_replay_window_commit_batch_owned(&w, seq, LANES, active,
                                                   &accepted, &replay, &error)
            : legacy_batch(&w, seq, LANES, active,
                           &accepted, &replay, &error);
        if (rc != 0 || error != 0u) abort();
        *accepted_total += (uint64_t)__builtin_popcountll(accepted);
        checksum ^= accepted + (replay << 1u) + w.highest;
        base += advance(p);
    }
    const uint64_t elapsed = now_ns() - start;
    dp_replay_window_free(&w);
    if (checksum == UINT64_MAX) fprintf(stderr, "checksum=%" PRIu64 "\n", checksum);
    return elapsed;
}

int main(int argc, char **argv) {
    size_t iterations = argc > 1 ? (size_t)strtoull(argv[1], NULL, 10) : 500000u;
    if (iterations == 0u) return 2;
    const int legacy_first = argc > 2 && strcmp(argv[2], "legacy-first") == 0;
    pin_first_cpu();
    for (int i = P_CONSECUTIVE; i <= P_SPARSE; ++i) {
        const pattern_t p = (pattern_t)i;
        uint64_t an = 0u, al = 0u;
        uint64_t new_ns, legacy_ns;
        if (legacy_first) {
            legacy_ns = run(p, iterations, 0, &al);
            new_ns = run(p, iterations, 1, &an);
        } else {
            new_ns = run(p, iterations, 1, &an);
            legacy_ns = run(p, iterations, 0, &al);
        }
        if (an != al) return 3;
        printf("ROUND42_REPLAY pattern=%s iterations=%zu "
               "new_total_ms=%.6f legacy_total_ms=%.6f "
               "new_ns_per_batch=%.3f legacy_ns_per_batch=%.3f "
               "speedup=%.6f accepted=%" PRIu64 "\n",
               pname(p), iterations, (double)new_ns / 1e6,
               (double)legacy_ns / 1e6, (double)new_ns / iterations,
               (double)legacy_ns / iterations,
               new_ns == 0u ? 0.0 : (double)legacy_ns / new_ns, an);
    }
    return 0;
}
