#define _GNU_SOURCE
#include "dp_overflow_lane.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Bounded exponential backoff for the try_push/try_pop retry loop.
 *
 * The original benchmark called sched_yield() on every single failed
 * attempt. That is a reasonable choice when a lane pair has the machine
 * to itself, but this benchmark runs many producer/consumer pairs at
 * once, and sched_yield() only asks "let someone else run" -- with more
 * runnable spinners than physical cores, every yield just hands the CPU
 * to another thread that is *also* about to yield, and the kernel spends
 * real time context-switching between busy-waiters instead of making
 * progress. That is consistent with the reported collapse: throughput
 * peaks once lane pairs saturate the core count, then gets *worse* as
 * more lanes are added, because more threads are now fighting over the
 * same yield-to-each-other cycle. Backing off -- a few cheap pause spins
 * first, then yield, then a short bounded sleep only if the wait keeps
 * going -- gives the scheduler room to actually let the other side of
 * the same pair run, which is the only thing that helps a producer or
 * consumer that is genuinely waiting on its counterpart. */
typedef struct { unsigned spins; } backoff_t;

static inline void cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    _mm_pause();
#else
    (void)0;
#endif
}

static void backoff_wait(backoff_t *b) {
    if (b->spins < 32u) {
        for (int i = 0; i < 8; ++i) cpu_relax();
    } else if (b->spins < 128u) {
        sched_yield();
    } else {
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 1000; /* 1us: enough to stop pegging the CPU without
                             * adding real latency for a lane that is
                             * about to become unblocked. */
        nanosleep(&ts, NULL);
    }
    if (b->spins < 1u << 20) b->spins++;
}

typedef struct {
    dp_overflow_lane_t lane;
    uint64_t operations;
    pthread_barrier_t *barrier;
    int producer_cpu;
    int consumer_cpu;
} pair_t;

static void pin_to_cpu(int cpu) {
    if (cpu < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    /* Best-effort: an oversubscribed or restricted affinity mask is not
     * fatal, it just gives up the extra cache-locality benefit. */
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static void *producer(void *arg) {
    pair_t *p = (pair_t *)arg;
    dp_pipeline_desc_t d;
    backoff_t bo;
    pin_to_cpu(p->producer_cpu);
    memset(&d, 0, sizeof(d));
    d.length = 338u;
    pthread_barrier_wait(p->barrier);
    for (uint64_t i = 0; i < p->operations; ++i) {
        d.sequence = i;
        bo.spins = 0u;
        while (dp_overflow_lane_try_push(&p->lane, &d, 0u) != DP_OVERFLOW_PUSH_OK)
            backoff_wait(&bo);
    }
    return NULL;
}

static void *consumer(void *arg) {
    pair_t *p = (pair_t *)arg;
    dp_pipeline_desc_t d;
    uint64_t done = 0u;
    backoff_t bo;
    pin_to_cpu(p->consumer_cpu);
    pthread_barrier_wait(p->barrier);
    while (done < p->operations) {
        bo.spins = 0u;
        while (!dp_overflow_lane_try_pop(&p->lane, &d))
            backoff_wait(&bo);
        ++done;
    }
    return NULL;
}

static int run(size_t lanes, uint64_t total_ops, int pin_threads) {
    /* aligned_alloc (not calloc) so every pair_t -- and therefore every
     * dp_overflow_lane_t's cache-line-aligned atomics -- actually starts
     * on a real 64-byte boundary. dp_overflow_lane_t declares its head/
     * tail/etc. fields _Alignas(64), which only constrains their offset
     * *within* the struct; nothing guarantees the struct's own base
     * address is 64-byte aligned unless the allocator is asked for that
     * explicitly. calloc() on glibc/x86-64 only promises 16-byte
     * alignment, so the original array could (allocator-dependent, not
     * guaranteed reproducible) start at a 16-aligned-but-not-64-aligned
     * address, in which case every "cache-line-isolated" atomic in every
     * lane actually straddles two real cache lines. On top of the extra
     * cache traffic that alone would cause, a locked/atomic access that
     * crosses a cache-line boundary can trigger split-lock handling; under
     * a hypervisor that can mean a VM exit on every such access, which
     * would fit the non-monotonic collapse this project's report
     * describes far better than ordinary contention would. sizeof(pair_t)
     * is itself a multiple of 64 (dp_overflow_lane_t's own alignment
     * requirement forces that), so one aligned base address is sufficient
     * to keep every element in the array correctly aligned too. */
    pair_t *pairs = aligned_alloc(DP_OVERFLOW_CACHELINE,
                                  ((lanes * sizeof(pair_t)) + DP_OVERFLOW_CACHELINE - 1u) &
                                      ~(size_t)(DP_OVERFLOW_CACHELINE - 1u));
    pthread_t *threads = calloc(lanes * 2u, sizeof(*threads));
    pthread_barrier_t barrier;
    long ncpu = pin_threads ? sysconf(_SC_NPROCESSORS_ONLN) : -1;
    uint64_t per_lane = total_ops / (uint64_t)lanes;
    if (!pairs || !threads || pthread_barrier_init(&barrier, NULL, (unsigned)(lanes * 2u + 1u)) != 0)
        return 0;
    memset(pairs, 0, lanes * sizeof(pair_t));
    for (size_t i = 0; i < lanes; ++i) {
        if (dp_overflow_lane_init(&pairs[i].lane, 4096u, 4096u * 338u,
                                  5000u, 5500u, 8000u, 9500u) != 0) return 0;
        pairs[i].operations = per_lane;
        pairs[i].barrier = &barrier;
        if (ncpu > 0) {
            pairs[i].producer_cpu = (int)((2 * i) % (size_t)ncpu);
            pairs[i].consumer_cpu = (int)((2 * i + 1) % (size_t)ncpu);
        } else {
            pairs[i].producer_cpu = -1;
            pairs[i].consumer_cpu = -1;
        }
        pthread_create(&threads[i * 2u], NULL, producer, &pairs[i]);
        pthread_create(&threads[i * 2u + 1u], NULL, consumer, &pairs[i]);
    }
    pthread_barrier_wait(&barrier);
    const uint64_t start = now_ns();
    for (size_t i = 0; i < lanes * 2u; ++i) pthread_join(threads[i], NULL);
    const uint64_t elapsed = now_ns() - start;
    const double ops = (double)lanes * (double)per_lane;
    printf("lanes=%-3zu producer+consumer_threads=%-4zu ops/s=%-12.0f ns/op=%.2f\n",
           lanes, lanes * 2u, ops * 1e9 / (double)elapsed,
           (double)elapsed / ops);
    for (size_t i = 0; i < lanes; ++i) dp_overflow_lane_destroy(&pairs[i].lane);
    pthread_barrier_destroy(&barrier);
    free(threads);
    free(pairs);
    return 1;
}

int main(int argc, char **argv) {
    /* --no-pin disables CPU affinity (useful on a host where the caller
     * already controls placement, e.g. taskset, or where the process
     * doesn't have permission to set its own affinity). */
    int pin = 1;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--no-pin") == 0) pin = 0;

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("visible CPUs: %ld, affinity pinning: %s\n",
           ncpu > 0 ? ncpu : -1, pin ? "on" : "off");

    size_t lanes[] = {1u, 2u, 4u, 8u, 16u, 32u, 56u};
    const size_t n = sizeof(lanes) / sizeof(lanes[0]);
    for (size_t i = 0; i < n; ++i) {
        /* Keep total work roughly constant across the sweep (like the Go
         * and Rust overflow-lane benchmarks already do) instead of
         * growing with lane count -- makes the higher lane counts finish
         * in reasonable time on small machines while still exercising
         * every configuration. */
        if (!run(lanes[i], 8000000u, pin)) return 1;
    }
    return 0;
}
