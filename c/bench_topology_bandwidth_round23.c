/* Round 23 diagnostic: does the sharp efficiency cliff between 6 and 8
 * workers (86% -> ~55% of single-core Gbps/effective-core, reported in the
 * Round 22 retest) line up with a physical topology boundary (cores per
 * socket/NUMA node, hyperthread siblings) or with aggregate memory
 * bandwidth saturation, rather than a smooth per-core effect like
 * frequency scaling?
 *
 * Two things, no root/MSR/perf_event_paranoid required:
 *   1. Print CPU topology as the kernel sees it (sysfs), so the worker
 *      count where the cliff happens can be checked against physical
 *      core/socket/NUMA boundaries on the target host.
 *   2. Run a STREAM-style Triad (a[i] = b[i] + scalar*c[i]) with 1..N
 *      threads pinned the same way DP_R18_CPU_LIST pins worker-runtime
 *      threads, and report aggregate GB/s per thread count. If aggregate
 *      bandwidth plateaus or drops at the same worker count where RX
 *      throughput/effective-core collapses, that's direct evidence for
 *      memory-bandwidth-boundedness rather than CPU-scheduling variance.
 *
 * This does not touch any production file. It is read-only diagnostics.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>

#define MAX_THREADS 64
#define ARRAY_ELEMS (64u * 1024u * 1024u) /* 64M doubles/array = 512MB/array,
                                            * well beyond any L3, forces real
                                            * DRAM traffic. */

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

typedef struct {
    double *a, *b, *c;
    size_t start, count;
    int cpu_id;
    double seconds;
} triad_arg_t;

static void *triad_worker(void *arg_v) {
    triad_arg_t *arg = (triad_arg_t *)arg_v;
    if (arg->cpu_id >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(arg->cpu_id, &set);
        pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    }
    const double scalar = 3.14159;
    const uint64_t t0 = now_ns();
    for (size_t i = arg->start; i < arg->start + arg->count; ++i)
        arg->a[i] = arg->b[i] + scalar * arg->c[i];
    arg->seconds = (double)(now_ns() - t0) / 1e9;
    /* touch the result so the store can't be dead-code-eliminated */
    if (arg->a[arg->start] == -1.0) fprintf(stderr, "unreachable\n");
    return NULL;
}

static void print_topology(void) {
    printf("=== CPU topology (from sysfs, no root needed) ===\n");
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("online CPUs (sysconf): %ld\n", ncpu);
    for (int cpu = 0; cpu < (int)ncpu && cpu < MAX_THREADS; ++cpu) {
        char path[256];
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", cpu);
        FILE *f = fopen(path, "r");
        int pkg = -1;
        if (f) { if (fscanf(f, "%d", &pkg) != 1) pkg = -1; fclose(f); }
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/topology/core_id", cpu);
        f = fopen(path, "r");
        int core = -1;
        if (f) { if (fscanf(f, "%d", &core) != 1) core = -1; fclose(f); }
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu);
        char sib[128] = "?";
        f = fopen(path, "r");
        if (f) { if (!fgets(sib, sizeof(sib), f)) strcpy(sib, "?"); fclose(f); }
        printf("cpu%-3d package=%-3d core_id=%-3d thread_siblings=%s", cpu, pkg, core, sib);
        char npath[256];
        snprintf(npath, sizeof(npath), "/sys/devices/system/node");
        /* best-effort: which NUMA node owns this cpu */
        for (int node = 0; node < 8; ++node) {
            char nodecpu[256];
            snprintf(nodecpu, sizeof(nodecpu),
                     "/sys/devices/system/node/node%d/cpu%d", node, cpu);
            if (access(nodecpu, F_OK) == 0) { printf(" numa_node=%d", node); break; }
        }
        printf("\n");
    }
    printf("(if this prints one package/one node for every CPU listed by\n"
           " DP_R18_CPU_LIST, topology is not the explanation -- look at\n"
           " the bandwidth numbers below instead.)\n\n");
}

static void run_triad_sweep(const int *worker_counts, int n_counts) {
    printf("=== STREAM-style Triad, aggregate GB/s vs. thread count ===\n");
    printf("(array = %.0f MB each of a/b/c, 3x traffic per element touched)\n",
           (double)ARRAY_ELEMS * sizeof(double) / 1e6);

    double *a = malloc(ARRAY_ELEMS * sizeof(double));
    double *b = malloc(ARRAY_ELEMS * sizeof(double));
    double *c = malloc(ARRAY_ELEMS * sizeof(double));
    if (!a || !b || !c) { fprintf(stderr, "OOM\n"); return; }
    for (size_t i = 0; i < ARRAY_ELEMS; ++i) { b[i] = 1.0; c[i] = 2.0; }

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);

    for (int idx = 0; idx < n_counts; ++idx) {
        const int threads = worker_counts[idx];
        if (threads > ncpu) continue;
        triad_arg_t args[MAX_THREADS];
        pthread_t th[MAX_THREADS];
        const size_t chunk = ARRAY_ELEMS / (size_t)threads;
        for (int t = 0; t < threads; ++t) {
            args[t].a = a; args[t].b = b; args[t].c = c;
            args[t].start = (size_t)t * chunk;
            args[t].count = (t == threads - 1) ? (ARRAY_ELEMS - args[t].start) : chunk;
            args[t].cpu_id = threads <= ncpu ? t : -1;
            args[t].seconds = 0.0;
        }
        for (int t = 0; t < threads; ++t)
            pthread_create(&th[t], NULL, triad_worker, &args[t]);
        for (int t = 0; t < threads; ++t)
            pthread_join(th[t], NULL);

        double max_seconds = 0.0;
        for (int t = 0; t < threads; ++t)
            if (args[t].seconds > max_seconds) max_seconds = args[t].seconds;
        const double bytes_moved = (double)ARRAY_ELEMS * sizeof(double) * 3.0; /* read b, read c, write a */
        const double gbs = max_seconds > 0.0 ? bytes_moved / max_seconds / 1e9 : 0.0;
        printf("threads=%2d  aggregate=%7.2f GB/s  per_thread=%6.2f GB/s\n",
               threads, gbs, gbs / threads);
    }
    free(a); free(b); free(c);
}

int main(void) {
    print_topology();
    static const int sweep[] = {1, 2, 4, 6, 8, 12, 16, 24, 32};
    run_triad_sweep(sweep, (int)(sizeof(sweep) / sizeof(sweep[0])));
    printf("\nTulkinta: jos GB/s per thread pysyy tasaisena workerimäärän\n"
           "kasvaessa, muistikaista ei ole rajoite. Jos aggregate GB/s\n"
           "tasaantuu (per-thread laskee samassa suhteessa kuin\n"
           "threadit kasvavat) juuri sillä workerimäärällä (6->8) jossa\n"
           "RX-effective-core-hyötysuhde romahti, muistikaista on todennäköinen\n"
           "yhteinen selittäjä molemmille ilmiöille.\n");
    return 0;
}
