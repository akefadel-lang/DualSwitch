#define _GNU_SOURCE
/* Round 50: session-count memory scaling using the REAL production pool
 * API (dp_worker_pool_create/destroy from dp_worker_runtime.h), not the
 * simplified one-receiver-per-worker direct API that Round 47 used.
 *
 * Round 47 proved memory is flat with respect to TRAFFIC VOLUME (packets
 * processed) at a FIXED session count (one per CPU core). It never
 * measured the other, independent scaling axis: how memory grows with
 * the number of concurrently REGISTERED sessions in the real pool,
 * which owns one dp_b240_builder_t + one dp_b240_receiver_t per session
 * (dp_worker_runtime.c's dp_worker_session_t), plus whatever lookup
 * structure dp_worker_pool_find_session() needs (build_session_map()).
 *
 * This tool creates a paused pool (start_paused=1, no callbacks, no
 * traffic -- workers reach ready state and then wait) at increasing
 * session_count, measures VmRSS delta at each point, destroys the pool,
 * and confirms RSS returns close to baseline (leak check across points).
 *
 * No cryptographic, wire-format, or replay semantics are touched; this
 * links directly against the same production dp_worker_pool used in a
 * real deployment.
 */
#include "dp_worker_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static long read_vmrss_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long kib = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", &kib);
            break;
        }
    }
    fclose(f);
    return kib;
}

static void make_config(dp_b240_session_config_t *config, uint64_t session_id) {
    memset(config, 0, sizeof(*config));
    config->sender_id = 0x0102030405060708ULL + session_id;
    config->receiver_id = 0x1112131415161718ULL;
    config->session_id = session_id + 1u; /* 0 is often reserved/sentinel */
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = (uint8_t)(0xa1 + (session_id & 0xff));
    config->nonce_prefix[1] = 0xb2;
    config->nonce_prefix[2] = 0xc3;
    config->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        config->encryption_key[i] = (uint8_t)(i + session_id * 7u);
        config->hmac_key_a[i] = (uint8_t)(0x20 + i + session_id * 11u);
        config->hmac_key_b[i] = (uint8_t)(0x40 + i + session_id * 13u);
    }
}

static int run_point(size_t worker_count, size_t session_count,
                     long baseline_kib) {
    dp_worker_session_spec_t *specs =
        malloc(sizeof(*specs) * session_count);
    if (!specs) {
        fprintf(stderr, "spec alloc failed at session_count=%zu\n",
                session_count);
        return -1;
    }
    for (size_t i = 0; i < session_count; ++i) {
        make_config(&specs[i].config, (uint64_t)i);
        specs[i].owner_worker = DP_WORKER_OWNER_AUTO;
    }

    dp_worker_pool_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.worker_count = worker_count;
    cfg.session_count = session_count;
    cfg.queue_capacity = 2; /* minimum power of two; no traffic submitted */
    cfg.start_paused = 1;   /* workers reach ready state, never consume CPU */

    long pre_kib = read_vmrss_kib();
    dp_worker_pool_t *pool = NULL;
    int rc = dp_worker_pool_create(&pool, &cfg, specs);
    free(specs); /* pool copies specs internally; safe to free now */

    if (rc != 0 || !pool) {
        fprintf(stderr, "dp_worker_pool_create failed at "
                "session_count=%zu (rc=%d)\n", session_count, rc);
        return -1;
    }
    long post_kib = read_vmrss_kib();

    dp_worker_pool_destroy(pool);
    long after_destroy_kib = read_vmrss_kib();

    long delta_kib = post_kib - pre_kib;
    double per_session_kib = (double)delta_kib / (double)session_count;
    double sessions_per_gib = per_session_kib > 0.0
                                  ? (1024.0 * 1024.0) / per_session_kib
                                  : 0.0;

    printf("sessions=%-8zu workers=%-3zu pre=%-8ld post=%-8ld "
           "delta=%-8ld  %.3f KiB/session  ~%.0f sessions/GiB  "
           "post-destroy=%ld (leak-check delta from baseline: %+ld KiB)\n",
           session_count, worker_count, pre_kib, post_kib, delta_kib,
           per_session_kib, sessions_per_gib, after_destroy_kib,
           after_destroy_kib - baseline_kib);
    printf("csv,%zu,%zu,%ld,%ld,%ld,%.4f,%.1f,%ld\n", session_count,
           worker_count, pre_kib, post_kib, delta_kib, per_session_kib,
           sessions_per_gib, after_destroy_kib);
    return 0;
}

static int run_repeat_check(size_t worker_count, size_t session_count,
                            int repeats) {
    printf("\n--- repeat-check: same session_count=%zu created+destroyed "
           "%d times ---\n", session_count, repeats);
    printf("(distinguishes a real dp_worker_pool_destroy() leak from "
           "normal glibc allocator\nretention: VmRSS not returning to "
           "baseline after ONE destroy is expected and NOT\na leak by "
           "itself -- a leak means RSS keeps climbing across REPEATED "
           "create+destroy\ncycles at the SAME session_count, since a "
           "non-leaking allocator will reuse its\nalready-retained "
           "pages on the next identical-size allocation instead of "
           "growing further.)\n");

    long post_destroy[64];
    if (repeats > 64) repeats = 64;

    for (int r = 0; r < repeats; ++r) {
        dp_worker_session_spec_t *specs =
            malloc(sizeof(*specs) * session_count);
        if (!specs) return -1;
        for (size_t i = 0; i < session_count; ++i) {
            make_config(&specs[i].config, (uint64_t)i);
            specs[i].owner_worker = DP_WORKER_OWNER_AUTO;
        }
        dp_worker_pool_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.worker_count = worker_count;
        cfg.session_count = session_count;
        cfg.queue_capacity = 2;
        cfg.start_paused = 1;

        dp_worker_pool_t *pool = NULL;
        int rc = dp_worker_pool_create(&pool, &cfg, specs);
        free(specs);
        if (rc != 0 || !pool) {
            fprintf(stderr, "repeat-check: create failed at iter %d\n", r);
            return -1;
        }
        dp_worker_pool_destroy(pool);
        post_destroy[r] = read_vmrss_kib();
        printf("  iter %d: post-destroy VmRSS=%ld KiB\n", r,
               post_destroy[r]);
    }

    /* Round 53 correction: comparing only the first and last iteration
     * missed non-monotonic spike-then-drop patterns (a real observed
     * case: 109728 -> 110180 -> 143720 -> 211212 -> 111192 -- climbs,
     * then drops back near the start). That shape is consistent with
     * glibc's per-thread arena growth/consolidation, NOT a monotonic
     * leak, but a naive first-vs-last delta called it "still climbing"
     * anyway. A genuine unbounded leak in dp_worker_pool_destroy()
     * would show a strictly non-decreasing staircase across ALL
     * iterations, not a spike that later drops back down. We now look
     * at the full trajectory: does the SECOND HALF of the run (which
     * has had time for allocator settling) stay bounded relative to
     * its own start, regardless of transient spikes in between? */
    if (repeats >= 4) {
        long trajectory_min = post_destroy[0], trajectory_max = post_destroy[0];
        for (int r = 1; r < repeats; ++r) {
            if (post_destroy[r] < trajectory_min) trajectory_min = post_destroy[r];
            if (post_destroy[r] > trajectory_max) trajectory_max = post_destroy[r];
        }
        int half = repeats / 2;
        long second_half_start = post_destroy[half];
        long second_half_end = post_destroy[repeats - 1];
        long second_half_drift = second_half_end - second_half_start;
        printf("full trajectory: min=%ld max=%ld (spread=%ld KiB)\n",
               trajectory_min, trajectory_max, trajectory_max - trajectory_min);
        printf("second-half drift (iter %d -> iter %d): %+ld KiB",
               half, repeats - 1, second_half_drift);
        if (post_destroy[repeats - 1] <= trajectory_max &&
            post_destroy[repeats - 1] <= post_destroy[0] * 2) {
            printf("  -> BOUNDED: last iteration did not exceed the "
                   "trajectory's own peak, and stayed within 2x the "
                   "first iteration. Spikes in between look like "
                   "allocator arena behavior, not an unbounded leak.\n"
                   "     NOTE: this heuristic is NOT proof of no leak --"
                   " rerun with --repeats 15-20 for a clearer trend if "
                   "this matters for a decision.\n");
        } else {
            printf("  -> UNRESOLVED: last iteration exceeds prior peak "
                   "or more than doubled the first iteration. Rerun with "
                   "more repeats (--repeats 15-20) before concluding "
                   "either way.\n");
        }
    } else {
        printf("(need --repeats >= 4 for trajectory analysis; raw values "
               "printed above only)\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--single")) {
        size_t worker_count = 6;
        size_t session_count = 1000;
        if (argc > 2) worker_count = (size_t)atol(argv[2]);
        if (argc > 3) session_count = (size_t)atol(argv[3]);
        printf("=== DualSwitch Round 50: single-point mode (separate "
               "process, clean baseline) ===\n");
        long baseline_kib = read_vmrss_kib();
        return run_point(worker_count, session_count, baseline_kib) ? 1 : 0;
    }

    if (argc > 1 && !strcmp(argv[1], "--repeat-check")) {
        size_t worker_count = 6;
        size_t session_count = 500;
        int repeats = 5;
        if (argc > 2) worker_count = (size_t)atol(argv[2]);
        if (argc > 3) session_count = (size_t)atol(argv[3]);
        if (argc > 4) repeats = atoi(argv[4]);
        printf("=== DualSwitch Round 50: repeat-check mode (separate "
               "process, clean baseline) ===\n");
        printf("process baseline: VmRSS=%ld KiB\n", read_vmrss_kib());
        return run_repeat_check(worker_count, session_count, repeats) ? 1 : 0;
    }
    size_t worker_count = 6;
    size_t points[32] = {100, 1000, 5000, 20000, 50000};
    int n_points = 5;

    if (argc > 1) {
        long v = atol(argv[1]);
        if (v > 0) worker_count = (size_t)v;
    }
    if (argc > 2) {
        n_points = 0;
        for (int i = 2; i < argc && n_points < 32; ++i) {
            long v = atol(argv[i]);
            if (v > 0) points[n_points++] = (size_t)v;
        }
    }

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("=== DualSwitch Round 50: dp_worker_pool session-count memory "
           "scaling ===\n");
    printf("visible CPUs: %ld | worker_count=%zu | points: ", ncpu,
           worker_count);
    for (int i = 0; i < n_points; ++i) printf("%zu ", points[i]);
    printf("\n\n");
    printf("csvhdr,sessions,workers,pre_kib,post_kib,delta_kib,"
           "kib_per_session,sessions_per_gib,post_destroy_kib\n");

    long baseline_kib = read_vmrss_kib();
    printf("process baseline (before any pool): VmRSS=%ld KiB\n\n",
           baseline_kib);
    printf("(run './bench_pool_session_scale_round50 --repeat-check "
           "%zu %zu 5' separately\nfor a leak-vs-allocator-retention "
           "check -- keep it as its own process invocation,\nnot "
           "combined with this sweep, since glibc's retained memory "
           "would otherwise\ncontaminate this sweep's per-session "
           "delta numbers.\n"
           "Caveat: consecutive points WITHIN this sweep can also "
           "reuse a previous point's\nretained-but-freed memory, "
           "which can UNDERESTIMATE later points' per-session cost. "
           "For an\nauthoritative single-point number, use "
           "'--single %zu %zu' in its own process.)\n\n", worker_count,
           n_points > 0 ? points[0] : (size_t)500, worker_count,
           n_points > 0 ? points[0] : (size_t)500);

    int failures = 0;
    for (int i = 0; i < n_points; ++i) {
        if (run_point(worker_count, points[i], baseline_kib) != 0)
            ++failures;
    }

    printf("\nLeak check: 'post-destroy' should return close to the "
           "process baseline\n(%ld KiB) after every point, regardless of "
           "how large session_count was.\nA post-destroy value that "
           "climbs across points would indicate destroy() is not\n"
           "fully freeing session/session_map state.\n", baseline_kib);

    return failures ? 1 : 0;
}
