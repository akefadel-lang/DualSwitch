/* DualSwitch Round 18 worker-per-core runtime.
 *
 * The runtime is transport orchestration only. It does not change the
 * 338-byte wire format, commitment, HMAC A/B, AES-GCM, AAD or replay rules.
 * Every registered session is assigned to exactly one immutable owner worker.
 * That worker owns the session builder, receiver, replay state and scratch for
 * the entire pool lifetime.
 *
 * Ingress queues are SPSC: one dispatcher/producer per worker queue and one
 * permanent consumer worker. Queue entries are zero-copy descriptors that
 * borrow a caller-owned packed32 buffer until the job completes.
 */
#ifndef DOUBLEPULSE_DP_WORKER_RUNTIME_H
#define DOUBLEPULSE_DP_WORKER_RUNTIME_H

#include "dp_block240.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_WORKER_RUNTIME_CACHELINE 64u
#define DP_WORKER_OWNER_AUTO ((size_t)-1)

typedef struct dp_worker_pool dp_worker_pool_t;

typedef enum {
    DP_WORKER_SUBMIT_OK = 0,
    DP_WORKER_SUBMIT_BAD_ARGUMENT,
    DP_WORKER_SUBMIT_UNKNOWN_SESSION,
    DP_WORKER_SUBMIT_QUEUE_FULL,
    DP_WORKER_SUBMIT_OVERLOADED,
    DP_WORKER_SUBMIT_STOPPED,
    DP_WORKER_SUBMIT_WRONG_PRODUCER
} dp_worker_submit_result_t;

typedef enum {
    DP_WORKER_COMPLETION_IDLE = 0,
    DP_WORKER_COMPLETION_PENDING = 1,
    DP_WORKER_COMPLETION_RUNNING = 2,
    DP_WORKER_COMPLETION_DONE = 3,
    DP_WORKER_COMPLETION_INTERNAL_ERROR = 4,
    /* Owned by the bounded CPU-gateway overflow lane but not yet submitted
     * to the immutable owner worker.  Reinject changes this to PENDING. */
    DP_WORKER_COMPLETION_BUFFERED = 5
} dp_worker_completion_state_t;

typedef struct {
    _Alignas(DP_WORKER_RUNTIME_CACHELINE) _Atomic unsigned state;
    size_t accepted;
    size_t rejected;
    uint32_t worker_index;
    uint32_t session_index;
    int error_code;
    unsigned char padding[28];
} dp_worker_completion_t;

_Static_assert(sizeof(dp_worker_completion_t) == DP_WORKER_RUNTIME_CACHELINE,
               "worker completion must remain one cache line");

typedef struct {
    dp_b240_session_config_t config;
    /* DP_WORKER_OWNER_AUTO uses stable session-id hashing. An explicit index
     * is useful for deterministic NUMA/core placement and benchmark balance. */
    size_t owner_worker;
} dp_worker_session_spec_t;

typedef int (*dp_worker_prepare_callback_t)(void *prepare_user,
                                            size_t worker_index);

typedef enum {
    DP_WORKER_SOURCE_ERROR = -1,
    DP_WORKER_SOURCE_IDLE = 0,
    DP_WORKER_SOURCE_READY = 1,
    DP_WORKER_SOURCE_END = 2
} dp_worker_source_result_t;

/* Direct-owned ingress: called only by the permanent owner worker. A READY
 * result returns one contiguous same-session packed32 span. This maps directly
 * to RSS/NIC queue polling and bypasses the software descriptor ring. */
typedef dp_worker_source_result_t (*dp_worker_source_callback_t)(
    void *source_user,
    size_t worker_index,
    size_t *out_session_index,
    const dp_b240_packed_batch32_t **out_batches,
    size_t *out_batch_count,
    void **out_job_user);

/* Plaintext is borrowed only during this call. Bit i of accepted_mask
 * identifies a committed packet at index i. Rejected and unused slots
 * are zeroed. Never infer acceptance from the contents of a slot. */
typedef void (*dp_worker_batch_callback_t)(
    void *callback_user,
    void *job_user,
    size_t worker_index,
    size_t session_index,
    size_t packet_count,
    uint32_t accepted_mask,
    const uint8_t plaintext[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]);

/* Optional once-per-job completion hook. Unlike batch_callback, this is not in
 * the per-batch hot loop and is therefore suitable for worker-local SPSC
 * completion rings. total_packets covers the whole submitted span. */
typedef void (*dp_worker_job_callback_t)(
    void *callback_user,
    void *job_user,
    size_t worker_index,
    size_t session_index,
    size_t accepted,
    size_t total_packets,
    int error_code);

typedef struct {
    size_t worker_count;
    size_t session_count;
    size_t queue_capacity; /* power of two, >= 2 */

    /* Optional arrays of worker_count elements. NULL means defaults. */
    const int *cpu_ids;
    /* When enabled every configured cpu_id must be valid and thread pinning
     * must succeed before the worker publishes readiness. */
    int require_cpu_affinity;
    const dp_b240_prefilter_backend_t *prefilter_backends;
    const dp_b240_gcm_backend_t *gcm_backends;
    const unsigned *prefetch_distances;
    /* Optional Linux NUMA-node preference per worker. Negative values disable
     * binding. Binding occurs on the pinned worker before first-touch. */
    const int *numa_nodes;
    int require_numa_binding;

    int start_paused;
    int enable_safe_simd_opt_in;
    int advise_hugepages;
    int enable_replay_metrics;
    /* CPU-standard gateway guard. Requires an actual SIMD prefilter
     * (Batch16/Batch32) and VAES/VPCLMUL GCM after safe runtime resolution. */
    int require_cpu_accelerated_backends;
    int enable_backend_startup_self_test;

    /* Specialized owner-worker polling loop. Valid only with source_callback.
     * It bypasses descriptor/completion/queue branches while preserving the
     * same immutable session ownership, crypto and replay semantics. */
    int direct_owned_fast_path;

    /* Runs on the already pinned worker after its private crypto contexts and
     * queue/scratch have been first-touched, but before the start gate opens.
     * Useful for NIC-ring registration, NUMA-local ingress setup and tests. */
    dp_worker_prepare_callback_t prepare_callback;
    void *prepare_user;

    dp_worker_source_callback_t source_callback;
    void *source_user;

    dp_worker_batch_callback_t callback;
    void *callback_user;
    dp_worker_job_callback_t job_callback;
    void *job_callback_user;
} dp_worker_pool_config_t;

typedef struct {
    uint64_t thread_cpu_ns;
    uint64_t active_elapsed_ns;
    uint64_t busy_wall_ns;
    uint64_t processed_packets;
    uint64_t service_ns_per_batch_ewma;
    size_t pending_jobs;
} dp_worker_control_sample_t;

typedef struct {
    uint64_t submitted_jobs;
    uint64_t processed_jobs;
    uint64_t processed_packets;
    uint64_t accepted_packets;
    uint64_t rejected_packets;
    uint64_t queue_full_events;
    uint64_t idle_spins;
    uint64_t max_queue_depth;
    uint64_t total_queue_wait_ns;
    uint64_t max_queue_wait_ns;
    uint64_t total_service_ns;
    uint64_t max_service_ns;
    uint64_t min_service_ns;
    uint64_t total_service_jitter_ns;
    uint64_t max_service_jitter_ns;
    uint64_t service_ns_per_batch_ewma;
    uint64_t replay_fast_batch_commits;
    uint64_t replay_fast_consecutive_batch_commits;
    uint64_t replay_fast_forward_batch_commits;
    uint64_t replay_hybrid_batch_commits;
    uint64_t replay_slow_batch_commits;
    uint64_t replay_rejected_lanes;
    uint64_t replay_error_lanes;
    uint64_t replay_total_commit_ns;
    uint64_t replay_max_commit_ns;
    uint64_t thread_cpu_ns;
    uint64_t active_elapsed_ns;
    uint64_t active_start_ns;
    uint64_t active_end_ns;
    uint64_t last_job_end_ns;
    size_t owned_sessions;
    size_t pending_jobs;
    int cpu_id;
    int affinity_ok;
    int numa_node;
    int numa_policy_ok;
    dp_b240_prefilter_backend_t requested_prefilter_backend;
    dp_b240_prefilter_backend_t prefilter_backend; /* resolved */
    dp_b240_gcm_backend_t requested_gcm_backend;
    dp_b240_gcm_backend_t gcm_backend; /* resolved */
    dp_b240_signature_backend_t signature_backend; /* resolved builder */
    dp_b240_dispatch_snapshot_t dispatch;
    int backend_startup_self_test_ok;
    unsigned prefetch_distance;
} dp_worker_runtime_stats_t;

/* Creates worker threads, pins them when cpu_ids are supplied, first-touches
 * worker-local queues/scratch, and initializes every session context on its
 * immutable owner worker. Returns only after all workers are ready. */
int dp_worker_pool_create(dp_worker_pool_t **out_pool,
                          const dp_worker_pool_config_t *config,
                          const dp_worker_session_spec_t *sessions);

/* Releases workers created with start_paused=1. Idempotent. */
void dp_worker_pool_release(dp_worker_pool_t *pool);
/* Releases a paused pool but holds its workers until the absolute
 * CLOCK_MONOTONIC epoch. This lets several independent single-worker pools
 * begin the measured span at one shared control-plane instant. A zero epoch
 * is equivalent to dp_worker_pool_release(). */
void dp_worker_pool_release_at(dp_worker_pool_t *pool,
                               uint64_t monotonic_start_ns);

/* Closes all ingress queues after a finite preloaded run. Workers publish an
 * exact final processing interval when their private queue drains, then park
 * without consuming CPU until destroy. Worker-owned replay/backend statistics
 * remain queryable during this post-drain interval. No further submit is
 * accepted after this call. */
void dp_worker_pool_close_ingress(dp_worker_pool_t *pool);
int dp_worker_pool_wait_drained(const dp_worker_pool_t *pool,
                                uint64_t timeout_ns);

/* Stops workers after queued jobs drain, frees all worker-local crypto state,
 * and destroys the pool. */
void dp_worker_pool_destroy(dp_worker_pool_t *pool);

/* Stable session ownership and lookup. */
size_t dp_worker_pool_session_owner(const dp_worker_pool_t *pool,
                                    size_t session_index);
int dp_worker_pool_find_session(const dp_worker_pool_t *pool,
                                uint64_t session_id,
                                size_t *out_session_index);

/* Zero-copy submit. The caller must keep packets alive and unchanged until an
 * optional completion reaches DONE/INTERNAL_ERROR. SPSC rule: the same ingress
 * producer thread must submit to a given worker queue for the pool lifetime. */
dp_worker_submit_result_t dp_worker_pool_submit_index(
    dp_worker_pool_t *pool,
    size_t session_index,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion,
    void *job_user);

dp_worker_submit_result_t dp_worker_pool_submit_session(
    dp_worker_pool_t *pool,
    uint64_t session_id,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion,
    void *job_user);

/* Span submit amortizes one queue descriptor across consecutive packed32
 * batches belonging to the same session owner. Replay commit remains ordered
 * batch-by-batch. callback, when configured, is invoked once per batch. */
dp_worker_submit_result_t dp_worker_pool_submit_span_index(
    dp_worker_pool_t *pool,
    size_t session_index,
    const dp_b240_packed_batch32_t *batches,
    size_t batch_count,
    dp_worker_completion_t *completion,
    void *job_user);

/* Exact-prefix submit used by the deadline coalescer. packet_count is the
 * valid prefix in the final (and normally only) packed32 buffer, 1..32. */
dp_worker_submit_result_t dp_worker_pool_submit_partial_index(
    dp_worker_pool_t *pool,
    size_t session_index,
    const dp_b240_packed_batch32_t *batch,
    size_t packet_count,
    dp_worker_completion_t *completion,
    void *job_user);

void dp_worker_completion_init(dp_worker_completion_t *completion);
int dp_worker_completion_wait(dp_worker_completion_t *completion,
                              uint64_t timeout_ns);

uint64_t dp_worker_pool_completed_jobs(const dp_worker_pool_t *pool);
int dp_worker_pool_wait_completed(const dp_worker_pool_t *pool,
                                  uint64_t target_jobs,
                                  uint64_t timeout_ns);

int dp_worker_pool_get_stats(const dp_worker_pool_t *pool,
                             size_t worker_index,
                             dp_worker_runtime_stats_t *out_stats);

/* Lightweight control-plane accessor. Unlike dp_worker_pool_get_stats(),
 * this performs one relaxed atomic load and never walks session/replay state. */
uint64_t dp_worker_pool_service_ns_per_batch_ewma(
    const dp_worker_pool_t *pool, size_t worker_index);
size_t dp_worker_pool_pending_jobs(const dp_worker_pool_t *pool,
                                   size_t worker_index);
/* Lightweight rolling-observer sample. This reads only worker atomics and the
 * SPSC queue indices; unlike full stats it never walks session/replay state. */
int dp_worker_pool_get_control_sample(
    const dp_worker_pool_t *pool, size_t worker_index,
    dp_worker_control_sample_t *out_sample);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_WORKER_RUNTIME_H */
