/* DualSwitch Round 25-28 NUMA-domain/session-affinity runtime.
 *
 * Control-plane only: the 338-byte wire format and all cryptographic/replay
 * semantics remain unchanged. Each physical worker is implemented as a
 * single-worker dp_worker_pool and owns only the sessions routed to it.
 * Consequently the hot path has no cross-worker session table, replay state,
 * ingress queue or completion queue.
 */
#ifndef DOUBLEPULSE_DP_DOMAIN_RUNTIME_H
#define DOUBLEPULSE_DP_DOMAIN_RUNTIME_H

#include "dp_worker_runtime.h"
#include "dp_host_health.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_DOMAIN_AUTO ((size_t)-1)
#define DP_DOMAIN_WORKER_AUTO ((size_t)-1)
#define DP_DOMAIN_RECOMMENDED_WORKERS_PER_MEMORY_DOMAIN 6u
#define DP_DOMAIN_RUNTIME_CACHELINE 64u

typedef struct dp_domain_runtime dp_domain_runtime_t;

typedef struct {
    uint32_t domain_id;
    size_t worker_count;
    const int *cpu_ids; /* worker_count entries; NULL permits no pinning. */
    size_t max_active_workers; /* 0 -> recommended cap (6). */
    int numa_node; /* valid when enable_numa_binding is non-zero */
    int enable_numa_binding;
    int require_numa_binding; /* fail create when Linux binding is unavailable */
} dp_domain_spec_t;

typedef struct {
    dp_b240_session_config_t config;
    size_t domain_index; /* DP_DOMAIN_AUTO uses stable session hashing. */
    size_t worker_index; /* DP_DOMAIN_WORKER_AUTO balances within the domain. */
    /* Relative expected work for this session. Zero means one unit. The value
     * is control-plane metadata only and never affects wire or crypto state. */
    uint32_t estimated_load_units;
} dp_domain_session_spec_t;

typedef struct {
    double frequency_capacity_ratio; /* APERF/MPERF or equivalent; 0 unknown */
    double host_ready_ratio; /* external host CPU-ready share; 0 unknown */
} dp_domain_external_capacity_sample_t;

/* When automatic sampling is enabled this callback runs on the observer
 * thread. The callback must be non-blocking enough for the selected interval
 * and safe against any explicit dp_domain_runtime_sample_health() calls. */
typedef int (*dp_domain_external_capacity_callback_t)(
    void *user, size_t domain_index,
    dp_domain_external_capacity_sample_t *out_sample);

typedef struct {
    size_t domain_count;
    const dp_domain_spec_t *domains;
    size_t session_count;
    size_t ingress_capacity;    /* power of two, >=2; per worker */
    size_t completion_capacity; /* power of two, >=2; per worker */
    int start_paused;
    int require_cpu_affinity;
    int require_cpu_accelerated_backends;
    int enable_backend_startup_self_test;
    int enable_safe_simd_opt_in;
    int advise_hugepages;
    const dp_b240_prefilter_backend_t *worker_prefilter_backends;
    const dp_b240_gcm_backend_t *worker_gcm_backends;
    const unsigned *worker_prefetch_distances;
    /* Relative capacity per flattened worker. Zero means one unit. Session
     * weights are divided by these values during immutable route creation. */
    const uint32_t *worker_capacity_units;
    /* Optional conservative calibrated service cost per worker. Zero entries use the
     * runtime EWMA and then admission_default_service_ns_per_batch. */
    const uint64_t *worker_service_ns_per_batch;
    /* Optional early admission gate. Zero/100 disables the advisory gate and
     * leaves only the exact queue-full check. */
    unsigned admission_high_water_percent;
    /* Predictive work-aware admission thresholds. Zero disables the
     * corresponding threshold. Queue wait is predicted from queued batch32
     * units, service-rate EWMA and the arrival-rate forecast horizon. */
    uint64_t admission_soft_queue_wait_ns;
    uint64_t admission_hard_queue_wait_ns;
    uint64_t admission_recovery_queue_wait_ns;
    uint64_t admission_forecast_horizon_ns;
    uint64_t admission_default_service_ns_per_batch;
    int enable_replay_jitter_metrics;
    dp_domain_external_capacity_callback_t external_capacity_callback;
    void *external_capacity_user;
    /* Round 28 rolling host-health observer. Disabled by default for strict
     * Round 27 compatibility. Manual samples remain control-plane only. */
    int enable_host_health_observer;
    int enable_host_health_auto_sample;
    uint64_t host_health_sample_interval_ns; /* zero -> 500 ms */
    dp_host_health_config_t host_health_config;
    /* Shared future CLOCK_MONOTONIC release delay. Zero uses 2 ms. UINT64_MAX
     * explicitly disables epoch synchronization for A/B diagnostics. */
    uint64_t synchronized_start_delay_ns;
} dp_domain_runtime_config_t;

typedef struct {
    void *job_user;
    size_t global_session_index;
    size_t accepted;
    size_t rejected;
    uint32_t domain_index;
    uint32_t worker_index;
    int error_code;
} dp_domain_completion_event_t;

typedef struct {
    size_t domain_index;
    size_t worker_index;
    size_t global_worker_index;
    size_t local_session_count;
    uint64_t completion_events;
    uint64_t completion_backpressure_spins;
    uint64_t assigned_load_units;
    uint32_t capacity_units;
    uint64_t queued_batch_units;
    uint64_t queued_load_units;
    uint64_t predicted_queue_wait_ns;
    uint64_t forecast_queue_wait_ns;
    uint64_t max_predicted_queue_wait_ns;
    uint64_t max_forecast_queue_wait_ns;
    uint64_t arrival_ns_per_batch_ewma;
    uint64_t calibrated_service_ns_per_batch;
    uint64_t base_service_ns_per_batch;
    uint64_t risk_adjusted_service_ns_per_batch;
    uint64_t soft_overload_events;
    uint64_t hard_overload_events;
    uint64_t overload_recovery_events;
    uint64_t health_soft_overload_events;
    uint64_t health_hard_overload_events;
    int overload_active;
    dp_worker_runtime_stats_t worker;
} dp_domain_worker_stats_t;

typedef struct {
    size_t domain_index;
    uint32_t domain_id;
    size_t worker_count;
    size_t local_session_count;
    uint64_t assigned_load_units;
    uint64_t processed_packets;
    uint64_t pending_jobs;
    uint64_t queued_batch_units;
    uint64_t queued_load_units;
    uint64_t total_queue_capacity;
    uint64_t sum_max_queue_depth;
    uint64_t max_queue_wait_ns;
    uint64_t max_service_jitter_ns;
    uint64_t max_predicted_queue_wait_ns;
    uint64_t max_forecast_queue_wait_ns;
    uint64_t soft_overload_events;
    uint64_t hard_overload_events;
    uint64_t overload_recovery_events;
    uint64_t health_soft_overload_events;
    uint64_t health_hard_overload_events;
    uint64_t max_base_service_ns_per_batch;
    uint64_t max_risk_adjusted_service_ns_per_batch;
    uint64_t replay_fast_batch_commits;
    uint64_t replay_fast_consecutive_batch_commits;
    uint64_t replay_fast_forward_batch_commits;
    uint64_t replay_hybrid_batch_commits;
    uint64_t replay_slow_batch_commits;
    uint64_t replay_rejected_lanes;
    uint64_t replay_error_lanes;
    uint64_t replay_total_commit_ns;
    uint64_t replay_max_commit_ns;
    uint64_t start_skew_ns;
    uint64_t finish_skew_ns;
    uint64_t active_span_ns;
    uint64_t active_elapsed_sum_ns;
    uint64_t thread_cpu_ns;
    double effective_cores;
    double active_concurrency;
    double observed_gbps;
    double gbps_per_effective_core;
    double queue_utilization;
    double max_queue_utilization;
    double allocated_worker_cpu_utilization;
    double guest_visible_cpu_share;
    double worker_run_ratio;
    double frequency_capacity_ratio;
    double host_ready_ratio;
    dp_host_health_state_t health_state;
    double health_ratio;
    double window_effective_cores;
    double window_expected_cores;
    double window_worker_run_ratio;
    uint64_t health_sample_count;
    uint64_t health_idle_sample_count;
    uint64_t health_invalid_sample_count;
    uint64_t health_state_transitions;
    uint64_t health_healthy_time_ns;
    uint64_t health_degraded_time_ns;
    uint64_t health_critical_time_ns;
    uint64_t health_recovering_time_ns;
    /* Deprecated Round 26 alias for allocated_worker_cpu_utilization. */
    double cpu_capacity_utilization;
    double projected_cpu_ceiling_gbps;
    double load_cv; /* planned normalized session-load CV */
    double processed_load_cv; /* observed packet-load CV */
} dp_domain_capacity_snapshot_t;

int dp_domain_runtime_create(dp_domain_runtime_t **out_runtime,
                             const dp_domain_runtime_config_t *config,
                             const dp_domain_session_spec_t *sessions);
void dp_domain_runtime_release(dp_domain_runtime_t *runtime);
void dp_domain_runtime_close_ingress(dp_domain_runtime_t *runtime);
int dp_domain_runtime_wait_drained(const dp_domain_runtime_t *runtime,
                                   uint64_t timeout_ns);
void dp_domain_runtime_destroy(dp_domain_runtime_t *runtime);

size_t dp_domain_runtime_worker_count(const dp_domain_runtime_t *runtime);
int dp_domain_runtime_find_session(const dp_domain_runtime_t *runtime,
                                   uint64_t session_id,
                                   size_t *out_global_session_index);
int dp_domain_runtime_session_route(const dp_domain_runtime_t *runtime,
                                    size_t global_session_index,
                                    size_t *out_domain_index,
                                    size_t *out_worker_index,
                                    size_t *out_local_session_index);

dp_worker_submit_result_t dp_domain_runtime_submit_index(
    dp_domain_runtime_t *runtime,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion,
    void *job_user);

dp_worker_submit_result_t dp_domain_runtime_submit_span_index(
    dp_domain_runtime_t *runtime,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batches,
    size_t batch_count,
    dp_worker_completion_t *completion,
    void *job_user);

/* Exact-prefix packed submit for the dynamic batch scheduler. */
dp_worker_submit_result_t dp_domain_runtime_submit_partial_index(
    dp_domain_runtime_t *runtime,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batch,
    size_t packet_count,
    dp_worker_completion_t *completion,
    void *job_user);

dp_worker_submit_result_t dp_domain_runtime_submit_session(
    dp_domain_runtime_t *runtime,
    uint64_t session_id,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion,
    void *job_user);

/* Each worker is the sole producer of its completion ring. The control plane
 * is the sole consumer. Returns 1 when an event was read, 0 when empty and -1
 * for invalid arguments. No accepted event is silently dropped: a full ring
 * applies backpressure to that worker until the consumer advances it. */
int dp_domain_runtime_poll_completion(dp_domain_runtime_t *runtime,
                                      size_t domain_index,
                                      size_t worker_index,
                                      dp_domain_completion_event_t *out_event);

int dp_domain_runtime_get_worker_stats(const dp_domain_runtime_t *runtime,
                                       size_t domain_index,
                                       size_t worker_index,
                                       dp_domain_worker_stats_t *out_stats);

/* Aggregates jitter, load distribution, throughput and queue headroom for one
 * memory domain. It is a control-plane snapshot and never runs in hot path. */
int dp_domain_runtime_get_capacity_snapshot(
    const dp_domain_runtime_t *runtime,
    size_t domain_index,
    dp_domain_capacity_snapshot_t *out_snapshot);

/* Round 28 control-plane health APIs. observe_health_sample accepts cumulative
 * counters from an external sampler; sample_health gathers the same counters
 * from the runtime's lightweight worker accessors. Neither enters packet or
 * replay hot paths. */
int dp_domain_runtime_observe_health_sample(
    dp_domain_runtime_t *runtime, size_t domain_index,
    const dp_host_health_sample_t *sample);
int dp_domain_runtime_sample_health(dp_domain_runtime_t *runtime,
                                    size_t domain_index);
int dp_domain_runtime_get_health_snapshot(
    const dp_domain_runtime_t *runtime, size_t domain_index,
    dp_host_health_snapshot_t *out_snapshot);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_DOMAIN_RUNTIME_H */
