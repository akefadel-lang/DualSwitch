/* DualSwitch CPU-standard gateway composition layer.
 *
 * This wrapper composes the Round 25-28 immutable session/domain runtime with
 * the current CPU-accelerated Batch32 + dual-HMAC + AES-GCM receiver.  It adds
 * a bounded, caller-owned overflow/reinject lane without changing any wire,
 * cryptographic, replay or interop semantics.
 *
 * Producer contract: exactly one ingress producer thread owns each routed
 * worker.  The same thread must call submit and service_overflow for sessions
 * mapped to that worker.  This preserves the underlying SPSC and immutable
 * session-owner invariants.
 */
#ifndef DOUBLEPULSE_DP_CPU_GATEWAY_H
#define DOUBLEPULSE_DP_CPU_GATEWAY_H

#include "dp_domain_runtime.h"
#include "dp_overflow_lane.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dp_cpu_gateway dp_cpu_gateway_t;

typedef enum {
    DP_CPU_GATEWAY_ACCEPTED = 0,
    DP_CPU_GATEWAY_BUFFERED,
    DP_CPU_GATEWAY_EXPIRED,
    DP_CPU_GATEWAY_FULL,
    DP_CPU_GATEWAY_BAD_ARGUMENT,
    DP_CPU_GATEWAY_STOPPED,
    DP_CPU_GATEWAY_WRONG_PRODUCER,
    DP_CPU_GATEWAY_INTERNAL_ERROR
} dp_cpu_gateway_submit_result_t;

typedef struct {
    dp_domain_runtime_config_t runtime;

    /* Fixed-capacity SPSC overflow lane per active worker.  Zero capacity
     * disables buffering and preserves the exact Round 28 submit behavior. */
    size_t overflow_capacity; /* power of two, >=2 when enabled */
    uint64_t overflow_max_bytes; /* zero -> capacity * sizeof(batch32) */
    uint32_t overflow_buffering_wm; /* basis points; zero -> 2500 */
    uint32_t overflow_low_wm;       /* zero -> 5000 */
    uint32_t overflow_high_wm;      /* zero -> 7500 */
    uint32_t overflow_shedding_wm;  /* zero -> 9000 */

    /* A submit ttl of zero uses this value.  Zero here means no deadline.
     * UINT64_MAX passed to submit also explicitly disables a deadline. */
    uint64_t overflow_default_ttl_ns;
    uint32_t overflow_max_reinject_attempts; /* zero -> 8 */
    size_t overflow_auto_reinject_budget;    /* zero -> 1 */

    /* Optional transport-independent packet coalescer. It copies exact
     * 338-byte wire packets into per-session, owner-producer staging slots
     * and flushes through the same immutable worker receiver at widths
     * 1/4/8/16/32. Disabled by default for strict Round 30 compatibility. */
    int enable_dynamic_batching;
    uint64_t dynamic_batch_deadline_ns; /* zero -> 50 us */
    size_t dynamic_slots_per_session;   /* power of two, zero -> 4 */
} dp_cpu_gateway_config_t;

typedef struct {
    size_t total_workers;
    size_t workers_with_sessions;
    size_t affinity_requested_workers;
    size_t affinity_ok_workers;
    size_t numa_requested_workers;
    size_t numa_ok_workers;
    size_t scalar_workers;
    size_t sha_ni_workers;
    size_t batch16_workers;
    size_t batch32_workers;
    size_t openssl_evp_workers;
    size_t vaes_mb16_workers;
    size_t fused_signature_workers;
    size_t explicit_prefilter_fallback_workers;
    size_t explicit_gcm_fallback_workers;
    size_t dispatch_mismatch_workers;
    size_t startup_self_test_ok_workers;
    int all_required_affinity_ok;
    int all_required_numa_ok;
    int all_worker_dispatch_consistent;
    int all_startup_self_tests_ok;
    int cpu_accelerated_ready;
} dp_cpu_gateway_startup_status_t;

typedef struct {
    uint64_t submitted_packets;
    uint64_t completed_packets;
    uint64_t accepted_packets;
    uint64_t rejected_packets;
    uint64_t expired_packets;
    uint64_t blocked_flushes;
    uint64_t flush_width_1;
    uint64_t flush_width_4;
    uint64_t flush_width_8;
    uint64_t flush_width_16;
    uint64_t flush_width_32;
    uint64_t total_coalesce_wait_ns;
    uint64_t max_coalesce_wait_ns;
    size_t staged_packets;
    size_t in_flight_packets;
} dp_cpu_gateway_dynamic_stats_t;

typedef struct {
    uint64_t direct_submits;
    uint64_t buffered_submits;
    uint64_t reinjected_submits;
    uint64_t expired_jobs;
    uint64_t dropped_jobs;
    uint64_t wrong_producer_events;
    uint64_t pending_jobs;
    uint64_t pending_bytes;
    uint64_t max_pending_jobs;
    uint64_t max_pending_bytes;
    dp_overflow_state_t state;
} dp_cpu_gateway_worker_stats_t;

int dp_cpu_gateway_create(dp_cpu_gateway_t **out_gateway,
                          const dp_cpu_gateway_config_t *config,
                          const dp_domain_session_spec_t *sessions);
void dp_cpu_gateway_release(dp_cpu_gateway_t *gateway);

/* Closing is fail-safe: it returns -1 while overflow jobs remain.  The caller
 * must service or explicitly destroy/cancel them before closing ingress. */
int dp_cpu_gateway_close_ingress(dp_cpu_gateway_t *gateway);
int dp_cpu_gateway_wait_drained(const dp_cpu_gateway_t *gateway,
                                uint64_t timeout_ns);
void dp_cpu_gateway_destroy(dp_cpu_gateway_t *gateway);

/* ttl_ns is relative to the current CLOCK_MONOTONIC time.  Zero uses the
 * configured default. UINT64_MAX disables expiry for this job. */
dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_span_index(
    dp_cpu_gateway_t *gateway,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batches,
    size_t batch_count,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns);

/* Exact-prefix submit for one packed32 staging buffer. packet_count is 1..32. */
dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_partial_index(
    dp_cpu_gateway_t *gateway,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batch,
    size_t packet_count,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns);

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_index(
    dp_cpu_gateway_t *gateway,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batch,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns);

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_session(
    dp_cpu_gateway_t *gateway,
    uint64_t session_id,
    const dp_b240_packed_batch32_t *batch,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns);

/* Single-wire-packet ingress for the deadline coalescer. The packet is copied
 * before return, so transport buffers may be reused immediately. BUFFERED
 * means safely staged or accepted by the bounded overflow lane. */
dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_packet_index(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    const uint8_t packet[DP_PACKET_LEN], uint64_t ttl_ns);
dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_packet_session(
    dp_cpu_gateway_t *gateway, uint64_t session_id,
    const uint8_t packet[DP_PACKET_LEN], uint64_t ttl_ns);

/* Flush due coalescer slots. current_ns=0 reads CLOCK_MONOTONIC. force!=0
 * ignores the coalescing deadline but never ignores packet TTL. budget counts
 * session flush attempts; SIZE_MAX services all sessions. */
/* Global scan is intended for a single ingress thread that owns every
 * routed worker (or tests). Multi-producer gateways should use the worker- or
 * session-scoped service functions below to preserve SPSC ownership. */
int dp_cpu_gateway_service_dynamic(dp_cpu_gateway_t *gateway,
                                   uint64_t current_ns, size_t budget,
                                   int force);
int dp_cpu_gateway_service_dynamic_worker(
    dp_cpu_gateway_t *gateway, size_t domain_index, size_t worker_index,
    uint64_t current_ns, size_t budget, int force);
int dp_cpu_gateway_service_dynamic_session(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    uint64_t current_ns, int force);

/* Event-loop timer integration. Returns 1 and the earliest coalescing/packet
 * deadline when an owner-scoped slot is filling, 0 when none is pending, and
 * -1 for invalid or wrong-producer use. */
int dp_cpu_gateway_next_dynamic_deadline_session(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    uint64_t *out_deadline_ns);
int dp_cpu_gateway_next_dynamic_deadline_worker(
    dp_cpu_gateway_t *gateway, size_t domain_index, size_t worker_index,
    uint64_t *out_deadline_ns);

size_t dp_cpu_gateway_pending_dynamic_packets(
    const dp_cpu_gateway_t *gateway);
int dp_cpu_gateway_get_dynamic_stats(
    const dp_cpu_gateway_t *gateway, size_t global_session_index,
    dp_cpu_gateway_dynamic_stats_t *out_stats);

/* Ordered reinject.  The oldest descriptor is retained at the head when the
 * downstream worker is still overloaded, so later jobs cannot overtake it.
 * Returns reinjected job count, or -1 for invalid/wrong-producer use. */
int dp_cpu_gateway_service_overflow(dp_cpu_gateway_t *gateway,
                                    size_t domain_index,
                                    size_t worker_index,
                                    size_t budget);
int dp_cpu_gateway_service_session_overflow(dp_cpu_gateway_t *gateway,
                                            size_t global_session_index,
                                            size_t budget);

size_t dp_cpu_gateway_pending_overflow(const dp_cpu_gateway_t *gateway);
int dp_cpu_gateway_get_worker_stats(const dp_cpu_gateway_t *gateway,
                                    size_t domain_index,
                                    size_t worker_index,
                                    dp_cpu_gateway_worker_stats_t *out_stats);

/* Read-only/delegated control-plane accessors. */
int dp_cpu_gateway_poll_completion(dp_cpu_gateway_t *gateway,
                                   size_t domain_index,
                                   size_t worker_index,
                                   dp_domain_completion_event_t *out_event);
int dp_cpu_gateway_get_capacity_snapshot(
    const dp_cpu_gateway_t *gateway, size_t domain_index,
    dp_domain_capacity_snapshot_t *out_snapshot);
int dp_cpu_gateway_get_domain_worker_stats(
    const dp_cpu_gateway_t *gateway, size_t domain_index,
    size_t worker_index, dp_domain_worker_stats_t *out_stats);

/* Aggregates the immutable worker startup state. This is control-plane only
 * and reports requested vs resolved backends, affinity/NUMA success and
 * builder/receiver dispatch consistency. */
int dp_cpu_gateway_get_startup_status(
    const dp_cpu_gateway_t *gateway,
    dp_cpu_gateway_startup_status_t *out_status);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_CPU_GATEWAY_H */
