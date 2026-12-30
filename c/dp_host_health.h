/* DualSwitch Round 28 rolling host-health observer.
 *
 * This module is control-plane only. It consumes cumulative worker counters
 * and publishes a bounded health ratio through atomics. It never parses,
 * authenticates, decrypts or commits packet/replay state.
 */
#ifndef DOUBLEPULSE_DP_HOST_HEALTH_H
#define DOUBLEPULSE_DP_HOST_HEALTH_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_HOST_HEALTH_RATIO_SCALE UINT32_C(1000000)

typedef enum {
    DP_HOST_HEALTH_DISABLED = 0,
    DP_HOST_HEALTH_HEALTHY = 1,
    DP_HOST_HEALTH_DEGRADED = 2,
    DP_HOST_HEALTH_CRITICAL = 3,
    DP_HOST_HEALTH_RECOVERING = 4
} dp_host_health_state_t;

typedef struct {
    size_t allocated_workers;
    uint32_t minimum_ratio_ppm;       /* admission clamp; default 350000 */
    uint32_t degraded_ratio_ppm;      /* default 750000 */
    uint32_t critical_ratio_ppm;      /* default 500000 */
    uint32_t recovery_ratio_ppm;      /* default 850000 */
    unsigned degraded_samples;        /* consecutive samples; default 2 */
    unsigned critical_samples;        /* consecutive samples; default 2 */
    unsigned recovery_samples;        /* consecutive samples; default 3 */
    unsigned ewma_shift;              /* 2 => 1/4 new sample; max 8 */
} dp_host_health_config_t;

typedef struct {
    uint64_t sample_time_ns;
    uint64_t cumulative_thread_cpu_ns;
    uint64_t cumulative_busy_wall_ns;
    uint64_t cumulative_processed_packets;
    uint64_t pending_jobs;
    double frequency_capacity_ratio; /* 0 means unavailable */
    double host_ready_ratio;          /* 0 means unavailable */
} dp_host_health_sample_t;

typedef struct {
    dp_host_health_state_t state;
    double health_ratio;
    double window_effective_cores;
    double window_expected_cores;
    double worker_run_ratio;
    uint64_t sample_count;
    uint64_t idle_sample_count;
    uint64_t invalid_sample_count;
    uint64_t state_transitions;
    uint64_t healthy_time_ns;
    uint64_t degraded_time_ns;
    uint64_t critical_time_ns;
    uint64_t recovering_time_ns;
    uint64_t last_sample_time_ns;
} dp_host_health_snapshot_t;

typedef struct {
    dp_host_health_config_t config;

    _Atomic uint32_t ratio_ppm;
    _Atomic uint64_t window_effective_cores_milli;
    _Atomic uint64_t window_expected_cores_milli;
    _Atomic uint32_t worker_run_ratio_ppm;
    _Atomic unsigned state;
    _Atomic uint64_t sample_count;
    _Atomic uint64_t idle_sample_count;
    _Atomic uint64_t invalid_sample_count;
    _Atomic uint64_t state_transitions;
    _Atomic uint64_t healthy_time_ns;
    _Atomic uint64_t degraded_time_ns;
    _Atomic uint64_t critical_time_ns;
    _Atomic uint64_t recovering_time_ns;
    _Atomic uint64_t last_sample_time_ns;

    /* Single-writer fields used only by the control-plane sampler. */
    uint64_t previous_sample_time_ns;
    uint64_t previous_thread_cpu_ns;
    uint64_t previous_busy_wall_ns;
    uint64_t previous_processed_packets;
    unsigned degraded_streak;
    unsigned critical_streak;
    unsigned recovery_streak;
} dp_host_health_observer_t;

int dp_host_health_init(dp_host_health_observer_t *observer,
                        const dp_host_health_config_t *config);
int dp_host_health_update(dp_host_health_observer_t *observer,
                          const dp_host_health_sample_t *sample);
int dp_host_health_get_snapshot(const dp_host_health_observer_t *observer,
                                dp_host_health_snapshot_t *out_snapshot);
uint32_t dp_host_health_ratio_ppm(
    const dp_host_health_observer_t *observer);
dp_host_health_state_t dp_host_health_state(
    const dp_host_health_observer_t *observer);
const char *dp_host_health_state_name(dp_host_health_state_t state);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_HOST_HEALTH_H */
