#include "dp_host_health.h"

#include <math.h>
#include <string.h>

static uint32_t clamp_ratio_ppm(uint32_t value) {
    return value > DP_HOST_HEALTH_RATIO_SCALE
        ? DP_HOST_HEALTH_RATIO_SCALE : value;
}

static uint32_t ratio_to_ppm(double value) {
    if (!isfinite(value) || value <= 0.0) return 0u;
    if (value >= 1.0) return DP_HOST_HEALTH_RATIO_SCALE;
    return (uint32_t)(value * (double)DP_HOST_HEALTH_RATIO_SCALE + 0.5);
}

static unsigned nonzero_unsigned(unsigned value, unsigned fallback) {
    return value == 0u ? fallback : value;
}

static uint32_t nonzero_ratio(uint32_t value, uint32_t fallback) {
    value = clamp_ratio_ppm(value);
    return value == 0u ? fallback : value;
}

static void account_state_time(dp_host_health_observer_t *observer,
                               uint64_t sample_time_ns) {
    const uint64_t previous = atomic_load_explicit(
        &observer->last_sample_time_ns, memory_order_relaxed);
    if (previous == 0u || sample_time_ns <= previous) return;
    const uint64_t delta = sample_time_ns - previous;
    switch (dp_host_health_state(observer)) {
        case DP_HOST_HEALTH_HEALTHY:
            atomic_fetch_add_explicit(&observer->healthy_time_ns, delta,
                                      memory_order_relaxed);
            break;
        case DP_HOST_HEALTH_DEGRADED:
            atomic_fetch_add_explicit(&observer->degraded_time_ns, delta,
                                      memory_order_relaxed);
            break;
        case DP_HOST_HEALTH_CRITICAL:
            atomic_fetch_add_explicit(&observer->critical_time_ns, delta,
                                      memory_order_relaxed);
            break;
        case DP_HOST_HEALTH_RECOVERING:
            atomic_fetch_add_explicit(&observer->recovering_time_ns, delta,
                                      memory_order_relaxed);
            break;
        default:
            break;
    }
}

static void transition_state(dp_host_health_observer_t *observer,
                             dp_host_health_state_t next) {
    const unsigned current = atomic_load_explicit(
        &observer->state, memory_order_relaxed);
    if (current == (unsigned)next) return;
    atomic_store_explicit(&observer->state, (unsigned)next,
                          memory_order_release);
    atomic_fetch_add_explicit(&observer->state_transitions, 1u,
                              memory_order_relaxed);
}

static void update_state(dp_host_health_observer_t *observer,
                         uint32_t ratio_ppm) {
    const dp_host_health_state_t current = dp_host_health_state(observer);
    const dp_host_health_config_t *config = &observer->config;

    if (ratio_ppm <= config->critical_ratio_ppm) {
        ++observer->critical_streak;
        ++observer->degraded_streak;
        observer->recovery_streak = 0u;
    } else if (ratio_ppm <= config->degraded_ratio_ppm) {
        observer->critical_streak = 0u;
        ++observer->degraded_streak;
        observer->recovery_streak = 0u;
    } else if (ratio_ppm >= config->recovery_ratio_ppm) {
        observer->critical_streak = 0u;
        observer->degraded_streak = 0u;
        ++observer->recovery_streak;
    } else {
        observer->critical_streak = 0u;
        observer->degraded_streak = 0u;
        observer->recovery_streak = 0u;
    }

    if (observer->critical_streak >= config->critical_samples) {
        transition_state(observer, DP_HOST_HEALTH_CRITICAL);
        return;
    }
    if (observer->degraded_streak >= config->degraded_samples &&
        current != DP_HOST_HEALTH_CRITICAL) {
        transition_state(observer, DP_HOST_HEALTH_DEGRADED);
        return;
    }

    if (observer->recovery_streak >= config->recovery_samples) {
        if (current == DP_HOST_HEALTH_DEGRADED ||
            current == DP_HOST_HEALTH_CRITICAL) {
            transition_state(observer, DP_HOST_HEALTH_RECOVERING);
            observer->recovery_streak = 0u;
        } else if (current == DP_HOST_HEALTH_RECOVERING) {
            transition_state(observer, DP_HOST_HEALTH_HEALTHY);
            observer->recovery_streak = 0u;
        }
    }
}

int dp_host_health_init(dp_host_health_observer_t *observer,
                        const dp_host_health_config_t *config) {
    if (!observer || !config || config->allocated_workers == 0u) return -1;
    memset(observer, 0, sizeof(*observer));
    observer->config = *config;
    observer->config.minimum_ratio_ppm = nonzero_ratio(
        config->minimum_ratio_ppm, UINT32_C(350000));
    observer->config.degraded_ratio_ppm = nonzero_ratio(
        config->degraded_ratio_ppm, UINT32_C(750000));
    observer->config.critical_ratio_ppm = nonzero_ratio(
        config->critical_ratio_ppm, UINT32_C(500000));
    observer->config.recovery_ratio_ppm = nonzero_ratio(
        config->recovery_ratio_ppm, UINT32_C(850000));
    observer->config.degraded_samples = nonzero_unsigned(
        config->degraded_samples, 2u);
    observer->config.critical_samples = nonzero_unsigned(
        config->critical_samples, 2u);
    observer->config.recovery_samples = nonzero_unsigned(
        config->recovery_samples, 3u);
    if (observer->config.ewma_shift == 0u) observer->config.ewma_shift = 2u;
    if (observer->config.ewma_shift > 8u) observer->config.ewma_shift = 8u;

    if (observer->config.critical_ratio_ppm >
        observer->config.degraded_ratio_ppm ||
        observer->config.degraded_ratio_ppm >=
        observer->config.recovery_ratio_ppm ||
        observer->config.minimum_ratio_ppm >
        observer->config.recovery_ratio_ppm)
        return -1;

    atomic_init(&observer->ratio_ppm, DP_HOST_HEALTH_RATIO_SCALE);
    atomic_init(&observer->window_effective_cores_milli, 0u);
    atomic_init(&observer->window_expected_cores_milli, 0u);
    atomic_init(&observer->worker_run_ratio_ppm,
                DP_HOST_HEALTH_RATIO_SCALE);
    atomic_init(&observer->state, DP_HOST_HEALTH_HEALTHY);
    atomic_init(&observer->sample_count, 0u);
    atomic_init(&observer->idle_sample_count, 0u);
    atomic_init(&observer->invalid_sample_count, 0u);
    atomic_init(&observer->state_transitions, 0u);
    atomic_init(&observer->healthy_time_ns, 0u);
    atomic_init(&observer->degraded_time_ns, 0u);
    atomic_init(&observer->critical_time_ns, 0u);
    atomic_init(&observer->recovering_time_ns, 0u);
    atomic_init(&observer->last_sample_time_ns, 0u);
    return 0;
}

int dp_host_health_update(dp_host_health_observer_t *observer,
                          const dp_host_health_sample_t *sample) {
    if (!observer || !sample || sample->sample_time_ns == 0u) return -1;

    if (observer->previous_sample_time_ns == 0u) {
        observer->previous_sample_time_ns = sample->sample_time_ns;
        observer->previous_thread_cpu_ns = sample->cumulative_thread_cpu_ns;
        observer->previous_busy_wall_ns =
            sample->cumulative_busy_wall_ns;
        observer->previous_processed_packets =
            sample->cumulative_processed_packets;
        atomic_store_explicit(&observer->last_sample_time_ns,
                              sample->sample_time_ns, memory_order_relaxed);
        return 0;
    }

    /* Invalid or regressed cumulative samples are ignored, not adopted as a
     * new baseline. Adopting them would let one bad control-plane reading
     * hide the next real delta and corrupt state-time accounting. */
    if (sample->sample_time_ns <= observer->previous_sample_time_ns ||
        sample->cumulative_thread_cpu_ns < observer->previous_thread_cpu_ns ||
        sample->cumulative_busy_wall_ns <
            observer->previous_busy_wall_ns ||
        sample->cumulative_processed_packets <
            observer->previous_processed_packets) {
        atomic_fetch_add_explicit(&observer->invalid_sample_count, 1u,
                                  memory_order_relaxed);
        return -1;
    }

    account_state_time(observer, sample->sample_time_ns);
    atomic_store_explicit(&observer->last_sample_time_ns,
                          sample->sample_time_ns, memory_order_relaxed);

    const uint64_t wall_delta =
        sample->sample_time_ns - observer->previous_sample_time_ns;
    const uint64_t cpu_delta =
        sample->cumulative_thread_cpu_ns - observer->previous_thread_cpu_ns;
    const uint64_t active_delta = sample->cumulative_busy_wall_ns -
                                  observer->previous_busy_wall_ns;
    const uint64_t processed_delta = sample->cumulative_processed_packets -
                                     observer->previous_processed_packets;

    observer->previous_sample_time_ns = sample->sample_time_ns;
    observer->previous_thread_cpu_ns = sample->cumulative_thread_cpu_ns;
    observer->previous_busy_wall_ns =
        sample->cumulative_busy_wall_ns;
    observer->previous_processed_packets =
        sample->cumulative_processed_packets;

    if (wall_delta == 0u) {
        atomic_fetch_add_explicit(&observer->invalid_sample_count, 1u,
                                  memory_order_relaxed);
        return -1;
    }

    atomic_fetch_add_explicit(&observer->sample_count, 1u,
                              memory_order_relaxed);

    const double effective_cores = (double)cpu_delta / (double)wall_delta;
    const double expected_cores = (double)active_delta / (double)wall_delta;
    atomic_store_explicit(
        &observer->window_effective_cores_milli,
        effective_cores <= 0.0 ? 0u : (uint64_t)(effective_cores * 1000.0 + 0.5),
        memory_order_relaxed);
    atomic_store_explicit(
        &observer->window_expected_cores_milli,
        expected_cores <= 0.0 ? 0u : (uint64_t)(expected_cores * 1000.0 + 0.5),
        memory_order_relaxed);

    uint32_t raw_ratio_ppm = 0u;
    if (active_delta != 0u && (processed_delta != 0u || sample->pending_jobs != 0u)) {
        raw_ratio_ppm = ratio_to_ppm((double)cpu_delta / (double)active_delta);
    } else if (processed_delta == 0u && sample->pending_jobs == 0u) {
        atomic_fetch_add_explicit(&observer->idle_sample_count, 1u,
                                  memory_order_relaxed);
    }

    const uint32_t frequency_ppm = ratio_to_ppm(
        sample->frequency_capacity_ratio);
    const uint32_t ready_ppm = ratio_to_ppm(sample->host_ready_ratio);
    if (frequency_ppm != 0u &&
        (raw_ratio_ppm == 0u || frequency_ppm < raw_ratio_ppm))
        raw_ratio_ppm = frequency_ppm;
    if (ready_ppm != 0u &&
        (raw_ratio_ppm == 0u || ready_ppm < raw_ratio_ppm))
        raw_ratio_ppm = ready_ppm;

    if (raw_ratio_ppm == 0u) return 0;

    uint32_t previous_ratio = atomic_load_explicit(
        &observer->ratio_ppm, memory_order_relaxed);
    uint32_t next_ratio = raw_ratio_ppm;
    if (observer->config.ewma_shift != 0u) {
        const uint32_t weight = UINT32_C(1) << observer->config.ewma_shift;
        next_ratio = (uint32_t)(((uint64_t)previous_ratio * (weight - 1u) +
                                 raw_ratio_ppm) / weight);
    }
    next_ratio = clamp_ratio_ppm(next_ratio);
    atomic_store_explicit(&observer->ratio_ppm, next_ratio,
                          memory_order_release);
    atomic_store_explicit(&observer->worker_run_ratio_ppm, raw_ratio_ppm,
                          memory_order_relaxed);
    update_state(observer, next_ratio);
    return 1;
}

int dp_host_health_get_snapshot(const dp_host_health_observer_t *observer,
                                dp_host_health_snapshot_t *out_snapshot) {
    if (!observer || !out_snapshot) return -1;
    memset(out_snapshot, 0, sizeof(*out_snapshot));
    out_snapshot->state = dp_host_health_state(observer);
    out_snapshot->health_ratio = (double)dp_host_health_ratio_ppm(observer) /
                                 DP_HOST_HEALTH_RATIO_SCALE;
    out_snapshot->window_effective_cores = (double)atomic_load_explicit(
        &observer->window_effective_cores_milli, memory_order_relaxed) / 1000.0;
    out_snapshot->window_expected_cores = (double)atomic_load_explicit(
        &observer->window_expected_cores_milli, memory_order_relaxed) / 1000.0;
    out_snapshot->worker_run_ratio = (double)atomic_load_explicit(
        &observer->worker_run_ratio_ppm, memory_order_relaxed) /
        DP_HOST_HEALTH_RATIO_SCALE;
    out_snapshot->sample_count = atomic_load_explicit(
        &observer->sample_count, memory_order_relaxed);
    out_snapshot->idle_sample_count = atomic_load_explicit(
        &observer->idle_sample_count, memory_order_relaxed);
    out_snapshot->invalid_sample_count = atomic_load_explicit(
        &observer->invalid_sample_count, memory_order_relaxed);
    out_snapshot->state_transitions = atomic_load_explicit(
        &observer->state_transitions, memory_order_relaxed);
    out_snapshot->healthy_time_ns = atomic_load_explicit(
        &observer->healthy_time_ns, memory_order_relaxed);
    out_snapshot->degraded_time_ns = atomic_load_explicit(
        &observer->degraded_time_ns, memory_order_relaxed);
    out_snapshot->critical_time_ns = atomic_load_explicit(
        &observer->critical_time_ns, memory_order_relaxed);
    out_snapshot->recovering_time_ns = atomic_load_explicit(
        &observer->recovering_time_ns, memory_order_relaxed);
    out_snapshot->last_sample_time_ns = atomic_load_explicit(
        &observer->last_sample_time_ns, memory_order_relaxed);
    return 0;
}

uint32_t dp_host_health_ratio_ppm(
    const dp_host_health_observer_t *observer) {
    if (!observer) return DP_HOST_HEALTH_RATIO_SCALE;
    uint32_t ratio = atomic_load_explicit(&observer->ratio_ppm,
                                          memory_order_acquire);
    if (ratio < observer->config.minimum_ratio_ppm)
        ratio = observer->config.minimum_ratio_ppm;
    return ratio;
}

dp_host_health_state_t dp_host_health_state(
    const dp_host_health_observer_t *observer) {
    if (!observer) return DP_HOST_HEALTH_DISABLED;
    return (dp_host_health_state_t)atomic_load_explicit(
        &observer->state, memory_order_acquire);
}

const char *dp_host_health_state_name(dp_host_health_state_t state) {
    switch (state) {
        case DP_HOST_HEALTH_DISABLED: return "DISABLED";
        case DP_HOST_HEALTH_HEALTHY: return "HEALTHY";
        case DP_HOST_HEALTH_DEGRADED: return "DEGRADED";
        case DP_HOST_HEALTH_CRITICAL: return "CRITICAL";
        case DP_HOST_HEALTH_RECOVERING: return "RECOVERING";
        default: return "UNKNOWN";
    }
}
