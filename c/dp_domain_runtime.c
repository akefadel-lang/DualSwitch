#define _GNU_SOURCE
#include "dp_domain_runtime.h"

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

typedef struct {
    _Alignas(DP_DOMAIN_RUNTIME_CACHELINE) _Atomic size_t value;
    unsigned char padding[DP_DOMAIN_RUNTIME_CACHELINE - sizeof(_Atomic size_t)];
} dp_domain_atomic_size_t;

typedef struct {
    dp_domain_atomic_size_t head;
    dp_domain_atomic_size_t tail;
    dp_domain_completion_event_t *entries;
    size_t capacity;
    size_t mask;
} dp_domain_completion_ring_t;

typedef struct {
    uint64_t key;
    uint32_t global_session_index;
    uint8_t used;
    uint8_t padding[3];
} dp_domain_session_map_entry_t;

typedef struct {
    uint64_t session_id;
    size_t flat_worker_index;
    size_t local_session_index;
    uint32_t load_units;
} dp_domain_route_t;

typedef struct dp_domain_worker {
    struct dp_domain_runtime *runtime;
    size_t domain_index;
    size_t worker_index;
    size_t flat_index;
    int cpu_id;
    dp_b240_prefilter_backend_t prefilter_backend;
    dp_b240_gcm_backend_t gcm_backend;
    unsigned prefetch_distance;
    uint32_t capacity_units;
    uint64_t assigned_load_units;
    uint64_t calibrated_service_ns_per_batch;
    _Atomic uint64_t queued_batch_units;
    _Atomic uint64_t queued_load_units;
    _Atomic uint64_t last_submit_ns;
    _Atomic uint64_t arrival_ns_per_batch_ewma;
    _Atomic uint64_t predicted_queue_wait_ns;
    _Atomic uint64_t forecast_queue_wait_ns;
    _Atomic uint64_t max_predicted_queue_wait_ns;
    _Atomic uint64_t max_forecast_queue_wait_ns;
    _Atomic uint64_t soft_overload_events;
    _Atomic uint64_t hard_overload_events;
    _Atomic uint64_t overload_recovery_events;
    _Atomic uint64_t health_soft_overload_events;
    _Atomic uint64_t health_hard_overload_events;
    _Atomic unsigned overload_active;
    dp_worker_pool_t *pool;
    dp_worker_session_spec_t *local_specs;
    size_t *local_to_global;
    size_t local_session_count;
    dp_domain_completion_ring_t completion_ring;
    _Atomic uint64_t completion_events;
    _Atomic uint64_t completion_backpressure_spins;
} dp_domain_worker_t;

typedef struct {
    uint32_t domain_id;
    size_t first_worker;
    size_t worker_count;
    dp_host_health_observer_t health;
} dp_domain_state_t;

struct dp_domain_runtime {
    dp_domain_runtime_config_t config;
    dp_domain_state_t *domains;
    dp_domain_worker_t *workers;
    size_t worker_count;
    dp_domain_route_t *routes;
    dp_domain_session_map_entry_t *session_map;
    size_t session_map_capacity;
    int released;
    pthread_t health_thread;
    pthread_mutex_t health_mutex;
    int health_mutex_initialized;
    _Atomic unsigned health_stop;
    _Atomic unsigned health_thread_started;
};

static int is_power_of_two(size_t value) {
    return value >= 2u && (value & (value - 1u)) == 0u;
}

static size_t next_power_of_two(size_t value) {
    size_t result = 2u;
    while (result < value && result <= SIZE_MAX / 2u) result <<= 1u;
    return result;
}

static uint64_t mix64(uint64_t value) {
    value ^= value >> 30u;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27u;
    value *= UINT64_C(0x94d049bb133111eb);
    value ^= value >> 31u;
    return value;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint32_t nonzero_u32(uint32_t value) {
    return value == 0u ? 1u : value;
}

static uint64_t saturating_add_u64(uint64_t left, uint64_t right) {
    return left > UINT64_MAX - right ? UINT64_MAX : left + right;
}

static uint64_t saturating_mul_u64(uint64_t left, uint64_t right) {
    if (left == 0u || right == 0u) return 0u;
    return left > UINT64_MAX / right ? UINT64_MAX : left * right;
}

static void atomic_max_u64(_Atomic uint64_t *target, uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    while (current < value &&
           !atomic_compare_exchange_weak_explicit(
               target, &current, value, memory_order_relaxed,
               memory_order_relaxed)) {}
}

static void atomic_sub_saturating_u64(_Atomic uint64_t *target,
                                      uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    for (;;) {
        const uint64_t next = current > value ? current - value : 0u;
        if (atomic_compare_exchange_weak_explicit(
                target, &current, next, memory_order_relaxed,
                memory_order_relaxed))
            return;
    }
}

static uint64_t worker_base_service_ns_per_batch(
    const dp_domain_runtime_t *runtime, const dp_domain_worker_t *worker,
    uint64_t observed_service_ns_per_batch) {
    uint64_t service_ns = observed_service_ns_per_batch;
    if (worker->calibrated_service_ns_per_batch > service_ns)
        service_ns = worker->calibrated_service_ns_per_batch;
    if (runtime->config.admission_default_service_ns_per_batch > service_ns)
        service_ns = runtime->config.admission_default_service_ns_per_batch;
    return service_ns == 0u ? UINT64_C(9000) : service_ns;
}

static uint64_t worker_service_ns_per_batch(
    const dp_domain_runtime_t *runtime, const dp_domain_worker_t *worker,
    uint64_t observed_service_ns_per_batch) {
    const uint64_t base = worker_base_service_ns_per_batch(
        runtime, worker, observed_service_ns_per_batch);
    if (!runtime->config.enable_host_health_observer) return base;
    const dp_domain_state_t *domain = &runtime->domains[worker->domain_index];
    const uint32_t ratio_ppm = dp_host_health_ratio_ppm(&domain->health);
    if (ratio_ppm >= DP_HOST_HEALTH_RATIO_SCALE) return base;
    const uint64_t scaled = saturating_mul_u64(
        base, DP_HOST_HEALTH_RATIO_SCALE);
    if (scaled == UINT64_MAX || scaled > UINT64_MAX - ratio_ppm + 1u)
        return UINT64_MAX;
    return (scaled + ratio_ppm - 1u) / ratio_ppm;
}

static uint64_t forecast_queue_wait_ns(
    const dp_domain_runtime_t *runtime, const dp_domain_worker_t *worker,
    uint64_t queued_batches, uint64_t service_ns_per_batch) {
    uint64_t forecast_batches = queued_batches;
    const uint64_t horizon = runtime->config.admission_forecast_horizon_ns;
    const uint64_t arrival_ns = atomic_load_explicit(
        &worker->arrival_ns_per_batch_ewma, memory_order_relaxed);
    if (horizon != 0u && arrival_ns != 0u &&
        arrival_ns < service_ns_per_batch) {
        const uint64_t arrivals = horizon / arrival_ns;
        const uint64_t services = horizon / service_ns_per_batch;
        if (arrivals > services) {
            const uint64_t growth = arrivals - services;
            forecast_batches = forecast_batches > UINT64_MAX - growth
                ? UINT64_MAX : forecast_batches + growth;
        }
    }
    return saturating_mul_u64(forecast_batches, service_ns_per_batch);
}

static int normalized_load_less(uint64_t left_load, uint32_t left_capacity,
                                uint64_t right_load, uint32_t right_capacity) {
#if defined(__SIZEOF_INT128__)
    const __uint128_t left = (__uint128_t)left_load * right_capacity;
    const __uint128_t right = (__uint128_t)right_load * left_capacity;
    return left < right;
#else
    const long double left = (long double)left_load / left_capacity;
    const long double right = (long double)right_load / right_capacity;
    return left < right;
#endif
}

static void cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    _mm_pause();
#else
    sched_yield();
#endif
}

static int completion_ring_init(dp_domain_completion_ring_t *ring,
                                size_t capacity) {
    if (!ring || !is_power_of_two(capacity)) return -1;
    memset(ring, 0, sizeof(*ring));
    if (posix_memalign((void **)&ring->entries, DP_DOMAIN_RUNTIME_CACHELINE,
                       capacity * sizeof(*ring->entries)) != 0)
        return -1;
    memset(ring->entries, 0, capacity * sizeof(*ring->entries));
    ring->capacity = capacity;
    ring->mask = capacity - 1u;
    atomic_init(&ring->head.value, 0u);
    atomic_init(&ring->tail.value, 0u);
    return 0;
}

static void completion_ring_destroy(dp_domain_completion_ring_t *ring) {
    if (!ring) return;
    free(ring->entries);
    memset(ring, 0, sizeof(*ring));
}

static void completion_ring_push(dp_domain_worker_t *worker,
                                 const dp_domain_completion_event_t *event) {
    dp_domain_completion_ring_t *ring = &worker->completion_ring;
    uint64_t spins = 0u;
    for (;;) {
        const size_t head = atomic_load_explicit(&ring->head.value,
                                                 memory_order_relaxed);
        const size_t tail = atomic_load_explicit(&ring->tail.value,
                                                 memory_order_acquire);
        if (head - tail < ring->capacity) {
            ring->entries[head & ring->mask] = *event;
            atomic_store_explicit(&ring->head.value, head + 1u,
                                  memory_order_release);
            atomic_fetch_add_explicit(&worker->completion_events, 1u,
                                      memory_order_relaxed);
            if (spins != 0u)
                atomic_fetch_add_explicit(
                    &worker->completion_backpressure_spins, spins,
                    memory_order_relaxed);
            return;
        }
        ++spins;
        if ((spins & 1023u) == 0u) sched_yield();
        else cpu_relax();
    }
}

static int completion_ring_pop(dp_domain_completion_ring_t *ring,
                               dp_domain_completion_event_t *out_event) {
    const size_t tail = atomic_load_explicit(&ring->tail.value,
                                             memory_order_relaxed);
    const size_t head = atomic_load_explicit(&ring->head.value,
                                             memory_order_acquire);
    if (tail == head) return 0;
    *out_event = ring->entries[tail & ring->mask];
    atomic_store_explicit(&ring->tail.value, tail + 1u, memory_order_release);
    return 1;
}

static void domain_job_callback(
    void *callback_user, void *job_user, size_t worker_index,
    size_t local_session_index, size_t accepted, size_t total_packets,
    int error_code) {
    (void)worker_index;
    dp_domain_worker_t *worker = (dp_domain_worker_t *)callback_user;
    if (!worker || local_session_index >= worker->local_session_count) return;
    const uint64_t completed_batches =
        total_packets / DP_B240_BATCH_WIDTH;
    atomic_sub_saturating_u64(&worker->queued_batch_units,
                              completed_batches);
    const size_t global_session = worker->local_to_global[local_session_index];
    const uint64_t load_units =
        worker->runtime->routes[global_session].load_units;
    atomic_sub_saturating_u64(
        &worker->queued_load_units,
        saturating_mul_u64(completed_batches, load_units));
    const uint64_t observed_service_ns =
        dp_worker_pool_service_ns_per_batch_ewma(worker->pool, 0u);
    const uint64_t service_ns = worker_service_ns_per_batch(
        worker->runtime, worker, observed_service_ns);
    const uint64_t remaining_batches = atomic_load_explicit(
        &worker->queued_batch_units, memory_order_relaxed);
    atomic_store_explicit(
        &worker->predicted_queue_wait_ns,
        saturating_mul_u64(remaining_batches, service_ns),
        memory_order_relaxed);
    const uint64_t remaining_forecast = forecast_queue_wait_ns(
        worker->runtime, worker, remaining_batches, service_ns);
    atomic_store_explicit(&worker->forecast_queue_wait_ns,
                          remaining_forecast, memory_order_relaxed);
    atomic_max_u64(&worker->max_predicted_queue_wait_ns,
                   saturating_mul_u64(remaining_batches, service_ns));
    atomic_max_u64(&worker->max_forecast_queue_wait_ns, remaining_forecast);
    dp_domain_completion_event_t event;
    memset(&event, 0, sizeof(event));
    event.job_user = job_user;
    event.global_session_index = global_session;
    event.accepted = accepted;
    event.rejected = total_packets - accepted;
    event.domain_index = (uint32_t)worker->domain_index;
    event.worker_index = (uint32_t)worker->worker_index;
    event.error_code = error_code;
    completion_ring_push(worker, &event);
}

static int build_session_map(dp_domain_runtime_t *runtime) {
    const size_t capacity = next_power_of_two(runtime->config.session_count * 2u);
    runtime->session_map = calloc(capacity, sizeof(*runtime->session_map));
    if (!runtime->session_map) return -1;
    runtime->session_map_capacity = capacity;
    for (size_t i = 0; i < runtime->config.session_count; ++i) {
        const uint64_t key = runtime->routes[i].session_id;
        size_t slot = (size_t)mix64(key) & (capacity - 1u);
        while (runtime->session_map[slot].used) {
            if (runtime->session_map[slot].key == key) return -1;
            slot = (slot + 1u) & (capacity - 1u);
        }
        runtime->session_map[slot].used = 1u;
        runtime->session_map[slot].key = key;
        runtime->session_map[slot].global_session_index = (uint32_t)i;
    }
    return 0;
}

static size_t domain_active_workers(const dp_domain_spec_t *domain) {
    size_t cap = domain->max_active_workers;
    if (cap == 0u) cap = DP_DOMAIN_RECOMMENDED_WORKERS_PER_MEMORY_DOMAIN;
    return domain->worker_count < cap ? domain->worker_count : cap;
}

static int select_route(const dp_domain_runtime_t *runtime,
                        const dp_domain_session_spec_t *session,
                        const uint64_t *worker_loads,
                        uint32_t load_units,
                        size_t *out_flat_worker) {
    size_t first = 0u;
    size_t count = runtime->worker_count;
    if (session->domain_index != DP_DOMAIN_AUTO) {
        if (session->domain_index >= runtime->config.domain_count) return -1;
        const dp_domain_state_t *domain = &runtime->domains[session->domain_index];
        first = domain->first_worker;
        count = domain->worker_count;
        if (session->worker_index != DP_DOMAIN_WORKER_AUTO) {
            if (session->worker_index >= count) return -1;
            *out_flat_worker = first + session->worker_index;
            return 0;
        }
    } else if (session->worker_index != DP_DOMAIN_WORKER_AUTO) {
        return -1;
    }

    const size_t start_offset = (size_t)mix64(session->config.session_id) % count;
    size_t best = first + start_offset;
    for (size_t offset = 1u; offset < count; ++offset) {
        const size_t candidate = first + ((start_offset + offset) % count);
        const uint64_t candidate_after = worker_loads[candidate] + load_units;
        const uint64_t best_after = worker_loads[best] + load_units;
        const uint32_t candidate_capacity = runtime->workers[candidate].capacity_units;
        const uint32_t best_capacity = runtime->workers[best].capacity_units;
        const int after_less = normalized_load_less(
            candidate_after, candidate_capacity, best_after, best_capacity);
        const int after_equal = !after_less && !normalized_load_less(
            best_after, best_capacity, candidate_after, candidate_capacity);
        const int current_less = normalized_load_less(
            worker_loads[candidate], candidate_capacity,
            worker_loads[best], best_capacity);
        if (after_less || (after_equal && current_less)) best = candidate;
    }
    *out_flat_worker = best;
    return 0;
}

int dp_domain_runtime_observe_health_sample(
    dp_domain_runtime_t *runtime, size_t domain_index,
    const dp_host_health_sample_t *sample) {
    if (!runtime || !sample || !runtime->config.enable_host_health_observer ||
        domain_index >= runtime->config.domain_count)
        return -1;
    if (runtime->health_mutex_initialized)
        pthread_mutex_lock(&runtime->health_mutex);
    const int rc = dp_host_health_update(
        &runtime->domains[domain_index].health, sample);
    if (runtime->health_mutex_initialized)
        pthread_mutex_unlock(&runtime->health_mutex);
    return rc;
}

int dp_domain_runtime_sample_health(dp_domain_runtime_t *runtime,
                                    size_t domain_index) {
    if (!runtime || !runtime->config.enable_host_health_observer ||
        domain_index >= runtime->config.domain_count)
        return -1;
    const dp_domain_state_t *domain = &runtime->domains[domain_index];
    dp_host_health_sample_t sample;
    memset(&sample, 0, sizeof(sample));
    sample.sample_time_ns = now_ns();
    if (sample.sample_time_ns == 0u) return -1;

    for (size_t w = 0; w < domain->worker_count; ++w) {
        const dp_domain_worker_t *worker =
            &runtime->workers[domain->first_worker + w];
        if (!worker->pool) continue;
        dp_worker_control_sample_t control;
        if (dp_worker_pool_get_control_sample(worker->pool, 0u,
                                              &control) != 0)
            return -1;
        sample.cumulative_thread_cpu_ns = saturating_add_u64(
            sample.cumulative_thread_cpu_ns, control.thread_cpu_ns);
        sample.cumulative_busy_wall_ns = saturating_add_u64(
            sample.cumulative_busy_wall_ns, control.busy_wall_ns);
        sample.cumulative_processed_packets = saturating_add_u64(
            sample.cumulative_processed_packets, control.processed_packets);
        sample.pending_jobs = saturating_add_u64(
            sample.pending_jobs, control.pending_jobs);
    }

    if (runtime->config.external_capacity_callback) {
        dp_domain_external_capacity_sample_t external;
        memset(&external, 0, sizeof(external));
        if (runtime->config.external_capacity_callback(
                runtime->config.external_capacity_user, domain_index,
                &external) == 0) {
            sample.frequency_capacity_ratio =
                external.frequency_capacity_ratio;
            sample.host_ready_ratio = external.host_ready_ratio;
        }
    }
    return dp_domain_runtime_observe_health_sample(
        runtime, domain_index, &sample);
}

int dp_domain_runtime_get_health_snapshot(
    const dp_domain_runtime_t *runtime, size_t domain_index,
    dp_host_health_snapshot_t *out_snapshot) {
    if (!runtime || !out_snapshot ||
        !runtime->config.enable_host_health_observer ||
        domain_index >= runtime->config.domain_count)
        return -1;
    return dp_host_health_get_snapshot(
        &runtime->domains[domain_index].health, out_snapshot);
}

static int health_wait_interruptible(dp_domain_runtime_t *runtime,
                                     uint64_t interval_ns) {
    /* Bound shutdown latency even when an operator configures a multi-second
     * or multi-minute sample interval. The observer is control-plane code;
     * a 50 ms stop poll has no packet-path cost. */
    const uint64_t maximum_slice_ns = UINT64_C(50000000);
    uint64_t remaining_ns = interval_ns;
    while (remaining_ns != 0u) {
        if (atomic_load_explicit(&runtime->health_stop,
                                 memory_order_acquire))
            return 1;
        const uint64_t slice_ns = remaining_ns < maximum_slice_ns
            ? remaining_ns : maximum_slice_ns;
        struct timespec delay;
        delay.tv_sec = (time_t)(slice_ns / UINT64_C(1000000000));
        delay.tv_nsec = (long)(slice_ns % UINT64_C(1000000000));
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
            if (atomic_load_explicit(&runtime->health_stop,
                                     memory_order_acquire))
                return 1;
        }
        remaining_ns -= slice_ns;
    }
    return atomic_load_explicit(&runtime->health_stop,
                                memory_order_acquire) != 0u;
}

static void *health_observer_main(void *arg) {
    dp_domain_runtime_t *runtime = (dp_domain_runtime_t *)arg;
    uint64_t interval_ns = runtime->config.host_health_sample_interval_ns;
    if (interval_ns == 0u) interval_ns = UINT64_C(500000000);

    while (!atomic_load_explicit(&runtime->health_stop,
                                 memory_order_acquire)) {
        if (health_wait_interruptible(runtime, interval_ns)) break;
        for (size_t domain = 0; domain < runtime->config.domain_count;
             ++domain)
            (void)dp_domain_runtime_sample_health(runtime, domain);
    }
    return NULL;
}

static int start_health_observer(dp_domain_runtime_t *runtime) {
    if (!runtime || !runtime->config.enable_host_health_observer ||
        !runtime->config.enable_host_health_auto_sample)
        return 0;
    unsigned expected = 0u;
    if (!atomic_compare_exchange_strong_explicit(
            &runtime->health_thread_started, &expected, 1u,
            memory_order_acq_rel, memory_order_acquire))
        return 0;
    atomic_store_explicit(&runtime->health_stop, 0u, memory_order_release);
    if (pthread_create(&runtime->health_thread, NULL,
                       health_observer_main, runtime) != 0) {
        atomic_store_explicit(&runtime->health_thread_started, 0u,
                              memory_order_release);
        return -1;
    }
    return 0;
}

static void stop_health_observer(dp_domain_runtime_t *runtime) {
    if (!runtime || !atomic_load_explicit(&runtime->health_thread_started,
                                          memory_order_acquire))
        return;
    atomic_store_explicit(&runtime->health_stop, 1u, memory_order_release);
    (void)pthread_join(runtime->health_thread, NULL);
    atomic_store_explicit(&runtime->health_thread_started, 0u,
                          memory_order_release);
}

static void destroy_partial(dp_domain_runtime_t *runtime) {
    if (!runtime) return;
    stop_health_observer(runtime);
    if (runtime->workers) {
        for (size_t i = 0; i < runtime->worker_count; ++i) {
            if (runtime->workers[i].pool)
                dp_worker_pool_destroy(runtime->workers[i].pool);
            completion_ring_destroy(&runtime->workers[i].completion_ring);
            free(runtime->workers[i].local_specs);
            free(runtime->workers[i].local_to_global);
        }
    }
    free(runtime->session_map);
    free(runtime->routes);
    free(runtime->workers);
    free(runtime->domains);
    if (runtime->health_mutex_initialized) {
        pthread_mutex_destroy(&runtime->health_mutex);
        runtime->health_mutex_initialized = 0;
    }
    free(runtime);
}

int dp_domain_runtime_create(dp_domain_runtime_t **out_runtime,
                             const dp_domain_runtime_config_t *config,
                             const dp_domain_session_spec_t *sessions) {
    if (!out_runtime || !config || !sessions || config->domain_count == 0u ||
        !config->domains || config->session_count == 0u ||
        !is_power_of_two(config->ingress_capacity) ||
        !is_power_of_two(config->completion_capacity))
        return -1;
    *out_runtime = NULL;

    dp_domain_runtime_t *runtime = calloc(1u, sizeof(*runtime));
    if (!runtime) return -1;
    runtime->config = *config;
    atomic_init(&runtime->health_stop, 0u);
    atomic_init(&runtime->health_thread_started, 0u);
    if (pthread_mutex_init(&runtime->health_mutex, NULL) != 0) {
        free(runtime);
        return -1;
    }
    runtime->health_mutex_initialized = 1;
    runtime->domains = calloc(config->domain_count, sizeof(*runtime->domains));
    if (!runtime->domains) {
        destroy_partial(runtime);
        return -1;
    }

    size_t total_workers = 0u;
    for (size_t d = 0; d < config->domain_count; ++d) {
        const size_t workers = domain_active_workers(&config->domains[d]);
        if (workers == 0u || total_workers > SIZE_MAX - workers) {
            destroy_partial(runtime);
            return -1;
        }
        runtime->domains[d].domain_id = config->domains[d].domain_id;
        runtime->domains[d].first_worker = total_workers;
        runtime->domains[d].worker_count = workers;
        if (config->enable_host_health_observer) {
            dp_host_health_config_t health_config =
                config->host_health_config;
            health_config.allocated_workers = workers;
            if (dp_host_health_init(&runtime->domains[d].health,
                                    &health_config) != 0) {
                destroy_partial(runtime);
                return -1;
            }
        }
        total_workers += workers;
    }
    runtime->worker_count = total_workers;
    if (posix_memalign((void **)&runtime->workers,
                       DP_DOMAIN_RUNTIME_CACHELINE,
                       total_workers * sizeof(*runtime->workers)) != 0) {
        destroy_partial(runtime);
        return -1;
    }
    memset(runtime->workers, 0, total_workers * sizeof(*runtime->workers));
    runtime->routes = calloc(config->session_count, sizeof(*runtime->routes));
    uint64_t *loads = calloc(total_workers, sizeof(*loads));
    size_t *route_order = malloc(config->session_count * sizeof(*route_order));
    if (!runtime->routes || !loads || !route_order) {
        free(route_order);
        free(loads);
        destroy_partial(runtime);
        return -1;
    }

    for (size_t d = 0; d < config->domain_count; ++d) {
        const dp_domain_spec_t *source = &config->domains[d];
        const dp_domain_state_t *domain = &runtime->domains[d];
        for (size_t w = 0; w < domain->worker_count; ++w) {
            const size_t flat = domain->first_worker + w;
            dp_domain_worker_t *worker = &runtime->workers[flat];
            worker->runtime = runtime;
            worker->domain_index = d;
            worker->worker_index = w;
            worker->flat_index = flat;
            worker->cpu_id = source->cpu_ids ? source->cpu_ids[w] : -1;
            worker->prefilter_backend = config->worker_prefilter_backends
                ? config->worker_prefilter_backends[flat]
                : DP_B240_PREFILTER_AUTO;
            worker->gcm_backend = config->worker_gcm_backends
                ? config->worker_gcm_backends[flat]
                : DP_B240_GCM_AUTO;
            worker->prefetch_distance = config->worker_prefetch_distances
                ? config->worker_prefetch_distances[flat] : 1u;
            worker->capacity_units = nonzero_u32(
                config->worker_capacity_units
                    ? config->worker_capacity_units[flat] : 1u);
            worker->assigned_load_units = 0u;
            worker->calibrated_service_ns_per_batch =
                config->worker_service_ns_per_batch
                    ? config->worker_service_ns_per_batch[flat] : 0u;
            atomic_init(&worker->queued_batch_units, 0u);
            atomic_init(&worker->queued_load_units, 0u);
            atomic_init(&worker->last_submit_ns, 0u);
            atomic_init(&worker->arrival_ns_per_batch_ewma, 0u);
            atomic_init(&worker->predicted_queue_wait_ns, 0u);
            atomic_init(&worker->forecast_queue_wait_ns, 0u);
            atomic_init(&worker->max_predicted_queue_wait_ns, 0u);
            atomic_init(&worker->max_forecast_queue_wait_ns, 0u);
            atomic_init(&worker->soft_overload_events, 0u);
            atomic_init(&worker->hard_overload_events, 0u);
            atomic_init(&worker->overload_recovery_events, 0u);
            atomic_init(&worker->health_soft_overload_events, 0u);
            atomic_init(&worker->health_hard_overload_events, 0u);
            atomic_init(&worker->overload_active, 0u);
            atomic_init(&worker->completion_events, 0u);
            atomic_init(&worker->completion_backpressure_spins, 0u);
            if (completion_ring_init(&worker->completion_ring,
                                     config->completion_capacity) != 0) {
                free(loads);
                destroy_partial(runtime);
                return -1;
            }
        }
    }

    for (size_t i = 0; i < config->session_count; ++i) route_order[i] = i;
    /* Largest-weight-first placement avoids input-order artifacts and gives
     * the greedy normalized-load selector a stable approximation of LPT
     * scheduling. Tie order is a stable session hash, not caller order. */
    for (size_t i = 1u; i < config->session_count; ++i) {
        const size_t current = route_order[i];
        const uint32_t current_weight =
            nonzero_u32(sessions[current].estimated_load_units);
        const uint64_t current_hash = mix64(sessions[current].config.session_id);
        size_t pos = i;
        while (pos > 0u) {
            const size_t previous = route_order[pos - 1u];
            const uint32_t previous_weight =
                nonzero_u32(sessions[previous].estimated_load_units);
            const uint64_t previous_hash =
                mix64(sessions[previous].config.session_id);
            if (previous_weight > current_weight ||
                (previous_weight == current_weight &&
                 previous_hash <= current_hash))
                break;
            route_order[pos] = previous;
            --pos;
        }
        route_order[pos] = current;
    }

    for (size_t order_index = 0; order_index < config->session_count;
         ++order_index) {
        const size_t i = route_order[order_index];
        size_t flat = 0u;
        const uint32_t load_units = nonzero_u32(sessions[i].estimated_load_units);
        if (select_route(runtime, &sessions[i], loads, load_units, &flat) != 0) {
            free(route_order);
            free(loads);
            destroy_partial(runtime);
            return -1;
        }
        runtime->routes[i].session_id = sessions[i].config.session_id;
        runtime->routes[i].flat_worker_index = flat;
        runtime->routes[i].load_units = load_units;
        runtime->routes[i].local_session_index =
            runtime->workers[flat].local_session_count++;
        loads[flat] += load_units;
        runtime->workers[flat].assigned_load_units = loads[flat];
    }
    free(route_order);

    for (size_t flat = 0; flat < total_workers; ++flat) {
        dp_domain_worker_t *worker = &runtime->workers[flat];
        if (worker->local_session_count == 0u) continue;
        worker->local_specs = calloc(worker->local_session_count,
                                     sizeof(*worker->local_specs));
        worker->local_to_global = calloc(worker->local_session_count,
                                         sizeof(*worker->local_to_global));
        if (!worker->local_specs || !worker->local_to_global) {
            free(loads);
            destroy_partial(runtime);
            return -1;
        }
    }

    for (size_t i = 0; i < config->session_count; ++i) {
        const dp_domain_route_t *route = &runtime->routes[i];
        dp_domain_worker_t *worker = &runtime->workers[route->flat_worker_index];
        const size_t local = route->local_session_index;
        worker->local_specs[local].config = sessions[i].config;
        worker->local_specs[local].owner_worker = 0u;
        worker->local_to_global[local] = i;
    }
    free(loads);

    if (build_session_map(runtime) != 0) {
        destroy_partial(runtime);
        return -1;
    }

    for (size_t flat = 0; flat < total_workers; ++flat) {
        dp_domain_worker_t *worker = &runtime->workers[flat];
        if (worker->local_session_count == 0u) continue;
        dp_worker_pool_config_t pool_config;
        memset(&pool_config, 0, sizeof(pool_config));
        pool_config.worker_count = 1u;
        pool_config.session_count = worker->local_session_count;
        pool_config.queue_capacity = config->ingress_capacity;
        pool_config.cpu_ids = &worker->cpu_id;
        pool_config.require_cpu_affinity = config->require_cpu_affinity;
        pool_config.prefilter_backends = &worker->prefilter_backend;
        pool_config.gcm_backends = &worker->gcm_backend;
        pool_config.prefetch_distances = &worker->prefetch_distance;
        const dp_domain_spec_t *domain_source =
            &config->domains[worker->domain_index];
        const int numa_node = domain_source->enable_numa_binding
            ? domain_source->numa_node : -1;
        pool_config.numa_nodes = &numa_node;
        pool_config.require_numa_binding =
            domain_source->require_numa_binding;
        pool_config.start_paused = 1;
        pool_config.enable_safe_simd_opt_in = config->enable_safe_simd_opt_in;
        pool_config.advise_hugepages = config->advise_hugepages;
        pool_config.enable_replay_metrics = config->enable_replay_jitter_metrics;
        pool_config.require_cpu_accelerated_backends =
            config->require_cpu_accelerated_backends;
        pool_config.enable_backend_startup_self_test =
            config->enable_backend_startup_self_test;
        pool_config.job_callback = domain_job_callback;
        pool_config.job_callback_user = worker;
        if (dp_worker_pool_create(&worker->pool, &pool_config,
                                  worker->local_specs) != 0) {
            destroy_partial(runtime);
            return -1;
        }
    }

    if (start_health_observer(runtime) != 0) {
        destroy_partial(runtime);
        return -1;
    }
    if (!config->start_paused) dp_domain_runtime_release(runtime);
    *out_runtime = runtime;
    return 0;
}

void dp_domain_runtime_release(dp_domain_runtime_t *runtime) {
    if (!runtime || runtime->released) return;
    uint64_t delay_ns = runtime->config.synchronized_start_delay_ns;
    uint64_t start_epoch_ns = 0u;
    if (delay_ns != UINT64_MAX) {
        if (delay_ns == 0u) delay_ns = UINT64_C(2000000);
        start_epoch_ns = now_ns() + delay_ns;
    }
    for (size_t i = 0; i < runtime->worker_count; ++i)
        if (runtime->workers[i].pool)
            dp_worker_pool_release_at(runtime->workers[i].pool,
                                      start_epoch_ns);
    runtime->released = 1;
}

void dp_domain_runtime_close_ingress(dp_domain_runtime_t *runtime) {
    if (!runtime) return;
    for (size_t i = 0; i < runtime->worker_count; ++i)
        if (runtime->workers[i].pool)
            dp_worker_pool_close_ingress(runtime->workers[i].pool);
}

int dp_domain_runtime_wait_drained(const dp_domain_runtime_t *runtime,
                                   uint64_t timeout_ns) {
    if (!runtime) return -1;
    const uint64_t per_worker = runtime->worker_count == 0u
        ? timeout_ns : timeout_ns / runtime->worker_count;
    for (size_t i = 0; i < runtime->worker_count; ++i) {
        if (!runtime->workers[i].pool) continue;
        const int rc = dp_worker_pool_wait_drained(runtime->workers[i].pool,
                                                   per_worker);
        if (rc != 0) return rc;
    }
    return 0;
}

void dp_domain_runtime_destroy(dp_domain_runtime_t *runtime) {
    destroy_partial(runtime);
}

size_t dp_domain_runtime_worker_count(const dp_domain_runtime_t *runtime) {
    return runtime ? runtime->worker_count : 0u;
}

int dp_domain_runtime_find_session(const dp_domain_runtime_t *runtime,
                                   uint64_t session_id,
                                   size_t *out_global_session_index) {
    if (!runtime || !out_global_session_index ||
        runtime->session_map_capacity == 0u) return -1;
    size_t slot = (size_t)mix64(session_id) &
                  (runtime->session_map_capacity - 1u);
    for (size_t probes = 0u; probes < runtime->session_map_capacity; ++probes) {
        const dp_domain_session_map_entry_t *entry = &runtime->session_map[slot];
        if (!entry->used) return -1;
        if (entry->key == session_id) {
            *out_global_session_index = entry->global_session_index;
            return 0;
        }
        slot = (slot + 1u) & (runtime->session_map_capacity - 1u);
    }
    return -1;
}

int dp_domain_runtime_session_route(const dp_domain_runtime_t *runtime,
                                    size_t global_session_index,
                                    size_t *out_domain_index,
                                    size_t *out_worker_index,
                                    size_t *out_local_session_index) {
    if (!runtime || global_session_index >= runtime->config.session_count)
        return -1;
    const dp_domain_route_t *route = &runtime->routes[global_session_index];
    const dp_domain_worker_t *worker =
        &runtime->workers[route->flat_worker_index];
    if (out_domain_index) *out_domain_index = worker->domain_index;
    if (out_worker_index) *out_worker_index = worker->worker_index;
    if (out_local_session_index)
        *out_local_session_index = route->local_session_index;
    return 0;
}

static dp_worker_submit_result_t submit_common(
    dp_domain_runtime_t *runtime, size_t global_session_index,
    const dp_b240_packed_batch32_t *batches, size_t batch_count,
    size_t tail_packet_count, dp_worker_completion_t *completion,
    void *job_user) {
    if (!runtime || !batches || batch_count == 0u ||
        tail_packet_count == 0u || tail_packet_count > DP_B240_BATCH_WIDTH ||
        global_session_index >= runtime->config.session_count)
        return DP_WORKER_SUBMIT_BAD_ARGUMENT;
    const dp_domain_route_t *route = &runtime->routes[global_session_index];
    dp_domain_worker_t *worker = &runtime->workers[route->flat_worker_index];
    if (!worker->pool) return DP_WORKER_SUBMIT_STOPPED;

    const uint64_t observed_service_ns =
        dp_worker_pool_service_ns_per_batch_ewma(worker->pool, 0u);
    const uint64_t base_service_ns = worker_base_service_ns_per_batch(
        runtime, worker, observed_service_ns);
    const uint64_t service_ns =
        worker_service_ns_per_batch(runtime, worker, observed_service_ns);
    const int health_adjusted = service_ns > base_service_ns;
    const uint64_t queued_batches = atomic_load_explicit(
        &worker->queued_batch_units, memory_order_relaxed);
    const uint64_t predicted_wait =
        saturating_mul_u64(queued_batches, service_ns);
    const uint64_t forecast_wait = forecast_queue_wait_ns(
        runtime, worker, queued_batches, service_ns);
    atomic_store_explicit(&worker->predicted_queue_wait_ns, predicted_wait,
                          memory_order_relaxed);
    atomic_store_explicit(&worker->forecast_queue_wait_ns, forecast_wait,
                          memory_order_relaxed);
    atomic_max_u64(&worker->max_predicted_queue_wait_ns, predicted_wait);
    atomic_max_u64(&worker->max_forecast_queue_wait_ns, forecast_wait);

    const uint64_t recovery = runtime->config.admission_recovery_queue_wait_ns;
    if (atomic_load_explicit(&worker->overload_active, memory_order_acquire)) {
        /* Recovery is based on the real current backlog, not on a stale
         * arrival-rate forecast. This prevents permanent lockout after a
         * completed burst while retaining forecast-based early rejection. */
        if (predicted_wait > recovery) {
            atomic_fetch_add_explicit(&worker->hard_overload_events, 1u,
                                      memory_order_relaxed);
            if (health_adjusted)
                atomic_fetch_add_explicit(
                    &worker->health_hard_overload_events, 1u,
                    memory_order_relaxed);
            return DP_WORKER_SUBMIT_OVERLOADED;
        }
        atomic_store_explicit(&worker->overload_active, 0u,
                              memory_order_release);
        atomic_fetch_add_explicit(&worker->overload_recovery_events, 1u,
                                  memory_order_relaxed);
    }

    const uint64_t hard = runtime->config.admission_hard_queue_wait_ns;
    if (hard != 0u && queued_batches != 0u && forecast_wait >= hard) {
        atomic_store_explicit(&worker->overload_active, 1u,
                              memory_order_release);
        atomic_fetch_add_explicit(&worker->hard_overload_events, 1u,
                                  memory_order_relaxed);
        if (health_adjusted)
            atomic_fetch_add_explicit(
                &worker->health_hard_overload_events, 1u,
                memory_order_relaxed);
        return DP_WORKER_SUBMIT_OVERLOADED;
    }
    const uint64_t soft = runtime->config.admission_soft_queue_wait_ns;
    if (soft != 0u && forecast_wait >= soft) {
        atomic_fetch_add_explicit(&worker->soft_overload_events, 1u,
                                  memory_order_relaxed);
        if (health_adjusted)
            atomic_fetch_add_explicit(
                &worker->health_soft_overload_events, 1u,
                memory_order_relaxed);
    }

    /* Retain the descriptor high-water gate only as an emergency ring guard.
     * Predictive admission above is based on real batch work, not job count. */
    const unsigned high_water = runtime->config.admission_high_water_percent;
    if (high_water != 0u && high_water < 100u) {
        size_t threshold =
            (runtime->config.ingress_capacity * high_water + 99u) / 100u;
        if (threshold == 0u) threshold = 1u;
        if (dp_worker_pool_pending_jobs(worker->pool, 0u) >= threshold) {
            atomic_fetch_add_explicit(&worker->hard_overload_events, 1u,
                                      memory_order_relaxed);
            return DP_WORKER_SUBMIT_OVERLOADED;
        }
    }

    const uint64_t submit_ns = now_ns();
    const uint64_t previous_submit = atomic_exchange_explicit(
        &worker->last_submit_ns, submit_ns, memory_order_relaxed);
    if (previous_submit != 0u && submit_ns > previous_submit) {
        const uint64_t interval_per_batch =
            (submit_ns - previous_submit) / batch_count;
        const uint64_t previous_arrival = atomic_load_explicit(
            &worker->arrival_ns_per_batch_ewma, memory_order_relaxed);
        const uint64_t next_arrival = previous_arrival == 0u
            ? interval_per_batch
            : (previous_arrival * 7u + interval_per_batch) / 8u;
        atomic_store_explicit(&worker->arrival_ns_per_batch_ewma,
                              next_arrival == 0u ? 1u : next_arrival,
                              memory_order_relaxed);
    }

    atomic_fetch_add_explicit(&worker->queued_batch_units, batch_count,
                              memory_order_relaxed);
    const uint64_t queued_load = saturating_mul_u64(
        batch_count, route->load_units);
    atomic_fetch_add_explicit(&worker->queued_load_units, queued_load,
                              memory_order_relaxed);
    const dp_worker_submit_result_t rc =
        batch_count == 1u && tail_packet_count != DP_B240_BATCH_WIDTH
        ? dp_worker_pool_submit_partial_index(
              worker->pool, route->local_session_index, batches,
              tail_packet_count, completion, job_user)
        : dp_worker_pool_submit_span_index(
              worker->pool, route->local_session_index, batches, batch_count,
              completion, job_user);
    if (rc != DP_WORKER_SUBMIT_OK) {
        atomic_sub_saturating_u64(&worker->queued_batch_units, batch_count);
        atomic_sub_saturating_u64(&worker->queued_load_units, queued_load);
    }
    return rc;
}

dp_worker_submit_result_t dp_domain_runtime_submit_index(
    dp_domain_runtime_t *runtime, size_t global_session_index,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion, void *job_user) {
    return submit_common(runtime, global_session_index, packets, 1u,
                         DP_B240_BATCH_WIDTH, completion, job_user);
}

dp_worker_submit_result_t dp_domain_runtime_submit_span_index(
    dp_domain_runtime_t *runtime, size_t global_session_index,
    const dp_b240_packed_batch32_t *batches, size_t batch_count,
    dp_worker_completion_t *completion, void *job_user) {
    return submit_common(runtime, global_session_index, batches, batch_count,
                         DP_B240_BATCH_WIDTH, completion, job_user);
}

dp_worker_submit_result_t dp_domain_runtime_submit_partial_index(
    dp_domain_runtime_t *runtime, size_t global_session_index,
    const dp_b240_packed_batch32_t *batch, size_t packet_count,
    dp_worker_completion_t *completion, void *job_user) {
    return submit_common(runtime, global_session_index, batch, 1u,
                         packet_count, completion, job_user);
}

dp_worker_submit_result_t dp_domain_runtime_submit_session(
    dp_domain_runtime_t *runtime, uint64_t session_id,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion, void *job_user) {
    size_t global_index = 0u;
    if (dp_domain_runtime_find_session(runtime, session_id, &global_index) != 0)
        return DP_WORKER_SUBMIT_UNKNOWN_SESSION;
    return dp_domain_runtime_submit_index(runtime, global_index, packets,
                                          completion, job_user);
}

int dp_domain_runtime_poll_completion(dp_domain_runtime_t *runtime,
                                      size_t domain_index,
                                      size_t worker_index,
                                      dp_domain_completion_event_t *out_event) {
    if (!runtime || !out_event || domain_index >= runtime->config.domain_count)
        return -1;
    const dp_domain_state_t *domain = &runtime->domains[domain_index];
    if (worker_index >= domain->worker_count) return -1;
    dp_domain_worker_t *worker =
        &runtime->workers[domain->first_worker + worker_index];
    return completion_ring_pop(&worker->completion_ring, out_event);
}

int dp_domain_runtime_get_worker_stats(const dp_domain_runtime_t *runtime,
                                       size_t domain_index,
                                       size_t worker_index,
                                       dp_domain_worker_stats_t *out_stats) {
    if (!runtime || !out_stats || domain_index >= runtime->config.domain_count)
        return -1;
    const dp_domain_state_t *domain = &runtime->domains[domain_index];
    if (worker_index >= domain->worker_count) return -1;
    const dp_domain_worker_t *worker =
        &runtime->workers[domain->first_worker + worker_index];
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->domain_index = domain_index;
    out_stats->worker_index = worker_index;
    out_stats->global_worker_index = worker->flat_index;
    out_stats->local_session_count = worker->local_session_count;
    out_stats->completion_events = atomic_load_explicit(
        &worker->completion_events, memory_order_relaxed);
    out_stats->completion_backpressure_spins = atomic_load_explicit(
        &worker->completion_backpressure_spins, memory_order_relaxed);
    out_stats->assigned_load_units = worker->assigned_load_units;
    out_stats->capacity_units = worker->capacity_units;
    out_stats->queued_batch_units = atomic_load_explicit(
        &worker->queued_batch_units, memory_order_relaxed);
    out_stats->queued_load_units = atomic_load_explicit(
        &worker->queued_load_units, memory_order_relaxed);
    out_stats->predicted_queue_wait_ns = atomic_load_explicit(
        &worker->predicted_queue_wait_ns, memory_order_relaxed);
    out_stats->forecast_queue_wait_ns = atomic_load_explicit(
        &worker->forecast_queue_wait_ns, memory_order_relaxed);
    out_stats->max_predicted_queue_wait_ns = atomic_load_explicit(
        &worker->max_predicted_queue_wait_ns, memory_order_relaxed);
    out_stats->max_forecast_queue_wait_ns = atomic_load_explicit(
        &worker->max_forecast_queue_wait_ns, memory_order_relaxed);
    out_stats->arrival_ns_per_batch_ewma = atomic_load_explicit(
        &worker->arrival_ns_per_batch_ewma, memory_order_relaxed);
    out_stats->calibrated_service_ns_per_batch =
        worker->calibrated_service_ns_per_batch;
    const uint64_t observed_service_ns = worker->pool
        ? dp_worker_pool_service_ns_per_batch_ewma(worker->pool, 0u) : 0u;
    out_stats->base_service_ns_per_batch =
        worker_base_service_ns_per_batch(runtime, worker, observed_service_ns);
    out_stats->risk_adjusted_service_ns_per_batch =
        worker_service_ns_per_batch(runtime, worker, observed_service_ns);
    out_stats->soft_overload_events = atomic_load_explicit(
        &worker->soft_overload_events, memory_order_relaxed);
    out_stats->hard_overload_events = atomic_load_explicit(
        &worker->hard_overload_events, memory_order_relaxed);
    out_stats->overload_recovery_events = atomic_load_explicit(
        &worker->overload_recovery_events, memory_order_relaxed);
    out_stats->health_soft_overload_events = atomic_load_explicit(
        &worker->health_soft_overload_events, memory_order_relaxed);
    out_stats->health_hard_overload_events = atomic_load_explicit(
        &worker->health_hard_overload_events, memory_order_relaxed);
    out_stats->overload_active = (int)atomic_load_explicit(
        &worker->overload_active, memory_order_relaxed);
    if (!worker->pool) {
        out_stats->worker.cpu_id = worker->cpu_id;
        return 0;
    }
    return dp_worker_pool_get_stats(worker->pool, 0u, &out_stats->worker);
}

int dp_domain_runtime_get_capacity_snapshot(
    const dp_domain_runtime_t *runtime, size_t domain_index,
    dp_domain_capacity_snapshot_t *out_snapshot) {
    if (!runtime || !out_snapshot || domain_index >= runtime->config.domain_count)
        return -1;
    memset(out_snapshot, 0, sizeof(*out_snapshot));
    const dp_domain_state_t *domain = &runtime->domains[domain_index];
    out_snapshot->domain_index = domain_index;
    out_snapshot->domain_id = domain->domain_id;
    out_snapshot->worker_count = domain->worker_count;
    out_snapshot->total_queue_capacity =
        domain->worker_count * runtime->config.ingress_capacity;

    uint64_t min_start = UINT64_MAX, max_start = 0u;
    uint64_t min_end = UINT64_MAX, max_end = 0u;
    long double load_sum = 0.0L, load_square_sum = 0.0L;
    long double processed_sum = 0.0L, processed_square_sum = 0.0L;
    for (size_t w = 0; w < domain->worker_count; ++w) {
        const dp_domain_worker_t *worker =
            &runtime->workers[domain->first_worker + w];
        dp_worker_runtime_stats_t stats;
        memset(&stats, 0, sizeof(stats));
        if (worker->pool &&
            dp_worker_pool_get_stats(worker->pool, 0u, &stats) != 0)
            return -1;
        out_snapshot->local_session_count += worker->local_session_count;
        out_snapshot->assigned_load_units += worker->assigned_load_units;
        out_snapshot->processed_packets += stats.processed_packets;
        out_snapshot->pending_jobs += stats.pending_jobs;
        out_snapshot->queued_batch_units += atomic_load_explicit(
            &worker->queued_batch_units, memory_order_relaxed);
        out_snapshot->queued_load_units += atomic_load_explicit(
            &worker->queued_load_units, memory_order_relaxed);
        out_snapshot->sum_max_queue_depth += stats.max_queue_depth;
        out_snapshot->thread_cpu_ns += stats.thread_cpu_ns;
        out_snapshot->active_elapsed_sum_ns += stats.active_elapsed_ns;
        if (stats.max_queue_wait_ns > out_snapshot->max_queue_wait_ns)
            out_snapshot->max_queue_wait_ns = stats.max_queue_wait_ns;
        if (stats.max_service_jitter_ns > out_snapshot->max_service_jitter_ns)
            out_snapshot->max_service_jitter_ns = stats.max_service_jitter_ns;
        const uint64_t predicted_wait = atomic_load_explicit(
            &worker->max_predicted_queue_wait_ns, memory_order_relaxed);
        const uint64_t forecast_wait = atomic_load_explicit(
            &worker->max_forecast_queue_wait_ns, memory_order_relaxed);
        if (predicted_wait > out_snapshot->max_predicted_queue_wait_ns)
            out_snapshot->max_predicted_queue_wait_ns = predicted_wait;
        if (forecast_wait > out_snapshot->max_forecast_queue_wait_ns)
            out_snapshot->max_forecast_queue_wait_ns = forecast_wait;
        out_snapshot->soft_overload_events += atomic_load_explicit(
            &worker->soft_overload_events, memory_order_relaxed);
        out_snapshot->hard_overload_events += atomic_load_explicit(
            &worker->hard_overload_events, memory_order_relaxed);
        out_snapshot->overload_recovery_events += atomic_load_explicit(
            &worker->overload_recovery_events, memory_order_relaxed);
        out_snapshot->health_soft_overload_events += atomic_load_explicit(
            &worker->health_soft_overload_events, memory_order_relaxed);
        out_snapshot->health_hard_overload_events += atomic_load_explicit(
            &worker->health_hard_overload_events, memory_order_relaxed);
        const uint64_t base_service = worker_base_service_ns_per_batch(
            runtime, worker, stats.service_ns_per_batch_ewma);
        const uint64_t adjusted_service = worker_service_ns_per_batch(
            runtime, worker, stats.service_ns_per_batch_ewma);
        if (base_service > out_snapshot->max_base_service_ns_per_batch)
            out_snapshot->max_base_service_ns_per_batch = base_service;
        if (adjusted_service >
            out_snapshot->max_risk_adjusted_service_ns_per_batch)
            out_snapshot->max_risk_adjusted_service_ns_per_batch =
                adjusted_service;
        out_snapshot->replay_fast_batch_commits +=
            stats.replay_fast_batch_commits;
        out_snapshot->replay_fast_consecutive_batch_commits +=
            stats.replay_fast_consecutive_batch_commits;
        out_snapshot->replay_fast_forward_batch_commits +=
            stats.replay_fast_forward_batch_commits;
        out_snapshot->replay_hybrid_batch_commits +=
            stats.replay_hybrid_batch_commits;
        out_snapshot->replay_slow_batch_commits +=
            stats.replay_slow_batch_commits;
        out_snapshot->replay_rejected_lanes +=
            stats.replay_rejected_lanes;
        out_snapshot->replay_error_lanes += stats.replay_error_lanes;
        out_snapshot->replay_total_commit_ns +=
            stats.replay_total_commit_ns;
        if (stats.replay_max_commit_ns > out_snapshot->replay_max_commit_ns)
            out_snapshot->replay_max_commit_ns = stats.replay_max_commit_ns;
        if (stats.active_start_ns != 0u) {
            if (stats.active_start_ns < min_start) min_start = stats.active_start_ns;
            if (stats.active_start_ns > max_start) max_start = stats.active_start_ns;
        }
        if (stats.last_job_end_ns != 0u) {
            if (stats.last_job_end_ns < min_end) min_end = stats.last_job_end_ns;
            if (stats.last_job_end_ns > max_end) max_end = stats.last_job_end_ns;
        }
        const long double normalized =
            (long double)worker->assigned_load_units / worker->capacity_units;
        load_sum += normalized;
        load_square_sum += normalized * normalized;
        const long double processed_normalized =
            (long double)stats.processed_packets / worker->capacity_units;
        processed_sum += processed_normalized;
        processed_square_sum += processed_normalized * processed_normalized;
    }
    if (min_start != UINT64_MAX && max_start >= min_start)
        out_snapshot->start_skew_ns = max_start - min_start;
    if (min_end != UINT64_MAX && max_end >= min_end)
        out_snapshot->finish_skew_ns = max_end - min_end;
    if (min_start != UINT64_MAX && max_end >= min_start)
        out_snapshot->active_span_ns = max_end - min_start;
    if (out_snapshot->active_span_ns != 0u) {
        const double cpu_based =
            (double)out_snapshot->thread_cpu_ns / out_snapshot->active_span_ns;
        out_snapshot->active_concurrency =
            (double)out_snapshot->active_elapsed_sum_ns /
            out_snapshot->active_span_ns;
        if (out_snapshot->active_concurrency > (double)domain->worker_count)
            out_snapshot->active_concurrency = (double)domain->worker_count;
        out_snapshot->effective_cores =
            cpu_based > 0.0 && cpu_based <= (double)domain->worker_count
                ? cpu_based : out_snapshot->active_concurrency;
        if (out_snapshot->effective_cores > (double)domain->worker_count)
            out_snapshot->effective_cores = (double)domain->worker_count;
        out_snapshot->observed_gbps =
            (double)out_snapshot->processed_packets * DP_PACKET_LEN * 8.0 /
            (double)out_snapshot->active_span_ns;
        if (out_snapshot->effective_cores > 0.0) {
            out_snapshot->gbps_per_effective_core =
                out_snapshot->observed_gbps / out_snapshot->effective_cores;
            out_snapshot->projected_cpu_ceiling_gbps =
                out_snapshot->gbps_per_effective_core * domain->worker_count;
        }
        if (domain->worker_count != 0u) {
            out_snapshot->allocated_worker_cpu_utilization =
                out_snapshot->effective_cores / domain->worker_count;
            out_snapshot->worker_run_ratio =
                out_snapshot->active_concurrency / domain->worker_count;
            out_snapshot->cpu_capacity_utilization =
                out_snapshot->allocated_worker_cpu_utilization;
        }
        const long online_cpus = sysconf(_SC_NPROCESSORS_ONLN);
        if (online_cpus > 0)
            out_snapshot->guest_visible_cpu_share =
                out_snapshot->effective_cores / (double)online_cpus;
    }
    if (out_snapshot->total_queue_capacity != 0u) {
        out_snapshot->queue_utilization =
            (double)out_snapshot->pending_jobs /
            out_snapshot->total_queue_capacity;
        out_snapshot->max_queue_utilization =
            (double)out_snapshot->sum_max_queue_depth /
            out_snapshot->total_queue_capacity;
    }
    if (domain->worker_count != 0u) {
        const long double mean = load_sum / domain->worker_count;
        if (mean > 0.0L) {
            long double variance =
                load_square_sum / domain->worker_count - mean * mean;
            if (variance < 0.0L) variance = 0.0L;
            out_snapshot->load_cv = (double)(sqrtl(variance) / mean);
        }
        const long double processed_mean =
            processed_sum / domain->worker_count;
        if (processed_mean > 0.0L) {
            long double processed_variance =
                processed_square_sum / domain->worker_count -
                processed_mean * processed_mean;
            if (processed_variance < 0.0L) processed_variance = 0.0L;
            out_snapshot->processed_load_cv =
                (double)(sqrtl(processed_variance) / processed_mean);
        }
    }
    if (runtime->config.enable_host_health_observer) {
        dp_host_health_snapshot_t health;
        if (dp_host_health_get_snapshot(&domain->health, &health) == 0) {
            out_snapshot->health_state = health.state;
            out_snapshot->health_ratio = health.health_ratio;
            out_snapshot->window_effective_cores =
                health.window_effective_cores;
            out_snapshot->window_expected_cores =
                health.window_expected_cores;
            out_snapshot->window_worker_run_ratio =
                health.worker_run_ratio;
            out_snapshot->health_sample_count = health.sample_count;
            out_snapshot->health_idle_sample_count =
                health.idle_sample_count;
            out_snapshot->health_invalid_sample_count =
                health.invalid_sample_count;
            out_snapshot->health_state_transitions =
                health.state_transitions;
            out_snapshot->health_healthy_time_ns = health.healthy_time_ns;
            out_snapshot->health_degraded_time_ns = health.degraded_time_ns;
            out_snapshot->health_critical_time_ns = health.critical_time_ns;
            out_snapshot->health_recovering_time_ns =
                health.recovering_time_ns;
        }
    } else {
        out_snapshot->health_state = DP_HOST_HEALTH_DISABLED;
        out_snapshot->health_ratio = 1.0;
    }
    if (runtime->config.external_capacity_callback) {
        dp_domain_external_capacity_sample_t sample;
        memset(&sample, 0, sizeof(sample));
        if (runtime->config.external_capacity_callback(
                runtime->config.external_capacity_user, domain_index,
                &sample) == 0) {
            out_snapshot->frequency_capacity_ratio =
                sample.frequency_capacity_ratio;
            out_snapshot->host_ready_ratio = sample.host_ready_ratio;
        }
    }
    return 0;
}

