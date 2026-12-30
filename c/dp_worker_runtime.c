#define _GNU_SOURCE
#include "dp_worker_runtime.h"

#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __linux__
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/mempolicy.h>
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

typedef struct {
    const dp_b240_packed_batch32_t *packets;
    dp_worker_completion_t *completion;
    void *job_user;
    uint32_t session_index;
    uint32_t batch_count;
    uint32_t tail_packet_count;
    uint32_t reserved;
    uint64_t submitted_ns;
    uint64_t padding[2];
} dp_worker_job_t;

_Static_assert(sizeof(dp_worker_job_t) == DP_WORKER_RUNTIME_CACHELINE,
               "worker job must remain one cache line");

typedef struct {
    _Alignas(DP_WORKER_RUNTIME_CACHELINE) _Atomic size_t value;
    unsigned char padding[DP_WORKER_RUNTIME_CACHELINE - sizeof(_Atomic size_t)];
} dp_worker_atomic_size_t;

typedef struct {
    dp_worker_atomic_size_t head;
    dp_worker_atomic_size_t tail;
    dp_worker_job_t *entries;
    size_t capacity;
    size_t mask;
} dp_worker_queue_t;

typedef struct {
    dp_b240_session_config_t config;
    size_t owner_worker;
    _Alignas(DP_WORKER_RUNTIME_CACHELINE) dp_b240_builder_t builder;
    _Alignas(DP_WORKER_RUNTIME_CACHELINE) dp_b240_receiver_t receiver;
    int initialized;
} dp_worker_session_t;

_Static_assert(offsetof(dp_worker_session_t, builder) %
                   DP_WORKER_RUNTIME_CACHELINE == 0u,
               "worker builder must start on its own cache line");
_Static_assert(offsetof(dp_worker_session_t, receiver) %
                   DP_WORKER_RUNTIME_CACHELINE == 0u,
               "worker receiver must start on its own cache line");

typedef struct {
    uint64_t key;
    uint32_t session_index;
    uint8_t used;
    uint8_t padding[3];
} dp_worker_session_map_entry_t;

typedef struct dp_worker_state {
    _Alignas(DP_WORKER_RUNTIME_CACHELINE) struct dp_worker_pool *pool;
    size_t index;
    pthread_t thread;
    dp_worker_queue_t queue;
    uint8_t (*plaintext)[DP_B240_PAYLOAD_LEN];
    int cpu_id;
    int affinity_ok;
    int numa_node;
    int numa_policy_ok;
    dp_b240_prefilter_backend_t requested_prefilter_backend;
    dp_b240_prefilter_backend_t prefilter_backend;
    dp_b240_gcm_backend_t requested_gcm_backend;
    dp_b240_gcm_backend_t gcm_backend;
    dp_b240_signature_backend_t signature_backend;
    dp_b240_dispatch_snapshot_t dispatch;
    int backend_startup_self_test_ok;
    unsigned prefetch_distance;
    size_t owned_sessions;

    _Atomic uint64_t submitted_jobs;
    _Atomic uint64_t processed_jobs;
    _Atomic uint64_t processed_packets;
    _Atomic uint64_t accepted_packets;
    _Atomic uint64_t rejected_packets;
    _Atomic uint64_t queue_full_events;
    _Atomic uint64_t idle_spins;
    _Atomic uint64_t max_queue_depth;
    _Atomic uint64_t total_queue_wait_ns;
    _Atomic uint64_t max_queue_wait_ns;
    _Atomic uint64_t total_service_ns;
    _Atomic uint64_t max_service_ns;
    _Atomic uint64_t min_service_ns;
    _Atomic uint64_t total_service_jitter_ns;
    _Atomic uint64_t max_service_jitter_ns;
    _Atomic uint64_t service_ns_per_batch_ewma;
    _Atomic uint64_t thread_cpu_ns;
    _Atomic uint64_t active_elapsed_ns;
    _Atomic uint64_t active_start_ns;
    _Atomic uint64_t active_end_ns;
    _Atomic uint64_t last_job_end_ns;
    _Atomic uintptr_t producer_token;
    _Atomic unsigned drained_reported;
    unsigned source_done;
} dp_worker_state_t;

_Static_assert(_Alignof(dp_worker_state_t) == DP_WORKER_RUNTIME_CACHELINE,
               "worker state must retain cache-line alignment");
_Static_assert(sizeof(dp_worker_state_t) % DP_WORKER_RUNTIME_CACHELINE == 0u,
               "worker state stride must be cache-line integral");

struct dp_worker_pool {
    dp_worker_pool_config_t config;
    dp_worker_state_t *workers;
    dp_worker_session_t **sessions;
    dp_worker_session_spec_t *session_specs;
    dp_worker_session_map_entry_t *session_map;
    size_t session_map_capacity;

    _Atomic unsigned released;
    _Atomic uint64_t start_epoch_ns;
    _Atomic unsigned stop;
    pthread_mutex_t start_mutex;
    pthread_cond_t start_cond;
    _Atomic unsigned ready_count;
    _Atomic unsigned init_failed;
    _Atomic unsigned ingress_closed;
    _Atomic unsigned drained_workers;
};

static uint64_t now_ns(clockid_t clock_id) {
    struct timespec ts;
    if (clock_gettime(clock_id, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    _mm_pause();
#else
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

static void wait_until_monotonic(uint64_t target_ns) {
    if (target_ns == 0u) return;
    for (;;) {
        const uint64_t now = now_ns(CLOCK_MONOTONIC);
        if (now >= target_ns) return;
        const uint64_t remaining = target_ns - now;
        if (remaining > UINT64_C(250000)) {
            struct timespec sleep_time;
            uint64_t sleep_ns = remaining - UINT64_C(100000);
            if (sleep_ns > UINT64_C(1000000)) sleep_ns = UINT64_C(1000000);
            sleep_time.tv_sec = 0;
            sleep_time.tv_nsec = (long)sleep_ns;
            (void)nanosleep(&sleep_time, NULL);
        } else {
            cpu_relax();
        }
    }
}

static int is_power_of_two(size_t value) {
    return value >= 2u && (value & (value - 1u)) == 0u;
}

static size_t next_power_of_two(size_t value) {
    size_t result = 2u;
    while (result < value && result <= SIZE_MAX / 2u) result <<= 1u;
    return result;
}

static uint64_t mix64(uint64_t value) {
    value ^= value >> 30;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value *= UINT64_C(0x94d049bb133111eb);
    value ^= value >> 31;
    return value;
}

static uintptr_t current_thread_token(void) {
    pthread_t self = pthread_self();
    uintptr_t token = 0u;
    const size_t copy = sizeof(self) < sizeof(token) ? sizeof(self) : sizeof(token);
    memcpy(&token, &self, copy);
    return token == 0u ? 1u : token;
}

static void atomic_max_u64(_Atomic uint64_t *target, uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    while (current < value &&
           !atomic_compare_exchange_weak_explicit(
               target, &current, value, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static void atomic_min_nonzero_u64(_Atomic uint64_t *target, uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    while ((current == 0u || value < current) &&
           !atomic_compare_exchange_weak_explicit(
               target, &current, value, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static int alloc_page_aligned(void **out, size_t size, int hugepage_advice) {
    if (!out || size == 0u) return -1;
    size_t alignment = 4096u;
#ifdef __linux__
    long page = sysconf(_SC_PAGESIZE);
    if (page > 0) alignment = (size_t)page;
#endif
    const size_t rounded = (size + alignment - 1u) & ~(alignment - 1u);
    void *mem = NULL;
    if (posix_memalign(&mem, alignment, rounded) != 0) return -1;
#ifdef __linux__
    if (hugepage_advice) (void)madvise(mem, rounded, MADV_HUGEPAGE);
#else
    (void)hugepage_advice;
#endif
    *out = mem;
    return 0;
}

static int queue_init(dp_worker_queue_t *queue, size_t capacity,
                      int hugepage_advice) {
    if (!queue || !is_power_of_two(capacity)) return -1;
    memset(queue, 0, sizeof(*queue));
    if (alloc_page_aligned((void **)&queue->entries,
                           capacity * sizeof(*queue->entries),
                           hugepage_advice) != 0) {
        return -1;
    }
    queue->capacity = capacity;
    queue->mask = capacity - 1u;
    atomic_init(&queue->head.value, 0u);
    atomic_init(&queue->tail.value, 0u);
    return 0;
}

static void queue_destroy(dp_worker_queue_t *queue) {
    if (!queue) return;
    free(queue->entries);
    memset(queue, 0, sizeof(*queue));
}

static size_t queue_depth(const dp_worker_queue_t *queue) {
    const size_t head = atomic_load_explicit(&queue->head.value,
                                             memory_order_acquire);
    const size_t tail = atomic_load_explicit(&queue->tail.value,
                                             memory_order_acquire);
    return head - tail;
}

static int queue_push(dp_worker_state_t *worker, const dp_worker_job_t *job) {
    dp_worker_queue_t *queue = &worker->queue;
    const size_t head = atomic_load_explicit(&queue->head.value,
                                             memory_order_relaxed);
    const size_t tail = atomic_load_explicit(&queue->tail.value,
                                             memory_order_acquire);
    if (head - tail >= queue->capacity) return 0;
    queue->entries[head & queue->mask] = *job;
    atomic_store_explicit(&queue->head.value, head + 1u, memory_order_release);
    atomic_max_u64(&worker->max_queue_depth, (uint64_t)(head + 1u - tail));
    return 1;
}

static int queue_pop(dp_worker_queue_t *queue, dp_worker_job_t *out_job,
                     size_t *out_old_tail) {
    const size_t tail = atomic_load_explicit(&queue->tail.value,
                                             memory_order_relaxed);
    const size_t head = atomic_load_explicit(&queue->head.value,
                                             memory_order_acquire);
    if (tail == head) return 0;
    *out_job = queue->entries[tail & queue->mask];
    atomic_store_explicit(&queue->tail.value, tail + 1u, memory_order_release);
    if (out_old_tail) *out_old_tail = tail;
    return 1;
}

static void prefetch_future_job(const dp_worker_state_t *worker,
                                size_t old_tail) {
    const unsigned distance = worker->prefetch_distance;
    if (distance == 0u) return;
    const dp_worker_queue_t *queue = &worker->queue;
    const size_t target = old_tail + (size_t)distance;
    const size_t head = atomic_load_explicit(&queue->head.value,
                                             memory_order_acquire);
    if (target >= head) return;
    const dp_worker_job_t *future = &queue->entries[target & queue->mask];
    const dp_b240_packed_batch32_t *packets = future->packets;
    if (packets) dp_b240_prefetch_packed32(packets);
}

static int pin_current_thread(int cpu_id) {
#ifdef __linux__
    if (cpu_id < 0 || cpu_id >= CPU_SETSIZE) return 0;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu_id, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
    (void)cpu_id;
    return 0;
#endif
}

static int bind_current_thread_memory_node(int numa_node) {
#ifdef __linux__
    if (numa_node < 0) return 1;
    if ((unsigned)numa_node >= sizeof(unsigned long) * 8u) return 0;
    unsigned long nodemask = 1ul << (unsigned)numa_node;
    return syscall(SYS_set_mempolicy, MPOL_BIND, &nodemask,
                   sizeof(nodemask) * 8u) == 0;
#else
    (void)numa_node;
    return 0;
#endif
}

static int init_owned_sessions(dp_worker_state_t *worker) {
    dp_worker_pool_t *pool = worker->pool;
    for (size_t i = 0; i < pool->config.session_count; ++i) {
        dp_worker_session_t *session = pool->sessions[i];
        if (pool->session_specs[i].owner_worker != worker->index) continue;
        memset(session, 0, sizeof(*session));
        session->owner_worker = worker->index;
        session->config = pool->session_specs[i].config;
        if (dp_b240_builder_init(&session->builder, &session->config) != 0 ||
            dp_b240_receiver_init(&session->receiver, &session->config) != 0) {
            return -1;
        }
        if (dp_b240_receiver_set_prefilter_backend(
                &session->receiver, worker->requested_prefilter_backend) != 0 ||
            dp_b240_receiver_set_gcm_backend(
                &session->receiver, worker->requested_gcm_backend) != 0 ||
            dp_b240_builder_set_gcm_backend(
                &session->builder, worker->requested_gcm_backend) != 0) {
            dp_b240_receiver_free(&session->receiver);
            dp_b240_builder_free(&session->builder);
            return -1;
        }
        if (memcmp(&session->builder.dispatch, &session->receiver.dispatch,
                   sizeof(session->receiver.dispatch)) != 0 ||
            session->builder.resolved_gcm_backend !=
                session->receiver.resolved_gcm_backend) {
            dp_b240_receiver_free(&session->receiver);
            dp_b240_builder_free(&session->builder);
            return -1;
        }
        if (pool->config.require_cpu_accelerated_backends &&
            ((session->receiver.resolved_prefilter_backend !=
                  DP_B240_PREFILTER_BATCH16 &&
              session->receiver.resolved_prefilter_backend !=
                  DP_B240_PREFILTER_BATCH32) ||
             session->receiver.resolved_gcm_backend !=
                  DP_B240_GCM_VAES_MB16 ||
             (worker->requested_prefilter_backend !=
                  DP_B240_PREFILTER_AUTO &&
              worker->requested_prefilter_backend !=
                  session->receiver.resolved_prefilter_backend) ||
             (worker->requested_gcm_backend != DP_B240_GCM_AUTO &&
              worker->requested_gcm_backend !=
                  session->receiver.resolved_gcm_backend))) {
            dp_b240_receiver_free(&session->receiver);
            dp_b240_builder_free(&session->builder);
            return -1;
        }
        if (pool->config.enable_backend_startup_self_test &&
            worker->owned_sessions == 0u) {
            dp_b240_backend_self_test_result_t self_test;
            if (dp_b240_run_backend_self_test(
                    &session->config, worker->requested_prefilter_backend,
                    worker->requested_gcm_backend, &self_test) != 0 ||
                self_test.resolved_prefilter_backend !=
                    session->receiver.resolved_prefilter_backend ||
                self_test.resolved_gcm_backend !=
                    session->receiver.resolved_gcm_backend ||
                memcmp(&self_test.dispatch, &session->receiver.dispatch,
                       sizeof(self_test.dispatch)) != 0) {
                dp_b240_receiver_free(&session->receiver);
                dp_b240_builder_free(&session->builder);
                return -1;
            }
            worker->backend_startup_self_test_ok = 1;
        }
        if (pool->config.enable_replay_metrics)
            dp_replay_window_set_metrics_enabled(
                &session->receiver.replay_window, 1);
        if (worker->owned_sessions == 0u) {
            worker->prefilter_backend =
                session->receiver.resolved_prefilter_backend;
            worker->gcm_backend = session->receiver.resolved_gcm_backend;
            worker->signature_backend =
                session->builder.resolved_signature_backend;
            worker->dispatch = session->receiver.dispatch;
        } else if (worker->prefilter_backend !=
                       session->receiver.resolved_prefilter_backend ||
                   worker->gcm_backend !=
                       session->receiver.resolved_gcm_backend ||
                   worker->signature_backend !=
                       session->builder.resolved_signature_backend ||
                   memcmp(&worker->dispatch, &session->receiver.dispatch,
                          sizeof(worker->dispatch)) != 0) {
            dp_b240_receiver_free(&session->receiver);
            dp_b240_builder_free(&session->builder);
            return -1;
        }
        session->initialized = 1;
        ++worker->owned_sessions;
    }
    return 0;
}

static void free_owned_sessions(dp_worker_state_t *worker) {
    dp_worker_pool_t *pool = worker->pool;
    for (size_t i = 0; i < pool->config.session_count; ++i) {
        dp_worker_session_t *session = pool->sessions[i];
        if (pool->session_specs[i].owner_worker != worker->index ||
            !session->initialized)
            continue;
        dp_b240_receiver_free(&session->receiver);
        dp_b240_builder_free(&session->builder);
        session->initialized = 0;
    }
}

static void complete_job(dp_worker_completion_t *completion,
                         dp_worker_completion_state_t state,
                         size_t accepted, size_t total_packets,
                         size_t worker_index, size_t session_index,
                         int error_code) {
    if (!completion) return;
    completion->accepted = accepted;
    completion->rejected = total_packets - accepted;
    completion->worker_index = (uint32_t)worker_index;
    completion->session_index = (uint32_t)session_index;
    completion->error_code = error_code;
    atomic_store_explicit(&completion->state, (unsigned)state,
                          memory_order_release);
}

static void update_worker_time(dp_worker_state_t *worker,
                               uint64_t wall_start, uint64_t cpu_start) {
    const uint64_t wall_now = now_ns(CLOCK_MONOTONIC);
    const uint64_t cpu_now = now_ns(CLOCK_THREAD_CPUTIME_ID);
    if (wall_now >= wall_start)
        atomic_store_explicit(&worker->active_elapsed_ns,
                              wall_now - wall_start, memory_order_relaxed);
    if (cpu_now >= cpu_start)
        atomic_store_explicit(&worker->thread_cpu_ns,
                              cpu_now - cpu_start, memory_order_relaxed);
}

static size_t receive_worker_batch(
    dp_worker_state_t *worker, dp_worker_session_t *session,
    size_t session_index, const dp_b240_packed_batch32_t *batch,
    size_t count, const dp_b240_packed_batch32_t *next, void *job_user) {
    const dp_worker_pool_config_t *cfg = &worker->pool->config;
    const uint32_t mask = count == DP_B240_BATCH_WIDTH
        ? dp_b240_receive_packed32_owned_mask_prefetch_next(
              &session->receiver, batch, next, worker->plaintext)
        : dp_b240_receive_packed_owned_mask_n(
              &session->receiver, batch, count, worker->plaintext);
    const size_t accepted = (size_t)__builtin_popcount(mask);
    if (!cfg->callback) return accepted;
    /* A partial batch may follow another session on the same worker. */
    if (count < DP_B240_BATCH_WIDTH)
        OPENSSL_cleanse(worker->plaintext + count,
                        (DP_B240_BATCH_WIDTH - count) * DP_B240_PAYLOAD_LEN);
    cfg->callback(cfg->callback_user, job_user, worker->index, session_index,
                  count, mask, (const uint8_t (*)[DP_B240_PAYLOAD_LEN])worker->plaintext);
    return accepted;
}

static void run_direct_owned_source(dp_worker_state_t *worker) {
    dp_worker_pool_t *pool = worker->pool;
    uint64_t wall_start = 0u;
    uint64_t cpu_start = 0u;
    int processing_started = 0;
    uint64_t local_jobs = 0u;
    uint64_t local_packets = 0u;
    uint64_t local_accepted = 0u;
    uint64_t local_rejected = 0u;
    uint64_t idle = 0u;
    size_t cached_session_index = SIZE_MAX;
    dp_worker_session_t *cached_session = NULL;

    for (;;) {
        size_t session_index = 0u;
        size_t batch_count = 0u;
        const dp_b240_packed_batch32_t *batches = NULL;
        void *job_user = NULL;
        const dp_worker_source_result_t result =
            pool->config.source_callback(
                pool->config.source_user, worker->index, &session_index,
                &batches, &batch_count, &job_user);

        if (result == DP_WORKER_SOURCE_READY) {
            if (!processing_started) {
                wall_start = now_ns(CLOCK_MONOTONIC);
                cpu_start = now_ns(CLOCK_THREAD_CPUTIME_ID);
                atomic_store_explicit(&worker->active_start_ns, wall_start,
                                      memory_order_release);
                processing_started = 1;
            }

            if (!batches || batch_count == 0u ||
                batch_count > SIZE_MAX / DP_B240_BATCH_WIDTH) {
                atomic_store_explicit(&pool->stop, 1u,
                                      memory_order_release);
                worker->source_done = 1u;
                break;
            }
            const size_t span_packets = batch_count * DP_B240_BATCH_WIDTH;
            if (session_index >= pool->config.session_count) {
                local_rejected += span_packets;
                local_packets += span_packets;
                ++local_jobs;
                if (pool->config.job_callback) {
                    pool->config.job_callback(
                        pool->config.job_callback_user, job_user,
                        worker->index, session_index, 0u, span_packets,
                        EINVAL);
                }
                continue;
            }

            if (session_index != cached_session_index) {
                cached_session = pool->sessions[session_index];
                cached_session_index = session_index;
            }
            if (!cached_session || !cached_session->initialized ||
                cached_session->owner_worker != worker->index) {
                local_rejected += span_packets;
                local_packets += span_packets;
                ++local_jobs;
                if (pool->config.job_callback) {
                    pool->config.job_callback(
                        pool->config.job_callback_user, job_user,
                        worker->index, session_index, 0u, span_packets,
                        EINVAL);
                }
                continue;
            }

            size_t span_accepted = 0u;
            for (size_t batch = 0u; batch < batch_count; ++batch) {
                const dp_b240_packed_batch32_t *next_batch = NULL;
                if (worker->prefetch_distance == 1u &&
                    batch + 1u < batch_count) {
                    next_batch = &batches[batch + 1u];
                } else if (worker->prefetch_distance > 1u &&
                           batch + worker->prefetch_distance < batch_count) {
                    dp_b240_prefetch_packed32(
                        &batches[batch + worker->prefetch_distance]);
                }
                span_accepted += receive_worker_batch(
                    worker, cached_session, session_index, &batches[batch],
                    DP_B240_BATCH_WIDTH, next_batch, job_user);
            }

            atomic_store_explicit(&worker->last_job_end_ns,
                                  now_ns(CLOCK_MONOTONIC),
                                  memory_order_release);
            ++local_jobs;
            local_packets += span_packets;
            local_accepted += span_accepted;
            local_rejected += span_packets - span_accepted;
            if (pool->config.job_callback) {
                pool->config.job_callback(
                    pool->config.job_callback_user, job_user,
                    worker->index, session_index, span_accepted,
                    span_packets, 0);
            }
            if ((local_jobs & 63u) == 0u) {
                atomic_store_explicit(&worker->processed_jobs, local_jobs,
                                      memory_order_relaxed);
                atomic_store_explicit(&worker->processed_packets,
                                      local_packets, memory_order_relaxed);
                atomic_store_explicit(&worker->accepted_packets,
                                      local_accepted, memory_order_relaxed);
                atomic_store_explicit(&worker->rejected_packets,
                                      local_rejected, memory_order_relaxed);
                update_worker_time(worker, wall_start, cpu_start);
            }
            continue;
        }

        if (result == DP_WORKER_SOURCE_ERROR) {
            atomic_store_explicit(&pool->stop, 1u, memory_order_release);
            worker->source_done = 1u;
            break;
        }
        if (result == DP_WORKER_SOURCE_END ||
            (result == DP_WORKER_SOURCE_IDLE &&
             atomic_load_explicit(&pool->ingress_closed,
                                  memory_order_acquire))) {
            worker->source_done = 1u;
            break;
        }
        if (atomic_load_explicit(&pool->stop, memory_order_acquire))
            break;

        ++idle;
        if ((idle & 1023u) == 0u)
            sched_yield();
        else
            cpu_relax();
    }

    atomic_store_explicit(&worker->processed_jobs, local_jobs,
                          memory_order_release);
    atomic_store_explicit(&worker->processed_packets, local_packets,
                          memory_order_relaxed);
    atomic_store_explicit(&worker->accepted_packets, local_accepted,
                          memory_order_relaxed);
    atomic_store_explicit(&worker->rejected_packets, local_rejected,
                          memory_order_relaxed);
    atomic_store_explicit(&worker->idle_spins, idle, memory_order_relaxed);
    if (processing_started) {
        const uint64_t end_ns = now_ns(CLOCK_MONOTONIC);
        atomic_store_explicit(&worker->active_end_ns, end_ns,
                              memory_order_release);
        update_worker_time(worker, wall_start, cpu_start);
    }
    unsigned expected = 0u;
    if (atomic_compare_exchange_strong_explicit(
            &worker->drained_reported, &expected, 1u,
            memory_order_acq_rel, memory_order_acquire)) {
        atomic_fetch_add_explicit(&pool->drained_workers, 1u,
                                  memory_order_release);
    }
}

static void park_drained_worker_until_stop(dp_worker_state_t *worker) {
    dp_worker_pool_t *pool = worker->pool;
    pthread_mutex_lock(&pool->start_mutex);
    while (!atomic_load_explicit(&pool->stop, memory_order_acquire)) {
        pthread_cond_wait(&pool->start_cond, &pool->start_mutex);
    }
    pthread_mutex_unlock(&pool->start_mutex);
}

static void *worker_main(void *arg) {
    dp_worker_state_t *worker = (dp_worker_state_t *)arg;
    dp_worker_pool_t *pool = worker->pool;
    worker->affinity_ok = pin_current_thread(worker->cpu_id);
    worker->numa_policy_ok =
        bind_current_thread_memory_node(worker->numa_node);
    if ((pool->config.require_cpu_affinity &&
         (worker->cpu_id < 0 || !worker->affinity_ok)) ||
        (pool->config.require_numa_binding && worker->numa_node >= 0 &&
         !worker->numa_policy_ok))
        atomic_store_explicit(&pool->init_failed, 1u, memory_order_release);

    memset(worker->queue.entries, 0,
           worker->queue.capacity * sizeof(*worker->queue.entries));
    memset(worker->plaintext, 0,
           DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);

    if (init_owned_sessions(worker) != 0 ||
        (pool->config.prepare_callback &&
         pool->config.prepare_callback(pool->config.prepare_user,
                                       worker->index) != 0)) {
        atomic_store_explicit(&pool->init_failed, 1u, memory_order_release);
    }
    atomic_fetch_add_explicit(&pool->ready_count, 1u, memory_order_acq_rel);

    pthread_mutex_lock(&pool->start_mutex);
    while (!atomic_load_explicit(&pool->released, memory_order_acquire) &&
           !atomic_load_explicit(&pool->stop, memory_order_acquire)) {
        pthread_cond_wait(&pool->start_cond, &pool->start_mutex);
    }
    pthread_mutex_unlock(&pool->start_mutex);
    wait_until_monotonic(atomic_load_explicit(&pool->start_epoch_ns,
                                               memory_order_acquire));

    if (pool->config.direct_owned_fast_path &&
        pool->config.source_callback) {
        run_direct_owned_source(worker);
        /* Direct-owned workers publish drained before the controller reads
         * replay/backend stats. Keep owned sessions alive, without spinning,
         * until destroy publishes stop and wakes the parked thread. */
        if (atomic_load_explicit(&worker->drained_reported,
                                 memory_order_acquire))
            park_drained_worker_until_stop(worker);
        free_owned_sessions(worker);
        return NULL;
    }

    uint64_t wall_start = 0u;
    uint64_t cpu_start = 0u;
    int processing_started = 0;
    uint64_t local_jobs = 0u;
    uint64_t local_accepted = 0u;
    uint64_t local_rejected = 0u;
    uint64_t idle = 0u;
    uint64_t previous_service_ns = 0u;

    for (;;) {
        dp_worker_job_t job;
        size_t old_tail = 0u;
        int have_job = 0;
        int queue_job = 0;
        memset(&job, 0, sizeof(job));

        if (pool->config.source_callback && !worker->source_done) {
            size_t source_session = 0u;
            size_t source_count = 0u;
            const dp_b240_packed_batch32_t *source_batches = NULL;
            void *source_job_user = NULL;
            const dp_worker_source_result_t source_result =
                pool->config.source_callback(
                    pool->config.source_user, worker->index, &source_session,
                    &source_batches, &source_count, &source_job_user);
            if (source_result == DP_WORKER_SOURCE_READY && source_batches &&
                source_count > 0u && source_count <= UINT32_MAX) {
                job.packets = source_batches;
                job.job_user = source_job_user;
                job.session_index = (uint32_t)source_session;
                job.batch_count = (uint32_t)source_count;
                job.tail_packet_count = DP_B240_BATCH_WIDTH;
                have_job = 1;
            } else if (source_result == DP_WORKER_SOURCE_END) {
                worker->source_done = 1u;
            } else if (source_result == DP_WORKER_SOURCE_ERROR) {
                worker->source_done = 1u;
                atomic_store_explicit(&pool->stop, 1u, memory_order_release);
            }
        }

        if (!have_job && queue_pop(&worker->queue, &job, &old_tail)) {
            have_job = 1;
            queue_job = 1;
        }

        if (have_job) {
            const uint64_t job_start_ns = now_ns(CLOCK_MONOTONIC);
            if (queue_job && job.submitted_ns != 0u) {
                uint64_t wait_origin_ns = job.submitted_ns;
                const uint64_t release_epoch_ns = atomic_load_explicit(
                    &pool->start_epoch_ns, memory_order_acquire);
                if (release_epoch_ns > wait_origin_ns)
                    wait_origin_ns = release_epoch_ns;
                const uint64_t queue_wait_ns = job_start_ns >= wait_origin_ns
                    ? job_start_ns - wait_origin_ns : 0u;
                atomic_fetch_add_explicit(&worker->total_queue_wait_ns,
                                          queue_wait_ns, memory_order_relaxed);
                atomic_max_u64(&worker->max_queue_wait_ns, queue_wait_ns);
            }
            if (!processing_started) {
                wall_start = now_ns(CLOCK_MONOTONIC);
                cpu_start = now_ns(CLOCK_THREAD_CPUTIME_ID);
                atomic_store_explicit(&worker->active_start_ns, wall_start,
                                      memory_order_release);
                processing_started = 1;
            }
            if (queue_job) prefetch_future_job(worker, old_tail);
            if (job.completion)
                atomic_store_explicit(&job.completion->state,
                                      DP_WORKER_COMPLETION_RUNNING,
                                      memory_order_release);

            size_t accepted = 0u;
            size_t total_packets = 0u;
            int error_code = 0;
            dp_worker_session_t *session = NULL;
            if ((size_t)job.session_index >= pool->config.session_count ||
                job.batch_count == 0u || job.tail_packet_count == 0u ||
                job.tail_packet_count > DP_B240_BATCH_WIDTH) {
                error_code = EINVAL;
            } else {
                session = pool->sessions[job.session_index];
                if (!session || !session->initialized ||
                    session->owner_worker != worker->index || !job.packets)
                    error_code = EINVAL;
            }
            if (error_code == 0) {
                for (uint32_t batch = 0u; batch < job.batch_count; ++batch) {
                    const size_t packet_count =
                        batch + 1u == job.batch_count
                            ? (size_t)job.tail_packet_count
                            : DP_B240_BATCH_WIDTH;
                    const dp_b240_packed_batch32_t *next_batch = NULL;
                    if (packet_count == DP_B240_BATCH_WIDTH &&
                        worker->prefetch_distance == 1u &&
                        batch + 1u < job.batch_count) {
                        next_batch = &job.packets[batch + 1u];
                    } else if (worker->prefetch_distance > 1u &&
                               batch + worker->prefetch_distance <
                                   job.batch_count) {
                        dp_b240_prefetch_packed32(
                            &job.packets[batch + worker->prefetch_distance]);
                    }
                    accepted += receive_worker_batch(
                        worker, session, job.session_index, &job.packets[batch],
                        packet_count, next_batch, job.job_user);
                    total_packets += packet_count;
                }
            } else {
                total_packets = job.batch_count == 0u ? 0u :
                    ((size_t)job.batch_count - 1u) * DP_B240_BATCH_WIDTH +
                    (size_t)job.tail_packet_count;
            }

            const uint64_t job_end_ns = now_ns(CLOCK_MONOTONIC);
            atomic_store_explicit(&worker->last_job_end_ns, job_end_ns,
                                  memory_order_release);
            if (job_end_ns >= job_start_ns) {
                const uint64_t service_ns = job_end_ns - job_start_ns;
                atomic_fetch_add_explicit(&worker->total_service_ns,
                                          service_ns, memory_order_relaxed);
                atomic_max_u64(&worker->max_service_ns, service_ns);
                atomic_min_nonzero_u64(&worker->min_service_ns, service_ns);
                uint64_t service_unit_ns = service_ns;
                if (total_packets != 0u) {
                    service_unit_ns = service_ns > UINT64_MAX / DP_B240_BATCH_WIDTH
                        ? UINT64_MAX
                        : (service_ns * DP_B240_BATCH_WIDTH) / total_packets;
                }
                if (previous_service_ns != 0u) {
                    const uint64_t jitter_ns = service_unit_ns > previous_service_ns
                        ? service_unit_ns - previous_service_ns
                        : previous_service_ns - service_unit_ns;
                    atomic_fetch_add_explicit(&worker->total_service_jitter_ns,
                                              jitter_ns, memory_order_relaxed);
                    atomic_max_u64(&worker->max_service_jitter_ns, jitter_ns);
                }
                previous_service_ns = service_unit_ns;
                const uint64_t previous_ewma = atomic_load_explicit(
                    &worker->service_ns_per_batch_ewma, memory_order_relaxed);
                const uint64_t next_ewma = previous_ewma == 0u
                    ? service_unit_ns
                    : (previous_ewma * 7u + service_unit_ns) / 8u;
                atomic_store_explicit(&worker->service_ns_per_batch_ewma,
                                      next_ewma, memory_order_relaxed);
            }

            ++local_jobs;
            local_accepted += accepted;
            local_rejected += total_packets - accepted;
            atomic_store_explicit(&worker->processed_jobs, local_jobs,
                                  memory_order_release);
            atomic_fetch_add_explicit(&worker->processed_packets,
                                      total_packets, memory_order_relaxed);
            if ((local_jobs & 63u) == 0u) {
                atomic_store_explicit(&worker->accepted_packets,
                                      local_accepted, memory_order_relaxed);
                atomic_store_explicit(&worker->rejected_packets,
                                      local_rejected, memory_order_relaxed);
            }
            /* Publish the worker-local completion-ring event before waking
             * a waiter on the explicit completion object. This gives callers a
             * deterministic happens-before relation: DONE implies the SPSC
             * completion event is already visible. */
            if (pool->config.job_callback) {
                pool->config.job_callback(
                    pool->config.job_callback_user, job.job_user,
                    worker->index, job.session_index, accepted,
                    total_packets, error_code);
            }
            complete_job(job.completion,
                         error_code == 0 ? DP_WORKER_COMPLETION_DONE
                                         : DP_WORKER_COMPLETION_INTERNAL_ERROR,
                         accepted, total_packets, worker->index,
                         job.session_index, error_code);
            if ((local_jobs & 63u) == 0u)
                update_worker_time(worker, wall_start, cpu_start);
            continue;
        }

        if (atomic_load_explicit(&pool->ingress_closed,
                                 memory_order_acquire) &&
            (!pool->config.source_callback || worker->source_done)) {
            unsigned expected = 0u;
            if (atomic_compare_exchange_strong_explicit(
                    &worker->drained_reported, &expected, 1u,
                    memory_order_acq_rel, memory_order_acquire)) {
                atomic_store_explicit(&worker->accepted_packets,
                                      local_accepted, memory_order_relaxed);
                atomic_store_explicit(&worker->rejected_packets,
                                      local_rejected, memory_order_relaxed);
                /* Freeze the measurement at this worker's exact drain point.
                 * Post-drain shutdown spinning must never contaminate the
                 * sustained processing interval or effective-core metric. */
                if (processing_started) {
                    const uint64_t end_ns = now_ns(CLOCK_MONOTONIC);
                    atomic_store_explicit(&worker->active_end_ns, end_ns,
                                          memory_order_release);
                    update_worker_time(worker, wall_start, cpu_start);
                }
                atomic_fetch_add_explicit(&pool->drained_workers, 1u,
                                          memory_order_release);
            }
        }

        ++idle;
        if (atomic_load_explicit(&worker->drained_reported,
                                 memory_order_acquire)) {
            /* ingress_closed is permanent, so this worker can receive no more
             * work. Park without consuming CPU until destroy publishes stop.
             * Keeping the thread and its owned sessions alive preserves the
             * documented post-drain stats/replay snapshot lifetime. */
            atomic_store_explicit(&worker->idle_spins, idle,
                                  memory_order_relaxed);
            park_drained_worker_until_stop(worker);
            break;
        }
        if ((idle & 1023u) == 0u) {
            atomic_store_explicit(&worker->idle_spins, idle,
                                  memory_order_relaxed);
            if (processing_started)
                update_worker_time(worker, wall_start, cpu_start);
            if (atomic_load_explicit(&pool->stop, memory_order_acquire) &&
                queue_depth(&worker->queue) == 0u)
                break;
            sched_yield();
        } else {
            cpu_relax();
        }
    }

    atomic_store_explicit(&worker->idle_spins, idle, memory_order_relaxed);
    atomic_store_explicit(&worker->processed_jobs, local_jobs,
                          memory_order_release);
    atomic_store_explicit(&worker->accepted_packets, local_accepted,
                          memory_order_relaxed);
    atomic_store_explicit(&worker->rejected_packets, local_rejected,
                          memory_order_relaxed);
    if (processing_started &&
        !atomic_load_explicit(&worker->drained_reported,
                              memory_order_acquire))
        update_worker_time(worker, wall_start, cpu_start);
    free_owned_sessions(worker);
    return NULL;
}

static int build_session_map(dp_worker_pool_t *pool) {
    const size_t capacity = next_power_of_two(pool->config.session_count * 2u);
    pool->session_map = calloc(capacity, sizeof(*pool->session_map));
    if (!pool->session_map) return -1;
    pool->session_map_capacity = capacity;
    for (size_t i = 0; i < pool->config.session_count; ++i) {
        const uint64_t key = pool->session_specs[i].config.session_id;
        size_t slot = (size_t)mix64(key) & (capacity - 1u);
        while (pool->session_map[slot].used) {
            if (pool->session_map[slot].key == key) return -1;
            slot = (slot + 1u) & (capacity - 1u);
        }
        pool->session_map[slot].used = 1u;
        pool->session_map[slot].key = key;
        pool->session_map[slot].session_index = (uint32_t)i;
    }
    return 0;
}

static void cleanup_partial_pool(dp_worker_pool_t *pool, size_t created_threads) {
    if (!pool) return;
    atomic_store_explicit(&pool->released, 1u, memory_order_release);
    atomic_store_explicit(&pool->stop, 1u, memory_order_release);
    pthread_mutex_lock(&pool->start_mutex);
    pthread_cond_broadcast(&pool->start_cond);
    pthread_mutex_unlock(&pool->start_mutex);
    for (size_t i = 0; i < created_threads; ++i)
        (void)pthread_join(pool->workers[i].thread, NULL);
    if (pool->workers) {
        for (size_t i = 0; i < pool->config.worker_count; ++i) {
            queue_destroy(&pool->workers[i].queue);
            if (pool->workers[i].plaintext)
                OPENSSL_cleanse(pool->workers[i].plaintext, DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
            free(pool->workers[i].plaintext);
        }
    }
    if (pool->sessions) {
        for (size_t i = 0; i < pool->config.session_count; ++i)
            free(pool->sessions[i]);
    }
    free(pool->sessions);
    free(pool->session_specs);
    free(pool->session_map);
    free(pool->workers);
    pthread_cond_destroy(&pool->start_cond);
    pthread_mutex_destroy(&pool->start_mutex);
    free(pool);
}

int dp_worker_pool_create(dp_worker_pool_t **out_pool,
                          const dp_worker_pool_config_t *config,
                          const dp_worker_session_spec_t *sessions) {
    if (!out_pool || !config || !sessions || config->worker_count == 0u ||
        config->session_count == 0u ||
        !is_power_of_two(config->queue_capacity) ||
        (config->require_cpu_affinity && !config->cpu_ids)) {
        return -1;
    }
    if (config->require_cpu_affinity) {
        for (size_t i = 0; i < config->worker_count; ++i)
            if (config->cpu_ids[i] < 0
#ifdef __linux__
                || config->cpu_ids[i] >= CPU_SETSIZE
#endif
            ) return -1;
    }
    *out_pool = NULL;
    dp_worker_pool_t *pool = calloc(1u, sizeof(*pool));
    if (!pool) return -1;
    if (pthread_mutex_init(&pool->start_mutex, NULL) != 0 ||
        pthread_cond_init(&pool->start_cond, NULL) != 0) {
        pthread_mutex_destroy(&pool->start_mutex);
        free(pool);
        return -1;
    }
    pool->config = *config;
    if (posix_memalign((void **)&pool->workers,
                       DP_WORKER_RUNTIME_CACHELINE,
                       config->worker_count * sizeof(*pool->workers)) == 0) {
        memset(pool->workers, 0,
               config->worker_count * sizeof(*pool->workers));
    }
    pool->sessions = calloc(config->session_count, sizeof(*pool->sessions));
    pool->session_specs = calloc(config->session_count,
                                 sizeof(*pool->session_specs));
    if (!pool->workers || !pool->sessions || !pool->session_specs ||
        ((uintptr_t)pool->workers % DP_WORKER_RUNTIME_CACHELINE) != 0u) {
        cleanup_partial_pool(pool, 0u);
        return -1;
    }
    memcpy(pool->session_specs, sessions,
           config->session_count * sizeof(*sessions));

    if (config->enable_safe_simd_opt_in) {
        dp_gcm_mb16_set_opt_in(1);
        dp_avx512bw_shuffle_transpose_set_opt_in(1);
    }

    atomic_init(&pool->released, config->start_paused ? 0u : 1u);
    atomic_init(&pool->start_epoch_ns, 0u);
    atomic_init(&pool->stop, 0u);
    atomic_init(&pool->ready_count, 0u);
    atomic_init(&pool->init_failed, 0u);
    atomic_init(&pool->ingress_closed, 0u);
    atomic_init(&pool->drained_workers, 0u);

    for (size_t i = 0; i < config->session_count; ++i) {
        size_t owner = sessions[i].owner_worker;
        if (owner == DP_WORKER_OWNER_AUTO)
            owner = (size_t)mix64(sessions[i].config.session_id) %
                    config->worker_count;
        if (owner >= config->worker_count) {
            cleanup_partial_pool(pool, 0u);
            return -1;
        }
        pool->session_specs[i].owner_worker = owner;
        if (posix_memalign((void **)&pool->sessions[i],
                           DP_WORKER_RUNTIME_CACHELINE,
                           sizeof(*pool->sessions[i])) != 0) {
            cleanup_partial_pool(pool, 0u);
            return -1;
        }
        pool->sessions[i]->owner_worker = owner;
    }
    if (build_session_map(pool) != 0) {
        cleanup_partial_pool(pool, 0u);
        return -1;
    }

    size_t created = 0u;
    for (size_t i = 0; i < config->worker_count; ++i) {
        dp_worker_state_t *worker = &pool->workers[i];
        worker->pool = pool;
        worker->index = i;
        worker->cpu_id = config->cpu_ids ? config->cpu_ids[i] : -1;
        worker->numa_node = config->numa_nodes ? config->numa_nodes[i] : -1;
        worker->numa_policy_ok = worker->numa_node < 0 ? 1 : 0;
        worker->requested_prefilter_backend = config->prefilter_backends
                                        ? config->prefilter_backends[i]
                                        : DP_B240_PREFILTER_AUTO;
        worker->prefilter_backend = worker->requested_prefilter_backend;
        worker->requested_gcm_backend = config->gcm_backends
                                  ? config->gcm_backends[i]
                                  : DP_B240_GCM_AUTO;
        worker->gcm_backend = worker->requested_gcm_backend;
        worker->prefetch_distance = config->prefetch_distances
                                        ? config->prefetch_distances[i]
                                        : 1u;
        atomic_init(&worker->submitted_jobs, 0u);
        atomic_init(&worker->processed_jobs, 0u);
        atomic_init(&worker->processed_packets, 0u);
        atomic_init(&worker->accepted_packets, 0u);
        atomic_init(&worker->rejected_packets, 0u);
        atomic_init(&worker->queue_full_events, 0u);
        atomic_init(&worker->idle_spins, 0u);
        atomic_init(&worker->max_queue_depth, 0u);
        atomic_init(&worker->total_queue_wait_ns, 0u);
        atomic_init(&worker->max_queue_wait_ns, 0u);
        atomic_init(&worker->total_service_ns, 0u);
        atomic_init(&worker->max_service_ns, 0u);
        atomic_init(&worker->min_service_ns, 0u);
        atomic_init(&worker->total_service_jitter_ns, 0u);
        atomic_init(&worker->max_service_jitter_ns, 0u);
        atomic_init(&worker->service_ns_per_batch_ewma, 0u);
        atomic_init(&worker->thread_cpu_ns, 0u);
        atomic_init(&worker->active_elapsed_ns, 0u);
        atomic_init(&worker->active_start_ns, 0u);
        atomic_init(&worker->active_end_ns, 0u);
        atomic_init(&worker->last_job_end_ns, 0u);
        atomic_init(&worker->producer_token, 0u);
        atomic_init(&worker->drained_reported, 0u);
        worker->source_done = 0u;
        if (queue_init(&worker->queue, config->queue_capacity,
                       config->advise_hugepages) != 0 ||
            alloc_page_aligned((void **)&worker->plaintext,
                               DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN,
                               config->advise_hugepages) != 0) {
            cleanup_partial_pool(pool, created);
            return -1;
        }
        if (pthread_create(&worker->thread, NULL, worker_main, worker) != 0) {
            cleanup_partial_pool(pool, created);
            return -1;
        }
        ++created;
    }

    while (atomic_load_explicit(&pool->ready_count, memory_order_acquire) <
           config->worker_count) {
        if (atomic_load_explicit(&pool->init_failed, memory_order_acquire)) {
            cleanup_partial_pool(pool, created);
            return -1;
        }
        sched_yield();
    }
    if (atomic_load_explicit(&pool->init_failed, memory_order_acquire)) {
        cleanup_partial_pool(pool, created);
        return -1;
    }
    *out_pool = pool;
    return 0;
}

void dp_worker_pool_release_at(dp_worker_pool_t *pool,
                               uint64_t monotonic_start_ns) {
    if (!pool) return;
    pthread_mutex_lock(&pool->start_mutex);
    atomic_store_explicit(&pool->start_epoch_ns, monotonic_start_ns,
                          memory_order_release);
    atomic_store_explicit(&pool->released, 1u, memory_order_release);
    pthread_cond_broadcast(&pool->start_cond);
    pthread_mutex_unlock(&pool->start_mutex);
}

void dp_worker_pool_release(dp_worker_pool_t *pool) {
    dp_worker_pool_release_at(pool, 0u);
}

void dp_worker_pool_close_ingress(dp_worker_pool_t *pool) {
    if (!pool) return;
    atomic_store_explicit(&pool->ingress_closed, 1u, memory_order_release);
}

int dp_worker_pool_wait_drained(const dp_worker_pool_t *pool,
                                uint64_t timeout_ns) {
    if (!pool) return -1;
    const uint64_t start = now_ns(CLOCK_MONOTONIC);
    while (atomic_load_explicit(&pool->drained_workers,
                                memory_order_acquire) <
           pool->config.worker_count) {
        if (timeout_ns != 0u && now_ns(CLOCK_MONOTONIC) - start >= timeout_ns)
            return 1;
        cpu_relax();
    }
    return 0;
}

void dp_worker_pool_destroy(dp_worker_pool_t *pool) {
    if (!pool) return;
    pthread_mutex_lock(&pool->start_mutex);
    atomic_store_explicit(&pool->released, 1u, memory_order_release);
    atomic_store_explicit(&pool->stop, 1u, memory_order_release);
    pthread_cond_broadcast(&pool->start_cond);
    pthread_mutex_unlock(&pool->start_mutex);
    for (size_t i = 0; i < pool->config.worker_count; ++i)
        (void)pthread_join(pool->workers[i].thread, NULL);
    for (size_t i = 0; i < pool->config.worker_count; ++i) {
        queue_destroy(&pool->workers[i].queue);
        OPENSSL_cleanse(pool->workers[i].plaintext, DP_B240_BATCH_WIDTH * DP_B240_PAYLOAD_LEN);
        free(pool->workers[i].plaintext);
    }
    for (size_t i = 0; i < pool->config.session_count; ++i)
        free(pool->sessions[i]);
    free(pool->sessions);
    free(pool->session_specs);
    free(pool->session_map);
    free(pool->workers);
    pthread_cond_destroy(&pool->start_cond);
    pthread_mutex_destroy(&pool->start_mutex);
    free(pool);
}

size_t dp_worker_pool_session_owner(const dp_worker_pool_t *pool,
                                    size_t session_index) {
    if (!pool || session_index >= pool->config.session_count) return SIZE_MAX;
    return pool->session_specs[session_index].owner_worker;
}

int dp_worker_pool_find_session(const dp_worker_pool_t *pool,
                                uint64_t session_id,
                                size_t *out_session_index) {
    if (!pool || !out_session_index || pool->session_map_capacity == 0u)
        return -1;
    size_t slot = (size_t)mix64(session_id) &
                  (pool->session_map_capacity - 1u);
    for (size_t probes = 0u; probes < pool->session_map_capacity; ++probes) {
        const dp_worker_session_map_entry_t *entry = &pool->session_map[slot];
        if (!entry->used) return -1;
        if (entry->key == session_id) {
            *out_session_index = entry->session_index;
            return 0;
        }
        slot = (slot + 1u) & (pool->session_map_capacity - 1u);
    }
    return -1;
}

static dp_worker_submit_result_t submit_common(
    dp_worker_pool_t *pool, size_t session_index,
    const dp_b240_packed_batch32_t *packets, size_t batch_count,
    size_t tail_packet_count, dp_worker_completion_t *completion,
    void *job_user) {
    if (!pool || !packets || batch_count == 0u || batch_count > UINT32_MAX ||
        tail_packet_count == 0u || tail_packet_count > DP_B240_BATCH_WIDTH ||
        session_index >= pool->config.session_count)
        return DP_WORKER_SUBMIT_BAD_ARGUMENT;
    if (atomic_load_explicit(&pool->stop, memory_order_acquire) ||
        atomic_load_explicit(&pool->ingress_closed, memory_order_acquire))
        return DP_WORKER_SUBMIT_STOPPED;
    const size_t owner = pool->session_specs[session_index].owner_worker;
    dp_worker_state_t *worker = &pool->workers[owner];
    const uintptr_t token = current_thread_token();
    uintptr_t expected = 0u;
    if (!atomic_compare_exchange_strong_explicit(
            &worker->producer_token, &expected, token, memory_order_acq_rel,
            memory_order_acquire) && expected != token) {
        return DP_WORKER_SUBMIT_WRONG_PRODUCER;
    }
    if (completion) {
        unsigned state = atomic_load_explicit(&completion->state,
                                              memory_order_acquire);
        if (state == DP_WORKER_COMPLETION_PENDING ||
            state == DP_WORKER_COMPLETION_RUNNING)
            return DP_WORKER_SUBMIT_BAD_ARGUMENT;
        completion->accepted = 0u;
        completion->rejected = 0u;
        completion->worker_index = (uint32_t)owner;
        completion->session_index = (uint32_t)session_index;
        completion->error_code = 0;
        atomic_store_explicit(&completion->state,
                              DP_WORKER_COMPLETION_PENDING,
                              memory_order_release);
    }
    dp_worker_job_t job;
    memset(&job, 0, sizeof(job));
    job.packets = packets;
    job.completion = completion;
    job.job_user = job_user;
    job.session_index = (uint32_t)session_index;
    job.batch_count = (uint32_t)batch_count;
    job.tail_packet_count = (uint32_t)tail_packet_count;
    job.submitted_ns = now_ns(CLOCK_MONOTONIC);
    if (!queue_push(worker, &job)) {
        atomic_fetch_add_explicit(&worker->queue_full_events, 1u,
                                  memory_order_relaxed);
        if (completion)
            atomic_store_explicit(&completion->state,
                                  DP_WORKER_COMPLETION_IDLE,
                                  memory_order_release);
        return DP_WORKER_SUBMIT_QUEUE_FULL;
    }
    atomic_fetch_add_explicit(&worker->submitted_jobs, 1u,
                              memory_order_relaxed);
    return DP_WORKER_SUBMIT_OK;
}

dp_worker_submit_result_t dp_worker_pool_submit_index(
    dp_worker_pool_t *pool, size_t session_index,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion, void *job_user) {
    return submit_common(pool, session_index, packets, 1u,
                         DP_B240_BATCH_WIDTH, completion, job_user);
}

dp_worker_submit_result_t dp_worker_pool_submit_session(
    dp_worker_pool_t *pool, uint64_t session_id,
    const dp_b240_packed_batch32_t *packets,
    dp_worker_completion_t *completion, void *job_user) {
    size_t index = 0u;
    if (dp_worker_pool_find_session(pool, session_id, &index) != 0)
        return DP_WORKER_SUBMIT_UNKNOWN_SESSION;
    return submit_common(pool, index, packets, 1u, DP_B240_BATCH_WIDTH,
                         completion, job_user);
}

dp_worker_submit_result_t dp_worker_pool_submit_span_index(
    dp_worker_pool_t *pool, size_t session_index,
    const dp_b240_packed_batch32_t *batches, size_t batch_count,
    dp_worker_completion_t *completion, void *job_user) {
    return submit_common(pool, session_index, batches, batch_count,
                         DP_B240_BATCH_WIDTH, completion, job_user);
}

dp_worker_submit_result_t dp_worker_pool_submit_partial_index(
    dp_worker_pool_t *pool, size_t session_index,
    const dp_b240_packed_batch32_t *batch, size_t packet_count,
    dp_worker_completion_t *completion, void *job_user) {
    return submit_common(pool, session_index, batch, 1u, packet_count,
                         completion, job_user);
}

void dp_worker_completion_init(dp_worker_completion_t *completion) {
    if (!completion) return;
    memset(completion, 0, sizeof(*completion));
    atomic_init(&completion->state, DP_WORKER_COMPLETION_IDLE);
}

int dp_worker_completion_wait(dp_worker_completion_t *completion,
                              uint64_t timeout_ns) {
    if (!completion) return -1;
    const uint64_t start = now_ns(CLOCK_MONOTONIC);
    for (;;) {
        const unsigned state = atomic_load_explicit(&completion->state,
                                                    memory_order_acquire);
        if (state == DP_WORKER_COMPLETION_DONE) return 0;
        if (state == DP_WORKER_COMPLETION_INTERNAL_ERROR) return -1;
        if (timeout_ns != 0u && now_ns(CLOCK_MONOTONIC) - start >= timeout_ns)
            return 1;
        cpu_relax();
    }
}

uint64_t dp_worker_pool_completed_jobs(const dp_worker_pool_t *pool) {
    if (!pool) return 0u;
    uint64_t total = 0u;
    for (size_t i = 0; i < pool->config.worker_count; ++i)
        total += atomic_load_explicit(&pool->workers[i].processed_jobs,
                                      memory_order_acquire);
    return total;
}

int dp_worker_pool_wait_completed(const dp_worker_pool_t *pool,
                                  uint64_t target_jobs,
                                  uint64_t timeout_ns) {
    if (!pool) return -1;
    const uint64_t start = now_ns(CLOCK_MONOTONIC);
    while (dp_worker_pool_completed_jobs(pool) < target_jobs) {
        if (timeout_ns != 0u && now_ns(CLOCK_MONOTONIC) - start >= timeout_ns)
            return 1;
        cpu_relax();
    }
    return 0;
}

uint64_t dp_worker_pool_service_ns_per_batch_ewma(
    const dp_worker_pool_t *pool, size_t worker_index) {
    if (!pool || worker_index >= pool->config.worker_count) return 0u;
    return atomic_load_explicit(
        &pool->workers[worker_index].service_ns_per_batch_ewma,
        memory_order_relaxed);
}

size_t dp_worker_pool_pending_jobs(const dp_worker_pool_t *pool,
                                   size_t worker_index) {
    if (!pool || worker_index >= pool->config.worker_count) return 0u;
    return queue_depth(&pool->workers[worker_index].queue);
}

int dp_worker_pool_get_control_sample(
    const dp_worker_pool_t *pool, size_t worker_index,
    dp_worker_control_sample_t *out_sample) {
    if (!pool || !out_sample || worker_index >= pool->config.worker_count)
        return -1;
    const dp_worker_state_t *worker = &pool->workers[worker_index];
    memset(out_sample, 0, sizeof(*out_sample));
    out_sample->thread_cpu_ns = atomic_load_explicit(
        &worker->thread_cpu_ns, memory_order_relaxed);
    out_sample->active_elapsed_ns = atomic_load_explicit(
        &worker->active_elapsed_ns, memory_order_relaxed);
    out_sample->busy_wall_ns = atomic_load_explicit(
        &worker->total_service_ns, memory_order_relaxed);
    out_sample->processed_packets = atomic_load_explicit(
        &worker->processed_packets, memory_order_relaxed);
    out_sample->service_ns_per_batch_ewma = atomic_load_explicit(
        &worker->service_ns_per_batch_ewma, memory_order_relaxed);
    out_sample->pending_jobs = queue_depth(&worker->queue);
    return 0;
}

int dp_worker_pool_get_stats(const dp_worker_pool_t *pool,
                             size_t worker_index,
                             dp_worker_runtime_stats_t *out_stats) {
    if (!pool || !out_stats || worker_index >= pool->config.worker_count)
        return -1;
    const dp_worker_state_t *worker = &pool->workers[worker_index];
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->submitted_jobs = atomic_load_explicit(
        &worker->submitted_jobs, memory_order_relaxed);
    out_stats->processed_jobs = atomic_load_explicit(
        &worker->processed_jobs, memory_order_relaxed);
    out_stats->processed_packets = atomic_load_explicit(
        &worker->processed_packets, memory_order_relaxed);
    out_stats->accepted_packets = atomic_load_explicit(
        &worker->accepted_packets, memory_order_relaxed);
    out_stats->rejected_packets = atomic_load_explicit(
        &worker->rejected_packets, memory_order_relaxed);
    out_stats->queue_full_events = atomic_load_explicit(
        &worker->queue_full_events, memory_order_relaxed);
    out_stats->idle_spins = atomic_load_explicit(
        &worker->idle_spins, memory_order_relaxed);
    out_stats->max_queue_depth = atomic_load_explicit(
        &worker->max_queue_depth, memory_order_relaxed);
    out_stats->total_queue_wait_ns = atomic_load_explicit(
        &worker->total_queue_wait_ns, memory_order_relaxed);
    out_stats->max_queue_wait_ns = atomic_load_explicit(
        &worker->max_queue_wait_ns, memory_order_relaxed);
    out_stats->total_service_ns = atomic_load_explicit(
        &worker->total_service_ns, memory_order_relaxed);
    out_stats->max_service_ns = atomic_load_explicit(
        &worker->max_service_ns, memory_order_relaxed);
    out_stats->min_service_ns = atomic_load_explicit(
        &worker->min_service_ns, memory_order_relaxed);
    out_stats->total_service_jitter_ns = atomic_load_explicit(
        &worker->total_service_jitter_ns, memory_order_relaxed);
    out_stats->max_service_jitter_ns = atomic_load_explicit(
        &worker->max_service_jitter_ns, memory_order_relaxed);
    out_stats->service_ns_per_batch_ewma = atomic_load_explicit(
        &worker->service_ns_per_batch_ewma, memory_order_relaxed);
    for (size_t i = 0; i < pool->config.session_count; ++i) {
        const dp_worker_session_t *session = pool->sessions[i];
        if (!session || !session->initialized ||
            session->owner_worker != worker_index)
            continue;
        dp_replay_window_metrics_t replay_metrics;
        if (dp_replay_window_get_metrics(&session->receiver.replay_window,
                                         &replay_metrics) == 0) {
            out_stats->replay_fast_batch_commits +=
                replay_metrics.fast_batch_commits;
            out_stats->replay_fast_consecutive_batch_commits +=
                replay_metrics.fast_consecutive_batch_commits;
            out_stats->replay_fast_forward_batch_commits +=
                replay_metrics.fast_forward_batch_commits;
            out_stats->replay_hybrid_batch_commits +=
                replay_metrics.hybrid_batch_commits;
            out_stats->replay_slow_batch_commits +=
                replay_metrics.slow_batch_commits;
            out_stats->replay_rejected_lanes += replay_metrics.replay_lanes;
            out_stats->replay_error_lanes += replay_metrics.error_lanes;
            out_stats->replay_total_commit_ns +=
                replay_metrics.total_commit_ns;
            if (replay_metrics.max_commit_ns >
                out_stats->replay_max_commit_ns)
                out_stats->replay_max_commit_ns =
                    replay_metrics.max_commit_ns;
        }
    }
    out_stats->thread_cpu_ns = atomic_load_explicit(
        &worker->thread_cpu_ns, memory_order_relaxed);
    out_stats->active_elapsed_ns = atomic_load_explicit(
        &worker->active_elapsed_ns, memory_order_relaxed);
    out_stats->active_start_ns = atomic_load_explicit(
        &worker->active_start_ns, memory_order_acquire);
    out_stats->active_end_ns = atomic_load_explicit(
        &worker->active_end_ns, memory_order_acquire);
    out_stats->last_job_end_ns = atomic_load_explicit(
        &worker->last_job_end_ns, memory_order_acquire);
    out_stats->owned_sessions = worker->owned_sessions;
    out_stats->pending_jobs = queue_depth(&worker->queue);
    out_stats->cpu_id = worker->cpu_id;
    out_stats->affinity_ok = worker->affinity_ok;
    out_stats->numa_node = worker->numa_node;
    out_stats->numa_policy_ok = worker->numa_policy_ok;
    out_stats->requested_prefilter_backend =
        worker->requested_prefilter_backend;
    out_stats->prefilter_backend = worker->prefilter_backend;
    out_stats->requested_gcm_backend = worker->requested_gcm_backend;
    out_stats->gcm_backend = worker->gcm_backend;
    out_stats->signature_backend = worker->signature_backend;
    out_stats->dispatch = worker->dispatch;
    out_stats->backend_startup_self_test_ok =
        worker->backend_startup_self_test_ok;
    out_stats->prefetch_distance = worker->prefetch_distance;
    return 0;
}
