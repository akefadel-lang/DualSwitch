#define _GNU_SOURCE
#include "dp_cpu_gateway.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DP_CPU_GATEWAY_CACHELINE 64u

typedef struct {
    const dp_b240_packed_batch32_t *batches;
    dp_worker_completion_t *completion;
    void *job_user;
    size_t global_session_index;
    size_t batch_count;
    size_t tail_packet_count;
    uint64_t deadline_ns;
    uint32_t attempts;
    uint8_t occupied;
    uint8_t padding[3];
} dp_cpu_gateway_job_t;

typedef enum {
    DP_DYNAMIC_SLOT_FREE = 0,
    DP_DYNAMIC_SLOT_FILLING = 1,
    DP_DYNAMIC_SLOT_IN_FLIGHT = 2
} dp_dynamic_slot_state_t;

typedef struct {
    _Alignas(DP_CPU_GATEWAY_CACHELINE) dp_b240_packed_batch32_t batch;
    dp_worker_completion_t completion;
    size_t packet_count;
    uint64_t first_packet_ns;
    uint64_t coalesce_deadline_ns;
    uint64_t packet_deadline_ns;
    uint8_t state;
    uint8_t selected_width;
    uint8_t padding[6];
} dp_dynamic_slot_t;

typedef struct {
    dp_dynamic_slot_t *slots;
    size_t slot_count;
    size_t filling_slot;
    _Atomic uint64_t submitted_packets;
    _Atomic uint64_t completed_packets;
    _Atomic uint64_t accepted_packets;
    _Atomic uint64_t rejected_packets;
    _Atomic uint64_t expired_packets;
    _Atomic uint64_t blocked_flushes;
    _Atomic uint64_t flush_width_1;
    _Atomic uint64_t flush_width_4;
    _Atomic uint64_t flush_width_8;
    _Atomic uint64_t flush_width_16;
    _Atomic uint64_t flush_width_32;
    _Atomic uint64_t total_coalesce_wait_ns;
    _Atomic uint64_t max_coalesce_wait_ns;
} dp_dynamic_session_t;

typedef struct {
    _Alignas(DP_CPU_GATEWAY_CACHELINE) dp_overflow_lane_t lane;
    dp_cpu_gateway_job_t *jobs;
    _Atomic uintptr_t producer_token;
    _Atomic uint64_t direct_submits;
    _Atomic uint64_t buffered_submits;
    _Atomic uint64_t reinjected_submits;
    _Atomic uint64_t expired_jobs;
    _Atomic uint64_t dropped_jobs;
    _Atomic uint64_t wrong_producer_events;
} dp_cpu_gateway_worker_t;

struct dp_cpu_gateway {
    dp_cpu_gateway_config_t config;
    dp_domain_runtime_t *runtime;
    dp_cpu_gateway_worker_t *workers;
    size_t worker_count;
    size_t *domain_offsets;
    size_t domain_count;
    size_t session_count;
    dp_dynamic_session_t *dynamic_sessions;
    size_t dynamic_slot_count;
    uint64_t dynamic_deadline_ns;
    uint32_t max_reinject_attempts;
    size_t auto_reinject_budget;
    _Atomic unsigned closed;
};

static int is_power_of_two(size_t value) {
    return value >= 2u && (value & (value - 1u)) == 0u;
}

static size_t active_workers(const dp_domain_spec_t *domain) {
    size_t cap = domain->max_active_workers;
    if (cap == 0u) cap = DP_DOMAIN_RECOMMENDED_WORKERS_PER_MEMORY_DOMAIN;
    return domain->worker_count < cap ? domain->worker_count : cap;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint64_t saturating_add_u64(uint64_t left, uint64_t right) {
    return left > UINT64_MAX - right ? UINT64_MAX : left + right;
}

static void atomic_max_u64(_Atomic uint64_t *target, uint64_t value) {
    uint64_t current = atomic_load_explicit(target, memory_order_relaxed);
    while (current < value &&
           !atomic_compare_exchange_weak_explicit(
               target, &current, value, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static size_t span_packet_count(size_t batch_count, size_t tail_packet_count) {
    if (batch_count == 0u || tail_packet_count == 0u ||
        tail_packet_count > DP_B240_BATCH_WIDTH ||
        batch_count - 1u > (SIZE_MAX - tail_packet_count) / DP_B240_BATCH_WIDTH)
        return SIZE_MAX;
    return (batch_count - 1u) * DP_B240_BATCH_WIDTH + tail_packet_count;
}

static uint64_t job_bytes(size_t batch_count, size_t tail_packet_count) {
    const size_t packets = span_packet_count(batch_count, tail_packet_count);
    if (packets == SIZE_MAX || packets > UINT64_MAX / DP_PACKET_LEN)
        return UINT64_MAX;
    return (uint64_t)packets * DP_PACKET_LEN;
}

static uint8_t dynamic_width_for_count(size_t count) {
    if (count <= 1u) return 1u;
    if (count <= 4u) return 4u;
    if (count <= 8u) return 8u;
    if (count <= 16u) return 16u;
    return 32u;
}

static int dynamic_slot_due(const dp_dynamic_slot_t *slot,
                            uint64_t current_ns, int force) {
    if (!slot || slot->state != DP_DYNAMIC_SLOT_FILLING ||
        slot->packet_count == 0u)
        return 0;
    if (force || slot->packet_count == DP_B240_BATCH_WIDTH) return 1;
    if (slot->coalesce_deadline_ns != 0u &&
        current_ns >= slot->coalesce_deadline_ns)
        return 1;
    return slot->packet_deadline_ns != 0u &&
           current_ns >= slot->packet_deadline_ns;
}

static void dynamic_record_width(dp_dynamic_session_t *session,
                                 uint8_t width) {
    _Atomic uint64_t *counter = NULL;
    switch (width) {
        case 1u: counter = &session->flush_width_1; break;
        case 4u: counter = &session->flush_width_4; break;
        case 8u: counter = &session->flush_width_8; break;
        case 16u: counter = &session->flush_width_16; break;
        default: counter = &session->flush_width_32; break;
    }
    atomic_fetch_add_explicit(counter, 1u, memory_order_relaxed);
}

static void dynamic_clear_slot(dp_dynamic_session_t *session,
                               size_t slot_index) {
    dp_dynamic_slot_t *slot = &session->slots[slot_index];
    OPENSSL_cleanse(&slot->batch, sizeof(slot->batch));
    slot->packet_count = 0u;
    slot->first_packet_ns = 0u;
    slot->coalesce_deadline_ns = 0u;
    slot->packet_deadline_ns = 0u;
    slot->selected_width = 0u;
    slot->state = DP_DYNAMIC_SLOT_FREE;
    dp_worker_completion_init(&slot->completion);
    if (session->filling_slot == slot_index)
        session->filling_slot = SIZE_MAX;
}

static void dynamic_reap_session(dp_dynamic_session_t *session) {
    if (!session || !session->slots) return;
    for (size_t i = 0u; i < session->slot_count; ++i) {
        dp_dynamic_slot_t *slot = &session->slots[i];
        if (slot->state != DP_DYNAMIC_SLOT_IN_FLIGHT) continue;
        const unsigned state = atomic_load_explicit(&slot->completion.state,
                                                    memory_order_acquire);
        if (state != DP_WORKER_COMPLETION_DONE &&
            state != DP_WORKER_COMPLETION_INTERNAL_ERROR)
            continue;
        atomic_fetch_add_explicit(&session->completed_packets,
                                  slot->packet_count, memory_order_relaxed);
        atomic_fetch_add_explicit(&session->accepted_packets,
                                  slot->completion.accepted,
                                  memory_order_relaxed);
        atomic_fetch_add_explicit(&session->rejected_packets,
                                  slot->completion.rejected,
                                  memory_order_relaxed);
        dynamic_clear_slot(session, i);
    }
}

static size_t dynamic_find_free_slot(dp_dynamic_session_t *session) {
    for (size_t i = 0u; i < session->slot_count; ++i)
        if (session->slots[i].state == DP_DYNAMIC_SLOT_FREE) return i;
    return SIZE_MAX;
}

static uintptr_t current_thread_token(void) {
    const pthread_t self = pthread_self();
    uintptr_t token = 0u;
    const size_t copy = sizeof(self) < sizeof(token) ? sizeof(self) : sizeof(token);
    memcpy(&token, &self, copy);
    return token == 0u ? 1u : token;
}

static int bind_producer(dp_cpu_gateway_worker_t *worker) {
    const uintptr_t token = current_thread_token();
    uintptr_t expected = 0u;
    if (atomic_compare_exchange_strong_explicit(
            &worker->producer_token, &expected, token,
            memory_order_acq_rel, memory_order_acquire))
        return 0;
    if (expected == token) return 0;
    atomic_fetch_add_explicit(&worker->wrong_producer_events, 1u,
                              memory_order_relaxed);
    return -1;
}

static int route_worker(const dp_cpu_gateway_t *gateway,
                        size_t global_session_index,
                        size_t *out_domain_index,
                        size_t *out_worker_index,
                        size_t *out_flat_index) {
    if (!gateway || global_session_index >= gateway->session_count) return -1;
    size_t domain = 0u, worker = 0u;
    if (dp_domain_runtime_session_route(gateway->runtime,
                                        global_session_index,
                                        &domain, &worker, NULL) != 0 ||
        domain >= gateway->domain_count ||
        worker >= gateway->domain_offsets[domain + 1u] -
                  gateway->domain_offsets[domain])
        return -1;
    if (out_domain_index) *out_domain_index = domain;
    if (out_worker_index) *out_worker_index = worker;
    if (out_flat_index) *out_flat_index = gateway->domain_offsets[domain] + worker;
    return 0;
}

static void completion_buffered(dp_worker_completion_t *completion,
                                size_t worker_index,
                                size_t session_index) {
    if (!completion) return;
    completion->accepted = 0u;
    completion->rejected = 0u;
    completion->worker_index = (uint32_t)worker_index;
    completion->session_index = (uint32_t)session_index;
    completion->error_code = 0;
    atomic_store_explicit(&completion->state,
                          DP_WORKER_COMPLETION_BUFFERED,
                          memory_order_release);
}

static void completion_failed(dp_worker_completion_t *completion,
                              size_t worker_index,
                              size_t session_index,
                              size_t total_packets,
                              int error_code) {
    if (!completion) return;
    completion->accepted = 0u;
    completion->rejected = total_packets;
    completion->worker_index = (uint32_t)worker_index;
    completion->session_index = (uint32_t)session_index;
    completion->error_code = error_code;
    atomic_store_explicit(&completion->state,
                          DP_WORKER_COMPLETION_INTERNAL_ERROR,
                          memory_order_release);
}

static int completion_available(const dp_worker_completion_t *completion) {
    if (!completion) return 1;
    const unsigned state = atomic_load_explicit(&completion->state,
                                                memory_order_acquire);
    return state != DP_WORKER_COMPLETION_PENDING &&
           state != DP_WORKER_COMPLETION_RUNNING &&
           state != DP_WORKER_COMPLETION_BUFFERED;
}

static void clear_job(dp_cpu_gateway_job_t *job) {
    memset(job, 0, sizeof(*job));
}

static dp_cpu_gateway_submit_result_t buffer_job(
    dp_cpu_gateway_t *gateway,
    size_t flat_worker_index,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batches,
    size_t batch_count,
    size_t tail_packet_count,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns) {
    if (gateway->config.overflow_capacity == 0u)
        return DP_CPU_GATEWAY_FULL;
    dp_cpu_gateway_worker_t *worker = &gateway->workers[flat_worker_index];
    if (bind_producer(worker) != 0) return DP_CPU_GATEWAY_WRONG_PRODUCER;
    const size_t total_packets = span_packet_count(batch_count,
                                                   tail_packet_count);
    if (total_packets == SIZE_MAX) return DP_CPU_GATEWAY_BAD_ARGUMENT;

    const uint64_t current = now_ns();
    uint64_t selected_ttl = ttl_ns;
    if (selected_ttl == 0u)
        selected_ttl = gateway->config.overflow_default_ttl_ns;
    const uint64_t deadline = selected_ttl == UINT64_MAX || selected_ttl == 0u
        ? 0u : saturating_add_u64(current, selected_ttl);
    if (deadline != 0u && current >= deadline) {
        completion_failed(completion, flat_worker_index,
                          global_session_index, total_packets, ETIMEDOUT);
        atomic_fetch_add_explicit(&worker->expired_jobs, 1u,
                                  memory_order_relaxed);
        return DP_CPU_GATEWAY_EXPIRED;
    }

    const uint64_t bytes_required = job_bytes(batch_count, tail_packet_count);
    if (bytes_required == UINT64_MAX || bytes_required > UINT32_MAX) {
        completion_failed(completion, flat_worker_index,
                          global_session_index, total_packets, E2BIG);
        atomic_fetch_add_explicit(&worker->dropped_jobs, 1u,
                                  memory_order_relaxed);
        return DP_CPU_GATEWAY_FULL;
    }
    const size_t head = atomic_load_explicit(&worker->lane.head.value,
                                             memory_order_relaxed);
    const size_t tail = atomic_load_explicit(&worker->lane.tail.value,
                                             memory_order_acquire);
    const uint64_t used_bytes = atomic_load_explicit(
        &worker->lane.used_bytes.value, memory_order_acquire);
    if (head - tail >= worker->lane.capacity ||
        used_bytes > worker->lane.max_bytes - bytes_required) {
        completion_failed(completion, flat_worker_index,
                          global_session_index, total_packets, ENOBUFS);
        atomic_fetch_add_explicit(&worker->dropped_jobs, 1u,
                                  memory_order_relaxed);
        return DP_CPU_GATEWAY_FULL;
    }
    const size_t slot = head & worker->lane.mask;
    dp_cpu_gateway_job_t *job = &worker->jobs[slot];
    job->batches = batches;
    job->completion = completion;
    job->job_user = job_user;
    job->global_session_index = global_session_index;
    job->batch_count = batch_count;
    job->tail_packet_count = tail_packet_count;
    job->deadline_ns = deadline;
    job->attempts = 0u;
    job->occupied = 1u;

    dp_pipeline_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.buffer_id = slot;
    desc.sequence = atomic_load_explicit(&worker->buffered_submits,
                                         memory_order_relaxed) + 1u;
    desc.arrival_ns = current;
    desc.deadline_ns = deadline;
    desc.length = (uint32_t)bytes_required;
    desc.session_shard = global_session_index > UINT32_MAX
        ? UINT32_MAX : (uint32_t)global_session_index;
    desc.stage = 1u;

    const dp_overflow_push_result_t pushed =
        dp_overflow_lane_try_push(&worker->lane, &desc, current);
    if (pushed != DP_OVERFLOW_PUSH_OK) {
        clear_job(job);
        const int error = pushed == DP_OVERFLOW_PUSH_EXPIRED
            ? ETIMEDOUT : ENOBUFS;
        completion_failed(completion, flat_worker_index,
                          global_session_index, total_packets, error);
        if (pushed == DP_OVERFLOW_PUSH_EXPIRED)
            atomic_fetch_add_explicit(&worker->expired_jobs, 1u,
                                      memory_order_relaxed);
        else
            atomic_fetch_add_explicit(&worker->dropped_jobs, 1u,
                                      memory_order_relaxed);
        return pushed == DP_OVERFLOW_PUSH_EXPIRED
            ? DP_CPU_GATEWAY_EXPIRED : DP_CPU_GATEWAY_FULL;
    }

    completion_buffered(completion, flat_worker_index, global_session_index);
    atomic_fetch_add_explicit(&worker->buffered_submits, 1u,
                              memory_order_relaxed);
    return DP_CPU_GATEWAY_BUFFERED;
}

int dp_cpu_gateway_create(dp_cpu_gateway_t **out_gateway,
                          const dp_cpu_gateway_config_t *config,
                          const dp_domain_session_spec_t *sessions) {
    if (!out_gateway || !config || !sessions ||
        config->runtime.domain_count == 0u || !config->runtime.domains ||
        config->runtime.session_count == 0u)
        return -1;
    if (config->overflow_capacity != 0u &&
        !is_power_of_two(config->overflow_capacity))
        return -1;
    const size_t dynamic_slots = config->dynamic_slots_per_session
        ? config->dynamic_slots_per_session : 4u;
    if (config->enable_dynamic_batching && !is_power_of_two(dynamic_slots))
        return -1;
    *out_gateway = NULL;

    dp_cpu_gateway_t *gateway = calloc(1u, sizeof(*gateway));
    if (!gateway) return -1;
    gateway->config = *config;
    gateway->domain_count = config->runtime.domain_count;
    gateway->session_count = config->runtime.session_count;
    gateway->max_reinject_attempts = config->overflow_max_reinject_attempts
        ? config->overflow_max_reinject_attempts : 8u;
    gateway->auto_reinject_budget = config->overflow_auto_reinject_budget
        ? config->overflow_auto_reinject_budget : 1u;
    gateway->dynamic_slot_count = dynamic_slots;
    gateway->dynamic_deadline_ns = config->dynamic_batch_deadline_ns
        ? config->dynamic_batch_deadline_ns : UINT64_C(50000);
    atomic_init(&gateway->closed, 0u);

    gateway->domain_offsets = calloc(gateway->domain_count + 1u,
                                     sizeof(*gateway->domain_offsets));
    if (!gateway->domain_offsets) {
        free(gateway);
        return -1;
    }
    for (size_t d = 0; d < gateway->domain_count; ++d) {
        const size_t count = active_workers(&config->runtime.domains[d]);
        if (count == 0u || gateway->domain_offsets[d] > SIZE_MAX - count) {
            dp_cpu_gateway_destroy(gateway);
            return -1;
        }
        gateway->domain_offsets[d + 1u] = gateway->domain_offsets[d] + count;
    }
    gateway->worker_count = gateway->domain_offsets[gateway->domain_count];

    if (dp_domain_runtime_create(&gateway->runtime, &config->runtime,
                                 sessions) != 0 ||
        dp_domain_runtime_worker_count(gateway->runtime) !=
            gateway->worker_count) {
        dp_cpu_gateway_destroy(gateway);
        return -1;
    }

    gateway->workers = calloc(gateway->worker_count,
                              sizeof(*gateway->workers));
    if (!gateway->workers) {
        dp_cpu_gateway_destroy(gateway);
        return -1;
    }
    for (size_t i = 0u; i < gateway->worker_count; ++i) {
        atomic_init(&gateway->workers[i].producer_token, 0u);
        atomic_init(&gateway->workers[i].direct_submits, 0u);
        atomic_init(&gateway->workers[i].buffered_submits, 0u);
        atomic_init(&gateway->workers[i].reinjected_submits, 0u);
        atomic_init(&gateway->workers[i].expired_jobs, 0u);
        atomic_init(&gateway->workers[i].dropped_jobs, 0u);
        atomic_init(&gateway->workers[i].wrong_producer_events, 0u);
    }

    if (config->overflow_capacity != 0u) {
        const uint32_t buffering = config->overflow_buffering_wm
            ? config->overflow_buffering_wm : 2500u;
        const uint32_t low = config->overflow_low_wm
            ? config->overflow_low_wm : 5000u;
        const uint32_t high = config->overflow_high_wm
            ? config->overflow_high_wm : 7500u;
        const uint32_t shedding = config->overflow_shedding_wm
            ? config->overflow_shedding_wm : 9000u;
        uint64_t max_bytes = config->overflow_max_bytes;
        if (max_bytes == 0u) {
            const uint64_t per_job = sizeof(dp_b240_packed_batch32_t);
            max_bytes = config->overflow_capacity > UINT64_MAX / per_job
                ? UINT64_MAX
                : config->overflow_capacity * per_job;
        }
        for (size_t i = 0; i < gateway->worker_count; ++i) {
            dp_cpu_gateway_worker_t *worker = &gateway->workers[i];
            worker->jobs = calloc(config->overflow_capacity,
                                  sizeof(*worker->jobs));
            if (!worker->jobs || dp_overflow_lane_init(
                    &worker->lane, config->overflow_capacity, max_bytes,
                    buffering, low, high, shedding) != 0) {
                dp_cpu_gateway_destroy(gateway);
                return -1;
            }
        }
    }

    if (config->enable_dynamic_batching) {
        gateway->dynamic_sessions = calloc(gateway->session_count,
                                           sizeof(*gateway->dynamic_sessions));
        if (!gateway->dynamic_sessions) {
            dp_cpu_gateway_destroy(gateway);
            return -1;
        }
        for (size_t session_index = 0u;
             session_index < gateway->session_count; ++session_index) {
            dp_dynamic_session_t *session =
                &gateway->dynamic_sessions[session_index];
            void *memory = NULL;
            if (posix_memalign(&memory, DP_CPU_GATEWAY_CACHELINE,
                               gateway->dynamic_slot_count *
                                   sizeof(dp_dynamic_slot_t)) != 0) {
                dp_cpu_gateway_destroy(gateway);
                return -1;
            }
            memset(memory, 0, gateway->dynamic_slot_count *
                              sizeof(dp_dynamic_slot_t));
            session->slots = memory;
            session->slot_count = gateway->dynamic_slot_count;
            session->filling_slot = SIZE_MAX;
            for (size_t slot = 0u; slot < session->slot_count; ++slot)
                dp_worker_completion_init(&session->slots[slot].completion);
            atomic_init(&session->submitted_packets, 0u);
            atomic_init(&session->completed_packets, 0u);
            atomic_init(&session->accepted_packets, 0u);
            atomic_init(&session->rejected_packets, 0u);
            atomic_init(&session->expired_packets, 0u);
            atomic_init(&session->blocked_flushes, 0u);
            atomic_init(&session->flush_width_1, 0u);
            atomic_init(&session->flush_width_4, 0u);
            atomic_init(&session->flush_width_8, 0u);
            atomic_init(&session->flush_width_16, 0u);
            atomic_init(&session->flush_width_32, 0u);
            atomic_init(&session->total_coalesce_wait_ns, 0u);
            atomic_init(&session->max_coalesce_wait_ns, 0u);
        }
    }

    *out_gateway = gateway;
    return 0;
}

void dp_cpu_gateway_release(dp_cpu_gateway_t *gateway) {
    if (gateway && gateway->runtime) dp_domain_runtime_release(gateway->runtime);
}

size_t dp_cpu_gateway_pending_overflow(const dp_cpu_gateway_t *gateway) {
    if (!gateway || !gateway->workers ||
        gateway->config.overflow_capacity == 0u) return 0u;
    size_t pending = 0u;
    for (size_t i = 0; i < gateway->worker_count; ++i) {
        const size_t count = dp_overflow_lane_pending_items(
            &gateway->workers[i].lane);
        pending = pending > SIZE_MAX - count ? SIZE_MAX : pending + count;
    }
    return pending;
}

int dp_cpu_gateway_close_ingress(dp_cpu_gateway_t *gateway) {
    if (!gateway || !gateway->runtime) return -1;
    if (dp_cpu_gateway_pending_overflow(gateway) != 0u ||
        dp_cpu_gateway_pending_dynamic_packets(gateway) != 0u) return -1;
    atomic_store_explicit(&gateway->closed, 1u, memory_order_release);
    if (gateway->workers && gateway->config.overflow_capacity != 0u) {
        for (size_t i = 0; i < gateway->worker_count; ++i)
            dp_overflow_lane_close(&gateway->workers[i].lane);
    }
    dp_domain_runtime_close_ingress(gateway->runtime);
    return 0;
}

int dp_cpu_gateway_wait_drained(const dp_cpu_gateway_t *gateway,
                                uint64_t timeout_ns) {
    if (!gateway || !gateway->runtime ||
        dp_cpu_gateway_pending_overflow(gateway) != 0u ||
        dp_cpu_gateway_pending_dynamic_packets(gateway) != 0u)
        return -1;
    return dp_domain_runtime_wait_drained(gateway->runtime, timeout_ns);
}

void dp_cpu_gateway_destroy(dp_cpu_gateway_t *gateway) {
    if (!gateway) return;
    if (gateway->workers) {
        for (size_t i = 0; i < gateway->worker_count; ++i) {
            dp_cpu_gateway_worker_t *worker = &gateway->workers[i];
            if (worker->jobs) {
                const size_t capacity = worker->lane.capacity;
                for (size_t slot = 0; slot < capacity; ++slot) {
                    dp_cpu_gateway_job_t *job = &worker->jobs[slot];
                    if (job->occupied) {
                        completion_failed(job->completion, i,
                                          job->global_session_index,
                                          span_packet_count(
                                              job->batch_count,
                                              job->tail_packet_count),
                                          ECANCELED);
                    }
                }
            }
            if (gateway->config.overflow_capacity != 0u) {
                dp_overflow_lane_close(&worker->lane);
                dp_overflow_lane_destroy(&worker->lane);
            }
            free(worker->jobs);
        }
    }
    if (gateway->runtime) dp_domain_runtime_destroy(gateway->runtime);
    if (gateway->dynamic_sessions) {
        for (size_t i = 0u; i < gateway->session_count; ++i) {
            dp_dynamic_session_t *session = &gateway->dynamic_sessions[i];
            if (session->slots) {
                OPENSSL_cleanse(session->slots,
                                session->slot_count * sizeof(*session->slots));
                free(session->slots);
            }
        }
        free(gateway->dynamic_sessions);
    }
    free(gateway->workers);
    free(gateway->domain_offsets);
    free(gateway);
}

int dp_cpu_gateway_service_overflow(dp_cpu_gateway_t *gateway,
                                    size_t domain_index,
                                    size_t worker_index,
                                    size_t budget) {
    if (!gateway || !gateway->runtime || !gateway->workers ||
        gateway->config.overflow_capacity == 0u || budget == 0u ||
        domain_index >= gateway->domain_count ||
        worker_index >= gateway->domain_offsets[domain_index + 1u] -
                        gateway->domain_offsets[domain_index])
        return -1;
    const size_t flat = gateway->domain_offsets[domain_index] + worker_index;
    dp_cpu_gateway_worker_t *worker = &gateway->workers[flat];
    if (bind_producer(worker) != 0) return -1;

    int reinjected = 0;
    while ((size_t)reinjected < budget) {
        dp_pipeline_desc_t desc;
        if (!dp_overflow_lane_try_peek(&worker->lane, &desc)) break;
        if (desc.buffer_id >= worker->lane.capacity) return -1;
        dp_cpu_gateway_job_t *job = &worker->jobs[desc.buffer_id];
        if (!job->occupied) return -1;

        const uint64_t current = now_ns();
        if (job->deadline_ns != 0u && current >= job->deadline_ns) {
            completion_failed(job->completion, flat,
                              job->global_session_index,
                              span_packet_count(job->batch_count,
                                                job->tail_packet_count),
                              ETIMEDOUT);
            atomic_fetch_add_explicit(&worker->expired_jobs, 1u,
                                      memory_order_relaxed);
            atomic_fetch_add_explicit(&worker->dropped_jobs, 1u,
                                      memory_order_relaxed);
            (void)dp_overflow_lane_consume(&worker->lane, NULL);
            clear_job(job);
            continue;
        }

        const dp_worker_submit_result_t rc =
            job->batch_count == 1u &&
            job->tail_packet_count != DP_B240_BATCH_WIDTH
            ? dp_domain_runtime_submit_partial_index(
                  gateway->runtime, job->global_session_index,
                  job->batches, job->tail_packet_count,
                  job->completion, job->job_user)
            : dp_domain_runtime_submit_span_index(
                  gateway->runtime, job->global_session_index,
                  job->batches, job->batch_count,
                  job->completion, job->job_user);
        if (rc == DP_WORKER_SUBMIT_OK) {
            (void)dp_overflow_lane_consume(&worker->lane, NULL);
            clear_job(job);
            atomic_fetch_add_explicit(&worker->reinjected_submits, 1u,
                                      memory_order_relaxed);
            ++reinjected;
            continue;
        }
        if (rc == DP_WORKER_SUBMIT_OVERLOADED ||
            rc == DP_WORKER_SUBMIT_QUEUE_FULL) {
            ++job->attempts;
            if (job->attempts < gateway->max_reinject_attempts) break;
            completion_failed(job->completion, flat,
                              job->global_session_index,
                              span_packet_count(job->batch_count,
                                                job->tail_packet_count),
                              EAGAIN);
            atomic_fetch_add_explicit(&worker->dropped_jobs, 1u,
                                      memory_order_relaxed);
            (void)dp_overflow_lane_consume(&worker->lane, NULL);
            clear_job(job);
            continue;
        }
        if (rc == DP_WORKER_SUBMIT_WRONG_PRODUCER) {
            atomic_fetch_add_explicit(&worker->wrong_producer_events, 1u,
                                      memory_order_relaxed);
            return -1;
        }

        completion_failed(job->completion, flat,
                          job->global_session_index,
                          span_packet_count(job->batch_count,
                                            job->tail_packet_count),
                          rc == DP_WORKER_SUBMIT_STOPPED ? ECANCELED : EINVAL);
        atomic_fetch_add_explicit(&worker->dropped_jobs, 1u,
                                  memory_order_relaxed);
        (void)dp_overflow_lane_consume(&worker->lane, NULL);
        clear_job(job);
    }
    return reinjected;
}

int dp_cpu_gateway_service_session_overflow(dp_cpu_gateway_t *gateway,
                                            size_t global_session_index,
                                            size_t budget) {
    size_t domain = 0u, worker = 0u;
    if (route_worker(gateway, global_session_index,
                     &domain, &worker, NULL) != 0)
        return -1;
    return dp_cpu_gateway_service_overflow(gateway, domain, worker, budget);
}

static dp_cpu_gateway_submit_result_t submit_span_common(
    dp_cpu_gateway_t *gateway,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batches,
    size_t batch_count,
    size_t tail_packet_count,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns) {
    if (!gateway || !gateway->runtime || !batches || batch_count == 0u ||
        batch_count > UINT32_MAX || tail_packet_count == 0u ||
        tail_packet_count > DP_B240_BATCH_WIDTH ||
        global_session_index >= gateway->session_count ||
        !completion_available(completion))
        return DP_CPU_GATEWAY_BAD_ARGUMENT;
    if (atomic_load_explicit(&gateway->closed, memory_order_acquire))
        return DP_CPU_GATEWAY_STOPPED;

    size_t domain = 0u, worker_index = 0u, flat = 0u;
    if (route_worker(gateway, global_session_index,
                     &domain, &worker_index, &flat) != 0)
        return DP_CPU_GATEWAY_BAD_ARGUMENT;

    if (gateway->workers) {
        dp_cpu_gateway_worker_t *worker = &gateway->workers[flat];
        if (bind_producer(worker) != 0)
            return DP_CPU_GATEWAY_WRONG_PRODUCER;
        if (gateway->config.overflow_capacity != 0u &&
            dp_overflow_lane_pending_items(&worker->lane) != 0u) {
            (void)dp_cpu_gateway_service_overflow(
                gateway, domain, worker_index, gateway->auto_reinject_budget);
            if (dp_overflow_lane_pending_items(&worker->lane) != 0u)
                return buffer_job(gateway, flat, global_session_index,
                                  batches, batch_count, tail_packet_count,
                                  completion, job_user, ttl_ns);
        }
    }

    const dp_worker_submit_result_t rc =
        batch_count == 1u && tail_packet_count != DP_B240_BATCH_WIDTH
        ? dp_domain_runtime_submit_partial_index(
              gateway->runtime, global_session_index, batches,
              tail_packet_count, completion, job_user)
        : dp_domain_runtime_submit_span_index(
              gateway->runtime, global_session_index, batches, batch_count,
              completion, job_user);
    if (rc == DP_WORKER_SUBMIT_OK) {
        if (gateway->workers)
            atomic_fetch_add_explicit(&gateway->workers[flat].direct_submits,
                                      1u, memory_order_relaxed);
        return DP_CPU_GATEWAY_ACCEPTED;
    }
    if (rc == DP_WORKER_SUBMIT_OVERLOADED ||
        rc == DP_WORKER_SUBMIT_QUEUE_FULL)
        return buffer_job(gateway, flat, global_session_index,
                          batches, batch_count, tail_packet_count,
                          completion, job_user, ttl_ns);
    if (rc == DP_WORKER_SUBMIT_WRONG_PRODUCER)
        return DP_CPU_GATEWAY_WRONG_PRODUCER;
    if (rc == DP_WORKER_SUBMIT_STOPPED)
        return DP_CPU_GATEWAY_STOPPED;
    return rc == DP_WORKER_SUBMIT_BAD_ARGUMENT ||
           rc == DP_WORKER_SUBMIT_UNKNOWN_SESSION
        ? DP_CPU_GATEWAY_BAD_ARGUMENT : DP_CPU_GATEWAY_INTERNAL_ERROR;
}

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_span_index(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    const dp_b240_packed_batch32_t *batches, size_t batch_count,
    dp_worker_completion_t *completion, void *job_user, uint64_t ttl_ns) {
    return submit_span_common(gateway, global_session_index, batches,
                              batch_count, DP_B240_BATCH_WIDTH, completion,
                              job_user, ttl_ns);
}

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_partial_index(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    const dp_b240_packed_batch32_t *batch, size_t packet_count,
    dp_worker_completion_t *completion, void *job_user, uint64_t ttl_ns) {
    return submit_span_common(gateway, global_session_index, batch, 1u,
                              packet_count, completion, job_user, ttl_ns);
}

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_index(
    dp_cpu_gateway_t *gateway,
    size_t global_session_index,
    const dp_b240_packed_batch32_t *batch,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns) {
    return dp_cpu_gateway_submit_span_index(gateway, global_session_index,
                                            batch, 1u, completion,
                                            job_user, ttl_ns);
}

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_session(
    dp_cpu_gateway_t *gateway,
    uint64_t session_id,
    const dp_b240_packed_batch32_t *batch,
    dp_worker_completion_t *completion,
    void *job_user,
    uint64_t ttl_ns) {
    if (!gateway || !gateway->runtime) return DP_CPU_GATEWAY_BAD_ARGUMENT;
    size_t index = 0u;
    if (dp_domain_runtime_find_session(gateway->runtime,
                                       session_id, &index) != 0)
        return DP_CPU_GATEWAY_BAD_ARGUMENT;
    return dp_cpu_gateway_submit_index(gateway, index, batch,
                                       completion, job_user, ttl_ns);
}

static dp_cpu_gateway_submit_result_t dynamic_flush_slot(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    dp_dynamic_session_t *session, size_t slot_index,
    uint64_t current_ns, int force) {
    dp_dynamic_slot_t *slot = &session->slots[slot_index];
    if (slot->state != DP_DYNAMIC_SLOT_FILLING || slot->packet_count == 0u)
        return DP_CPU_GATEWAY_BAD_ARGUMENT;
    if (slot->packet_deadline_ns != 0u &&
        current_ns >= slot->packet_deadline_ns) {
        atomic_fetch_add_explicit(&session->expired_packets,
                                  slot->packet_count, memory_order_relaxed);
        dynamic_clear_slot(session, slot_index);
        return DP_CPU_GATEWAY_EXPIRED;
    }
    if (!force && slot->packet_count < DP_B240_BATCH_WIDTH &&
        current_ns < slot->coalesce_deadline_ns)
        return DP_CPU_GATEWAY_BUFFERED;

    const uint64_t ttl = slot->packet_deadline_ns == 0u
        ? UINT64_MAX : slot->packet_deadline_ns - current_ns;
    const size_t packet_count = slot->packet_count;
    const dp_cpu_gateway_submit_result_t result =
        dp_cpu_gateway_submit_partial_index(
            gateway, global_session_index, &slot->batch, packet_count,
            &slot->completion, NULL, ttl);
    if (result == DP_CPU_GATEWAY_ACCEPTED ||
        result == DP_CPU_GATEWAY_BUFFERED) {
        slot->selected_width = dynamic_width_for_count(packet_count);
        dynamic_record_width(session, slot->selected_width);
        const uint64_t wait_ns = current_ns >= slot->first_packet_ns
            ? current_ns - slot->first_packet_ns : 0u;
        atomic_fetch_add_explicit(&session->total_coalesce_wait_ns,
                                  wait_ns, memory_order_relaxed);
        atomic_max_u64(&session->max_coalesce_wait_ns, wait_ns);
        slot->state = DP_DYNAMIC_SLOT_IN_FLIGHT;
        if (session->filling_slot == slot_index)
            session->filling_slot = SIZE_MAX;
        return result;
    }
    if (result == DP_CPU_GATEWAY_FULL) {
        atomic_fetch_add_explicit(&session->blocked_flushes, 1u,
                                  memory_order_relaxed);
        return result;
    }
    if (result == DP_CPU_GATEWAY_EXPIRED) {
        atomic_fetch_add_explicit(&session->expired_packets, packet_count,
                                  memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(&session->rejected_packets, packet_count,
                                  memory_order_relaxed);
    }
    dynamic_clear_slot(session, slot_index);
    return result;
}

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_packet_index(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    const uint8_t packet[DP_PACKET_LEN], uint64_t ttl_ns) {
    if (!gateway || !packet || !gateway->dynamic_sessions ||
        global_session_index >= gateway->session_count)
        return DP_CPU_GATEWAY_BAD_ARGUMENT;
    if (atomic_load_explicit(&gateway->closed, memory_order_acquire))
        return DP_CPU_GATEWAY_STOPPED;

    size_t domain = 0u, worker_index = 0u, flat = 0u;
    if (route_worker(gateway, global_session_index,
                     &domain, &worker_index, &flat) != 0)
        return DP_CPU_GATEWAY_BAD_ARGUMENT;
    if (bind_producer(&gateway->workers[flat]) != 0)
        return DP_CPU_GATEWAY_WRONG_PRODUCER;

    dp_dynamic_session_t *session =
        &gateway->dynamic_sessions[global_session_index];
    dynamic_reap_session(session);
    const uint64_t current = now_ns();

    if (session->filling_slot != SIZE_MAX) {
        dp_dynamic_slot_t *existing =
            &session->slots[session->filling_slot];
        if (dynamic_slot_due(existing, current, 0)) {
            const dp_cpu_gateway_submit_result_t flushed = dynamic_flush_slot(
                gateway, global_session_index, session,
                session->filling_slot, current, 0);
            if (flushed == DP_CPU_GATEWAY_FULL)
                return DP_CPU_GATEWAY_FULL;
        }
    }

    if (session->filling_slot == SIZE_MAX) {
        const size_t free_slot = dynamic_find_free_slot(session);
        if (free_slot == SIZE_MAX) return DP_CPU_GATEWAY_FULL;
        session->filling_slot = free_slot;
        dp_dynamic_slot_t *slot = &session->slots[free_slot];
        slot->state = DP_DYNAMIC_SLOT_FILLING;
        slot->first_packet_ns = current;
        slot->coalesce_deadline_ns = saturating_add_u64(
            current, gateway->dynamic_deadline_ns);
        slot->packet_deadline_ns = 0u;
    }

    dp_dynamic_slot_t *slot = &session->slots[session->filling_slot];
    if (slot->packet_count >= DP_B240_BATCH_WIDTH)
        return DP_CPU_GATEWAY_FULL;
    memcpy(slot->batch.wire[slot->packet_count], packet, DP_PACKET_LEN);
    ++slot->packet_count;
    atomic_fetch_add_explicit(&session->submitted_packets, 1u,
                              memory_order_relaxed);

    uint64_t selected_ttl = ttl_ns;
    if (selected_ttl == 0u)
        selected_ttl = gateway->config.overflow_default_ttl_ns;
    if (selected_ttl != 0u && selected_ttl != UINT64_MAX) {
        const uint64_t deadline = saturating_add_u64(current, selected_ttl);
        if (slot->packet_deadline_ns == 0u ||
            deadline < slot->packet_deadline_ns)
            slot->packet_deadline_ns = deadline;
    }

    if (slot->packet_count == DP_B240_BATCH_WIDTH)
        return dynamic_flush_slot(gateway, global_session_index, session,
                                  session->filling_slot, current, 1);
    return DP_CPU_GATEWAY_BUFFERED;
}

dp_cpu_gateway_submit_result_t dp_cpu_gateway_submit_packet_session(
    dp_cpu_gateway_t *gateway, uint64_t session_id,
    const uint8_t packet[DP_PACKET_LEN], uint64_t ttl_ns) {
    if (!gateway || !gateway->runtime) return DP_CPU_GATEWAY_BAD_ARGUMENT;
    size_t index = 0u;
    if (dp_domain_runtime_find_session(gateway->runtime,
                                       session_id, &index) != 0)
        return DP_CPU_GATEWAY_BAD_ARGUMENT;
    return dp_cpu_gateway_submit_packet_index(gateway, index, packet, ttl_ns);
}

int dp_cpu_gateway_service_dynamic(dp_cpu_gateway_t *gateway,
                                   uint64_t current_ns, size_t budget,
                                   int force) {
    if (!gateway || !gateway->dynamic_sessions || budget == 0u) return -1;
    if (current_ns == 0u) current_ns = now_ns();
    int flushed = 0;
    size_t attempts = 0u;
    for (size_t index = 0u;
         index < gateway->session_count && attempts < budget; ++index) {
        dp_dynamic_session_t *session = &gateway->dynamic_sessions[index];
        dynamic_reap_session(session);
        if (session->filling_slot == SIZE_MAX) continue;
        dp_dynamic_slot_t *slot = &session->slots[session->filling_slot];
        if (!dynamic_slot_due(slot, current_ns, force)) continue;
        ++attempts;
        const dp_cpu_gateway_submit_result_t result = dynamic_flush_slot(
            gateway, index, session, session->filling_slot,
            current_ns, force);
        if (result == DP_CPU_GATEWAY_ACCEPTED ||
            result == DP_CPU_GATEWAY_BUFFERED ||
            result == DP_CPU_GATEWAY_EXPIRED) {
            ++flushed;
        } else if (result != DP_CPU_GATEWAY_FULL) {
            return -1;
        }
    }
    return flushed;
}

int dp_cpu_gateway_service_dynamic_session(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    uint64_t current_ns, int force) {
    if (!gateway || !gateway->dynamic_sessions ||
        global_session_index >= gateway->session_count)
        return -1;
    size_t domain = 0u, worker = 0u, flat = 0u;
    if (route_worker(gateway, global_session_index,
                     &domain, &worker, &flat) != 0 ||
        bind_producer(&gateway->workers[flat]) != 0)
        return -1;
    (void)domain;
    (void)worker;
    if (current_ns == 0u) current_ns = now_ns();
    dp_dynamic_session_t *session =
        &gateway->dynamic_sessions[global_session_index];
    dynamic_reap_session(session);
    if (session->filling_slot == SIZE_MAX) return 0;
    dp_dynamic_slot_t *slot = &session->slots[session->filling_slot];
    if (!dynamic_slot_due(slot, current_ns, force)) return 0;
    const dp_cpu_gateway_submit_result_t result = dynamic_flush_slot(
        gateway, global_session_index, session, session->filling_slot,
        current_ns, force);
    return result == DP_CPU_GATEWAY_ACCEPTED ||
           result == DP_CPU_GATEWAY_BUFFERED ||
           result == DP_CPU_GATEWAY_EXPIRED ? 1 :
           result == DP_CPU_GATEWAY_FULL ? 0 : -1;
}

int dp_cpu_gateway_service_dynamic_worker(
    dp_cpu_gateway_t *gateway, size_t domain_index, size_t worker_index,
    uint64_t current_ns, size_t budget, int force) {
    if (!gateway || !gateway->dynamic_sessions || budget == 0u ||
        domain_index >= gateway->domain_count ||
        worker_index >= gateway->domain_offsets[domain_index + 1u] -
                        gateway->domain_offsets[domain_index])
        return -1;
    const size_t flat = gateway->domain_offsets[domain_index] + worker_index;
    if (bind_producer(&gateway->workers[flat]) != 0) return -1;
    if (current_ns == 0u) current_ns = now_ns();
    int flushed = 0;
    size_t attempts = 0u;
    for (size_t index = 0u;
         index < gateway->session_count && attempts < budget; ++index) {
        size_t session_domain = 0u, session_worker = 0u;
        if (route_worker(gateway, index, &session_domain,
                         &session_worker, NULL) != 0 ||
            session_domain != domain_index || session_worker != worker_index)
            continue;
        dp_dynamic_session_t *session = &gateway->dynamic_sessions[index];
        dynamic_reap_session(session);
        if (session->filling_slot == SIZE_MAX) continue;
        dp_dynamic_slot_t *slot = &session->slots[session->filling_slot];
        if (!dynamic_slot_due(slot, current_ns, force)) continue;
        ++attempts;
        const dp_cpu_gateway_submit_result_t result = dynamic_flush_slot(
            gateway, index, session, session->filling_slot,
            current_ns, force);
        if (result == DP_CPU_GATEWAY_ACCEPTED ||
            result == DP_CPU_GATEWAY_BUFFERED ||
            result == DP_CPU_GATEWAY_EXPIRED) {
            ++flushed;
        } else if (result != DP_CPU_GATEWAY_FULL) {
            return -1;
        }
    }
    return flushed;
}

static uint64_t dynamic_slot_deadline(const dp_dynamic_slot_t *slot) {
    if (!slot || slot->state != DP_DYNAMIC_SLOT_FILLING ||
        slot->packet_count == 0u)
        return 0u;
    uint64_t deadline = slot->coalesce_deadline_ns;
    if (slot->packet_deadline_ns != 0u &&
        (deadline == 0u || slot->packet_deadline_ns < deadline))
        deadline = slot->packet_deadline_ns;
    return deadline;
}

int dp_cpu_gateway_next_dynamic_deadline_session(
    dp_cpu_gateway_t *gateway, size_t global_session_index,
    uint64_t *out_deadline_ns) {
    if (!gateway || !gateway->dynamic_sessions || !out_deadline_ns ||
        global_session_index >= gateway->session_count)
        return -1;
    size_t domain = 0u, worker = 0u, flat = 0u;
    if (route_worker(gateway, global_session_index,
                     &domain, &worker, &flat) != 0 ||
        bind_producer(&gateway->workers[flat]) != 0)
        return -1;
    (void)domain;
    (void)worker;
    dp_dynamic_session_t *session =
        &gateway->dynamic_sessions[global_session_index];
    dynamic_reap_session(session);
    if (session->filling_slot == SIZE_MAX) {
        *out_deadline_ns = 0u;
        return 0;
    }
    const uint64_t deadline = dynamic_slot_deadline(
        &session->slots[session->filling_slot]);
    *out_deadline_ns = deadline;
    return deadline == 0u ? 0 : 1;
}

int dp_cpu_gateway_next_dynamic_deadline_worker(
    dp_cpu_gateway_t *gateway, size_t domain_index, size_t worker_index,
    uint64_t *out_deadline_ns) {
    if (!gateway || !gateway->dynamic_sessions || !out_deadline_ns ||
        domain_index >= gateway->domain_count ||
        worker_index >= gateway->domain_offsets[domain_index + 1u] -
                        gateway->domain_offsets[domain_index])
        return -1;
    const size_t flat = gateway->domain_offsets[domain_index] + worker_index;
    if (bind_producer(&gateway->workers[flat]) != 0) return -1;
    uint64_t earliest = 0u;
    for (size_t index = 0u; index < gateway->session_count; ++index) {
        size_t session_domain = 0u, session_worker = 0u;
        if (route_worker(gateway, index, &session_domain,
                         &session_worker, NULL) != 0 ||
            session_domain != domain_index || session_worker != worker_index)
            continue;
        dp_dynamic_session_t *session = &gateway->dynamic_sessions[index];
        dynamic_reap_session(session);
        if (session->filling_slot == SIZE_MAX) continue;
        const uint64_t deadline = dynamic_slot_deadline(
            &session->slots[session->filling_slot]);
        if (deadline != 0u && (earliest == 0u || deadline < earliest))
            earliest = deadline;
    }
    *out_deadline_ns = earliest;
    return earliest == 0u ? 0 : 1;
}

size_t dp_cpu_gateway_pending_dynamic_packets(
    const dp_cpu_gateway_t *gateway) {
    if (!gateway || !gateway->dynamic_sessions) return 0u;
    size_t pending = 0u;
    for (size_t session_index = 0u;
         session_index < gateway->session_count; ++session_index) {
        const dp_dynamic_session_t *session =
            &gateway->dynamic_sessions[session_index];
        for (size_t slot = 0u; slot < session->slot_count; ++slot) {
            if (session->slots[slot].state != DP_DYNAMIC_SLOT_FREE) {
                const size_t count = session->slots[slot].packet_count;
                pending = pending > SIZE_MAX - count ? SIZE_MAX
                                                      : pending + count;
            }
        }
    }
    return pending;
}

int dp_cpu_gateway_get_dynamic_stats(
    const dp_cpu_gateway_t *gateway, size_t global_session_index,
    dp_cpu_gateway_dynamic_stats_t *out_stats) {
    if (!gateway || !gateway->dynamic_sessions || !out_stats ||
        global_session_index >= gateway->session_count)
        return -1;
    const dp_dynamic_session_t *session =
        &gateway->dynamic_sessions[global_session_index];
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->submitted_packets = atomic_load_explicit(
        &session->submitted_packets, memory_order_relaxed);
    out_stats->completed_packets = atomic_load_explicit(
        &session->completed_packets, memory_order_relaxed);
    out_stats->accepted_packets = atomic_load_explicit(
        &session->accepted_packets, memory_order_relaxed);
    out_stats->rejected_packets = atomic_load_explicit(
        &session->rejected_packets, memory_order_relaxed);
    out_stats->expired_packets = atomic_load_explicit(
        &session->expired_packets, memory_order_relaxed);
    out_stats->blocked_flushes = atomic_load_explicit(
        &session->blocked_flushes, memory_order_relaxed);
    out_stats->flush_width_1 = atomic_load_explicit(
        &session->flush_width_1, memory_order_relaxed);
    out_stats->flush_width_4 = atomic_load_explicit(
        &session->flush_width_4, memory_order_relaxed);
    out_stats->flush_width_8 = atomic_load_explicit(
        &session->flush_width_8, memory_order_relaxed);
    out_stats->flush_width_16 = atomic_load_explicit(
        &session->flush_width_16, memory_order_relaxed);
    out_stats->flush_width_32 = atomic_load_explicit(
        &session->flush_width_32, memory_order_relaxed);
    out_stats->total_coalesce_wait_ns = atomic_load_explicit(
        &session->total_coalesce_wait_ns, memory_order_relaxed);
    out_stats->max_coalesce_wait_ns = atomic_load_explicit(
        &session->max_coalesce_wait_ns, memory_order_relaxed);
    for (size_t slot = 0u; slot < session->slot_count; ++slot) {
        if (session->slots[slot].state == DP_DYNAMIC_SLOT_FILLING)
            out_stats->staged_packets += session->slots[slot].packet_count;
        else if (session->slots[slot].state == DP_DYNAMIC_SLOT_IN_FLIGHT)
            out_stats->in_flight_packets += session->slots[slot].packet_count;
    }
    return 0;
}

int dp_cpu_gateway_get_worker_stats(const dp_cpu_gateway_t *gateway,
                                    size_t domain_index,
                                    size_t worker_index,
                                    dp_cpu_gateway_worker_stats_t *out_stats) {
    if (!gateway || !out_stats || !gateway->workers ||
        domain_index >= gateway->domain_count ||
        worker_index >= gateway->domain_offsets[domain_index + 1u] -
                        gateway->domain_offsets[domain_index])
        return -1;
    const size_t flat = gateway->domain_offsets[domain_index] + worker_index;
    const dp_cpu_gateway_worker_t *worker = &gateway->workers[flat];
    dp_overflow_stats_t overflow;
    memset(&overflow, 0, sizeof(overflow));
    overflow.state = DP_OVERFLOW_CLOSED;
    if (gateway->config.overflow_capacity != 0u)
        dp_overflow_lane_stats(&worker->lane, &overflow);
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->direct_submits = atomic_load_explicit(
        &worker->direct_submits, memory_order_relaxed);
    out_stats->buffered_submits = atomic_load_explicit(
        &worker->buffered_submits, memory_order_relaxed);
    out_stats->reinjected_submits = atomic_load_explicit(
        &worker->reinjected_submits, memory_order_relaxed);
    out_stats->expired_jobs = atomic_load_explicit(
        &worker->expired_jobs, memory_order_relaxed);
    out_stats->dropped_jobs = atomic_load_explicit(
        &worker->dropped_jobs, memory_order_relaxed);
    out_stats->wrong_producer_events = atomic_load_explicit(
        &worker->wrong_producer_events, memory_order_relaxed);
    out_stats->pending_jobs = overflow.pending_items;
    out_stats->pending_bytes = overflow.pending_bytes;
    out_stats->max_pending_jobs = overflow.max_items_seen;
    out_stats->max_pending_bytes = overflow.max_bytes_seen;
    out_stats->state = overflow.state;
    return 0;
}

int dp_cpu_gateway_poll_completion(dp_cpu_gateway_t *gateway,
                                   size_t domain_index,
                                   size_t worker_index,
                                   dp_domain_completion_event_t *out_event) {
    return !gateway ? -1 : dp_domain_runtime_poll_completion(
        gateway->runtime, domain_index, worker_index, out_event);
}

int dp_cpu_gateway_get_capacity_snapshot(
    const dp_cpu_gateway_t *gateway, size_t domain_index,
    dp_domain_capacity_snapshot_t *out_snapshot) {
    return !gateway ? -1 : dp_domain_runtime_get_capacity_snapshot(
        gateway->runtime, domain_index, out_snapshot);
}

int dp_cpu_gateway_get_domain_worker_stats(
    const dp_cpu_gateway_t *gateway, size_t domain_index,
    size_t worker_index, dp_domain_worker_stats_t *out_stats) {
    return !gateway ? -1 : dp_domain_runtime_get_worker_stats(
        gateway->runtime, domain_index, worker_index, out_stats);
}


int dp_cpu_gateway_get_startup_status(
    const dp_cpu_gateway_t *gateway,
    dp_cpu_gateway_startup_status_t *out_status) {
    if (!gateway || !gateway->runtime || !out_status) return -1;
    memset(out_status, 0, sizeof(*out_status));
    out_status->total_workers = gateway->worker_count;
    out_status->all_required_affinity_ok = 1;
    out_status->all_required_numa_ok = 1;
    out_status->all_worker_dispatch_consistent = 1;
    out_status->all_startup_self_tests_ok = 1;

    for (size_t domain = 0; domain < gateway->domain_count; ++domain) {
        const size_t worker_count = gateway->domain_offsets[domain + 1u] -
                                    gateway->domain_offsets[domain];
        for (size_t worker = 0; worker < worker_count; ++worker) {
            dp_domain_worker_stats_t stats;
            if (dp_domain_runtime_get_worker_stats(gateway->runtime, domain,
                                                   worker, &stats) != 0)
                return -1;
            if (stats.local_session_count == 0u) continue;
            ++out_status->workers_with_sessions;

            if (stats.worker.cpu_id >= 0) {
                ++out_status->affinity_requested_workers;
                if (stats.worker.affinity_ok)
                    ++out_status->affinity_ok_workers;
                else
                    out_status->all_required_affinity_ok = 0;
            }
            if (stats.worker.numa_node >= 0) {
                ++out_status->numa_requested_workers;
                if (stats.worker.numa_policy_ok)
                    ++out_status->numa_ok_workers;
                else
                    out_status->all_required_numa_ok = 0;
            }

            switch (stats.worker.prefilter_backend) {
                case DP_B240_PREFILTER_SCALAR:
                    ++out_status->scalar_workers;
                    break;
                case DP_B240_PREFILTER_SHA_NI:
                    ++out_status->sha_ni_workers;
                    break;
                case DP_B240_PREFILTER_BATCH16:
                    ++out_status->batch16_workers;
                    break;
                case DP_B240_PREFILTER_BATCH32:
                    ++out_status->batch32_workers;
                    break;
                case DP_B240_PREFILTER_AUTO:
                    ++out_status->dispatch_mismatch_workers;
                    break;
            }
            switch (stats.worker.gcm_backend) {
                case DP_B240_GCM_OPENSSL_EVP:
                    ++out_status->openssl_evp_workers;
                    break;
                case DP_B240_GCM_VAES_MB16:
                    ++out_status->vaes_mb16_workers;
                    break;
                case DP_B240_GCM_AUTO:
                    ++out_status->dispatch_mismatch_workers;
                    break;
            }
            if (stats.worker.signature_backend ==
                DP_B240_SIGNATURE_FUSED_AVX512_STATE)
                ++out_status->fused_signature_workers;
            if (stats.worker.backend_startup_self_test_ok)
                ++out_status->startup_self_test_ok_workers;
            else if (gateway->config.runtime.enable_backend_startup_self_test)
                out_status->all_startup_self_tests_ok = 0;

            if (stats.worker.requested_prefilter_backend !=
                    DP_B240_PREFILTER_AUTO &&
                stats.worker.requested_prefilter_backend !=
                    stats.worker.prefilter_backend)
                ++out_status->explicit_prefilter_fallback_workers;
            if (stats.worker.requested_gcm_backend != DP_B240_GCM_AUTO &&
                stats.worker.requested_gcm_backend !=
                    stats.worker.gcm_backend)
                ++out_status->explicit_gcm_fallback_workers;

            const int prefilter_dispatch_ok =
                (stats.worker.prefilter_backend == DP_B240_PREFILTER_SCALAR) ||
                (stats.worker.prefilter_backend == DP_B240_PREFILTER_SHA_NI &&
                 stats.worker.dispatch.sha_ni_ready) ||
                (stats.worker.prefilter_backend == DP_B240_PREFILTER_BATCH16 &&
                 stats.worker.dispatch.avx2_ready) ||
                (stats.worker.prefilter_backend == DP_B240_PREFILTER_BATCH32 &&
                 stats.worker.dispatch.avx512f_ready);
            const int gcm_dispatch_ok =
                (stats.worker.gcm_backend == DP_B240_GCM_OPENSSL_EVP) ||
                (stats.worker.gcm_backend == DP_B240_GCM_VAES_MB16 &&
                 stats.worker.dispatch.vaes_vpclmul_mb16_ready);
            const int signature_dispatch_ok =
                (stats.worker.signature_backend ==
                     DP_B240_SIGNATURE_LEGACY_BYTES) ||
                (stats.worker.signature_backend ==
                     DP_B240_SIGNATURE_FUSED_AVX512_STATE &&
                 stats.worker.dispatch.avx512bw_shuffle_ready);
            if (!prefilter_dispatch_ok || !gcm_dispatch_ok ||
                !signature_dispatch_ok) {
                ++out_status->dispatch_mismatch_workers;
                out_status->all_worker_dispatch_consistent = 0;
            }
        }
    }

    if (out_status->dispatch_mismatch_workers != 0u)
        out_status->all_worker_dispatch_consistent = 0;
    out_status->cpu_accelerated_ready =
        out_status->workers_with_sessions != 0u &&
        out_status->scalar_workers == 0u &&
        out_status->sha_ni_workers == 0u &&
        out_status->batch16_workers + out_status->batch32_workers ==
            out_status->workers_with_sessions &&
        out_status->vaes_mb16_workers == out_status->workers_with_sessions &&
        out_status->all_worker_dispatch_consistent &&
        (!gateway->config.runtime.enable_backend_startup_self_test ||
         out_status->all_startup_self_tests_ok) &&
        (!gateway->config.runtime.require_cpu_affinity ||
         out_status->all_required_affinity_ok) &&
        out_status->explicit_prefilter_fallback_workers == 0u &&
        out_status->explicit_gcm_fallback_workers == 0u;
    return 0;
}
