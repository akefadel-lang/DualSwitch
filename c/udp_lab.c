#define _GNU_SOURCE
#include "udp_lab.h"
#include "udp_fixed.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

double udp_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int read_keys(const char *path, uint8_t *out, size_t length) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    uint8_t tail;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
             !(st.st_mode & 077) && st.st_size == (off_t)length &&
             read(fd, out, length) == (ssize_t)length && read(fd, &tail, 1) == 0;
    close(fd);
    return ok ? 0 : -1;
}

static void fill(uint8_t *payload, uint64_t seq) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)(i * 17u + 3u + seq);
}

/* One iovec per record, never UDP segmentation or concatenation. */
enum { WIDTH = DP_B240_BATCH_WIDTH, LATENCY_BINS = 10001 };
typedef struct {
    dp_b240_packed_batch32_t packets;
    struct mmsghdr msg[WIDTH];
    struct iovec vec[WIDTH];
} batch_t;

static void bind_batch(batch_t *b) {
    for (unsigned i = 0; i < WIDTH; i++) {
        b->vec[i] = (struct iovec){b->packets.wire[i], DP_PACKET_LEN};
        b->msg[i].msg_hdr.msg_iov = &b->vec[i];
        b->msg[i].msg_hdr.msg_iovlen = 1;
    }
}

/* Optional kernel receive timestamp -> end of verified batch. Both ends
 * use CLOCK_REALTIME. Deadlines always use the monotonic clock. */
typedef struct {
    uint64_t bins[LATENCY_BINS], samples, missing;
    uint64_t late, late_at_read, late_processing;
} latency_t;

/* Workers share only the start gate. No locks or shared counters per packet. */
enum { MAX_WORKERS = 64, MAX_PHASES = 32 };
typedef struct {
    long rate;
    unsigned active, rank;
    uint64_t records, sent;
} phase_t;

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    unsigned count, arrived;
    int aborted;
    double start;
} gate_t;

typedef struct {
    udp_lab_t lab;
    int (*setup)(udp_lab_t *, dp_b240_session_config_t *);
    gate_t *gate;
    pthread_t thread;
    unsigned index, phases;
    phase_t plan[MAX_PHASES];
    int cpu, failed;
    uint64_t packets, rejected, malformed, calls, reduced, first_count;
    uint64_t widths[WIDTH + 1];
    double first, last, elapsed, cpu_seconds;
    const char *prefilter, *gcm;
    latency_t latency;
} worker_t;

static void abort_gate(gate_t *gate) {
    pthread_mutex_lock(&gate->lock);
    if (gate->arrived < gate->count) gate->aborted = 1;
    pthread_cond_broadcast(&gate->ready);
    pthread_mutex_unlock(&gate->lock);
}

/* Release only after all local sessions, contexts and CPU bindings succeeded.
 * A failed setup or pthread_create also wakes every waiter. */
static double start_together(gate_t *gate) {
    pthread_mutex_lock(&gate->lock);
    if (++gate->arrived == gate->count && !gate->aborted) {
        gate->start = udp_now();
        pthread_cond_broadcast(&gate->ready);
    }
    while (!gate->aborted && gate->arrived < gate->count)
        pthread_cond_wait(&gate->ready, &gate->lock);
    double start = gate->aborted ? -1.0 : gate->start;
    pthread_mutex_unlock(&gate->lock);
    return start;
}

static double thread_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void record_latency(latency_t *lat, struct msghdr *msg, struct timespec read_at,
                           struct timespec end) {
    if (!(msg->msg_flags & MSG_CTRUNC)) {
        for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_TIMESTAMPNS ||
                c->cmsg_len < CMSG_LEN(sizeof(struct timespec))) continue;
            struct timespec start;
            memcpy(&start, CMSG_DATA(c), sizeof(start));
            int64_t ns = (end.tv_sec - start.tv_sec) * INT64_C(1000000000)
                         + end.tv_nsec - start.tv_nsec;
            if (ns < 0) break;
            size_t us = (size_t)(ns / 1000);
            int64_t queued_ns = (read_at.tv_sec - start.tv_sec) * INT64_C(1000000000)
                                + read_at.tv_nsec - start.tv_nsec;
            if (queued_ns < 0 || queued_ns > ns) break;
            lat->bins[us < LATENCY_BINS ? us : LATENCY_BINS - 1]++;
            lat->samples++;
            if (ns >= 1000000) lat->late++;
            if (queued_ns >= 1000000) lat->late_at_read++;
            if (ns - queued_ns >= 1000000) lat->late_processing++;
            return;
        }
    }
    lat->missing++;
}

static unsigned latency_percentile(const latency_t *lat, unsigned pct) {
    uint64_t target = (lat->samples * pct + 99) / 100, sum = 0;
    for (unsigned i = 0; i < LATENCY_BINS; i++) {
        sum += lat->bins[i];
        if (sum >= target) return i;
    }
    return LATENCY_BINS - 1;
}

/* Preserve arrival order and remember the original ancillary-data slots.
 * A truncated datagram must never enter the verifier as a valid prefix. */
static unsigned compact(batch_t *b, unsigned count, unsigned origin[WIDTH]) {
    unsigned used = 0;
    for (unsigned i = 0; i < count; i++) {
        if (b->msg[i].msg_len != DP_PACKET_LEN ||
            (b->msg[i].msg_hdr.msg_flags & MSG_TRUNC)) continue;
        if (used != i)
            memcpy(b->packets.wire[used], b->packets.wire[i], DP_PACKET_LEN);
        origin[used++] = i;
    }
    return used;
}

static int receive_data(worker_t *w, const dp_b240_session_config_t *cfg) {
    const udp_lab_t *lab = &w->lab;
    dp_b240_receiver_t rx;
    if (dp_b240_receiver_init(&rx, cfg)) return 1;
    batch_t batch = {0};
    bind_batch(&batch);
    _Alignas(struct cmsghdr) unsigned char control[WIDTH][CMSG_SPACE(sizeof(struct timespec))];
    uint8_t plaintext[WIDTH][DP_B240_PAYLOAD_LEN];
    uint64_t accepted = 0, rejected = 0, malformed = 0, calls = 0, reduced = 0;
    uint64_t widths[WIDTH + 1] = {0}, first_count = 0;
    unsigned limit = (unsigned)lab->batch;
    int error = 0, drain = 0;
    w->prefilter = dp_b240_prefilter_backend_name(rx.resolved_prefilter_backend);
    w->gcm = dp_b240_gcm_backend_name(rx.resolved_gcm_backend);
    double start = start_together(w->gate);
    if (start < 0) { dp_b240_receiver_free(&rx); return 1; }
    double cpu = thread_seconds(), end = start + lab->duration_ms / 1000.0;
    double first = 0, last = 0, spin_until = 0;
    for (;;) {
        double now = udp_now(), remaining = end - now;
        if (remaining <= 0) break;
        if (!drain && (!lab->spin_us || now >= spin_until)) {
            struct pollfd p = {lab->fd, POLLIN, 0};
            int ready = poll(&p, 1, (int)(remaining * 1000) + 1);
            if (ready == 0 || (ready < 0 && errno == EINTR)) continue;
            if (ready < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                error = 1;
                break;
            }
            if (udp_now() >= end) break;
        }
        if (lab->latency) {
            for (unsigned i = 0; i < limit; i++) {
                batch.msg[i].msg_hdr.msg_control = control[i];
                batch.msg[i].msg_hdr.msg_controllen = sizeof(control[i]);
            }
        }
        int n;
        if (limit == 1 && !lab->latency) {
            ssize_t len = recv(lab->fd, batch.packets.wire[0], DP_PACKET_LEN,
                               MSG_TRUNC | MSG_DONTWAIT);
            n = len < 0 ? -1 : 1;
            if (n > 0) batch.msg[0].msg_len = (unsigned)len;
        } else {
            n = recvmmsg(lab->fd, batch.msg, limit, MSG_TRUNC | MSG_DONTWAIT, NULL);
        }
        drain = limit > 1 && n == (int)limit;
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (n <= 0) { error = 1; break; }
        calls++;
        struct timespec read_at = {0};
        if (lab->latency && clock_gettime(CLOCK_REALTIME, &read_at)) { error = 1; break; }
        if (lab->spin_us) spin_until = udp_now() + lab->spin_us / 1e6;
        if (limit < (unsigned)lab->batch) reduced++;
        unsigned origin[WIDTH];
        unsigned count = compact(&batch, (unsigned)n, origin);
        malformed += (unsigned)n - count;
        widths[count]++;
        if (!count) continue;
        uint32_t mask = dp_b240_receive_packed_owned_mask_n(
            &rx, &batch.packets, count, plaintext);
        unsigned good = (unsigned)__builtin_popcount(mask);
        rejected += count - good;
        /* The native full-32 path falls back on mixed validity. After
         * rejects, legacy mode tries 16 until the next clean batch.
         * Fixed mode keeps the configured read limit regardless of rejects. */
        limit = (unsigned)lab->batch;
        if (!lab->fixed && limit == WIDTH && good < count &&
            rx.resolved_prefilter_backend == DP_B240_PREFILTER_BATCH32 &&
            rx.resolved_gcm_backend == DP_B240_GCM_VAES_MB16)
            limit = 16;
        if (!good) continue;
        for (unsigned i = 0; i < count; i++) {
            if (!(mask & (UINT32_C(1) << i))) continue;
            uint8_t expected[DP_B240_PAYLOAD_LEN];
            fill(expected, batch.packets.wire[i][0]);
            if (memcmp(expected, plaintext[i], sizeof(expected))) { error = 1; break; }
        }
        if (error) break;
        last = udp_now();
        if (!accepted) { first = last; first_count = good; }
        accepted += good;
        if (lab->latency) {
            struct timespec ts;
            if (clock_gettime(CLOCK_REALTIME, &ts)) { error = 1; break; }
            for (unsigned i = 0; i < count; i++)
                if (mask & (UINT32_C(1) << i))
                    record_latency(&w->latency, &batch.msg[origin[i]].msg_hdr, read_at, ts);
        }
    }
    w->cpu_seconds = thread_seconds() - cpu;
    w->packets = accepted;
    w->rejected = rejected;
    w->malformed = malformed;
    w->calls = calls;
    w->reduced = reduced;
    memcpy(w->widths, widths, sizeof(widths));
    w->first = first;
    w->last = last;
    w->first_count = first_count;
    OPENSSL_cleanse(plaintext, sizeof(plaintext));
    dp_b240_receiver_free(&rx);
    return error || !accepted;
}

static int build_records(dp_b240_builder_t *builder, batch_t *batch,
                         uint64_t sent, unsigned count, uint64_t now_ms) {
    uint8_t data[WIDTH][DP_B240_PAYLOAD_LEN];
    uint64_t seq[WIDTH], ms[WIDTH];
    const uint8_t *payloads[WIDTH];
    uint8_t *wire[WIDTH];
    if (UINT64_MAX - sent < count) return -1;
    for (unsigned i = 0; i < count; i++) {
        seq[i] = sent + i + 1;
        ms[i] = now_ms;
        fill(data[i], seq[i]);
        payloads[i] = data[i];
        wire[i] = batch->packets.wire[i];
    }
    if (count == WIDTH)
        return dp_b240_builder_build_batch32(builder, seq, ms, payloads, wire);
    for (unsigned i = 0; i < count; i++)
        if (dp_b240_builder_build_packet(builder, seq[i], ms[i], payloads[i], wire[i]))
            return -1;
    return 0;
}

/* A rate profile is local to the synthetic sender. Switch activity only
 * at phase boundaries. Each worker keeps its own builder and sequence. */
static int plan_load(const char *text, long capacity, long duration_ms,
                     worker_t *workers, unsigned count) {
    uint64_t assigned[MAX_WORKERS] = {0};
    unsigned phases = 1;
    for (const char *p = text; *p; p++)
        if (*p == ',' && ++phases > MAX_PHASES) return -1;
    if (duration_ms < phases) return -1;
    for (unsigned phase = 0; phase < phases; phase++) {
        char *end;
        if (*text < '0' || *text > '9') return -1;
        long rate = strtol(text, &end, 10);
        if (rate < 1 || rate > 100000000 || (*end && *end != ',')) return -1;
        text = end + 1;
        unsigned active = 1 + (unsigned)((rate - 1) / capacity);
        if (active > count) return -1;
        uint64_t records = ((uint64_t)duration_ms * rate) / (1000u * phases);
        if (records < active) return -1;
        /* Give the extra record(s) to the least loaded streams first. */
        for (unsigned rank = 0; rank < active; rank++) {
            unsigned best = count;
            for (unsigned i = 0; i < count; i++) {
                if (workers[i].plan[phase].records) continue;
                if (best == count || assigned[i] < assigned[best]) best = i;
            }
            uint64_t quota = records / active + (rank < records % active);
            workers[best].plan[phase] = (phase_t){rate, active, rank, quota, 0};
            assigned[best] += quota;
        }
    }
    for (unsigned i = 0; i < count; i++) {
        /* Retain the existing zero-accepted-stream failure semantics. */
        if (!assigned[i]) return -1;
        workers[i].phases = phases;
    }
    return 0;
}

static void wait_for(double seconds, long spin_us) {
    seconds -= spin_us / 1e6;
    if (seconds <= 0) return;
    struct timespec ts = {(time_t)seconds, (long)((seconds - (time_t)seconds) * 1e9)};
    nanosleep(&ts, NULL);
}

/* Return only records already due. Quotas never carry into the next
 * phase, and inactive workers sleep without resetting session state. */
static unsigned profile_due(worker_t *w, unsigned *index, double start,
                            double now, unsigned limit) {
    double step = w->lab.duration_ms / (1000.0 * w->phases);
    while (*index < w->phases) {
        double base = start + step * *index;
        double until = start + step * (*index + 1);
        phase_t *p = &w->plan[*index];
        if (now >= until) { ++*index; continue; }
        if (p->sent == p->records) {
            wait_for(until - now, 0);
            return 0;
        }
        double next = base + (double)(p->rank + p->sent * p->active) / p->rate;
        if (now < next) {
            wait_for(next - now, w->lab.spin_us);
            return 0;
        }
        uint64_t due = 1 + (uint64_t)((now - next) * p->rate / p->active);
        if (due > p->records - p->sent) due = p->records - p->sent;
        return due < limit ? (unsigned)due : limit;
    }
    return 0;
}

static int send_data(worker_t *w, const dp_b240_session_config_t *cfg) {
    const udp_lab_t *lab = &w->lab;
    dp_b240_builder_t builder;
    if (dp_b240_builder_init(&builder, cfg)) return 1;
    batch_t batch = {0};
    bind_batch(&batch);
    uint64_t sent = 0, calls = 0;
    int error = 0;
    double start = start_together(w->gate);
    if (start < 0) { dp_b240_builder_free(&builder); return 1; }
    double cpu = thread_seconds(), end = start + lab->duration_ms / 1000.0;
    double credit = WIDTH, updated = start;
    unsigned phase = 0;
    udp_budget_t budget = {.phase = MAX_PHASES};
    while (!lab->packets || sent < (uint64_t)lab->packets) {
        double now = udp_now();
        if (now >= end) break;
        unsigned count = (unsigned)lab->batch;
        if (lab->packets && (uint64_t)lab->packets - sent < count)
            count = (unsigned)((uint64_t)lab->packets - sent);
        if (w->phases) {
            count = profile_due(w, &phase, start, now, count);
            if (!count) {
                if (phase == w->phases) break;
                continue;
            }
        } else if (lab->rate_pps) {
            /* Only already-due records are eligible for the same send. */
            double next = start + (double)sent / lab->rate_pps;
            if (next >= end) break;
            double wait = next - now;
            if (wait > 0) {
                wait_for(wait, lab->spin_us);
                continue;
            }
            uint64_t due = 1 + (uint64_t)((now - next) * lab->rate_pps);
            if (due < count) count = (unsigned)due;
        }
        /* Limit catch-up bursts after a descheduled sender wakes up.
         * The due-time check above still bounds total offered traffic. */
        if (lab->fixed) {
            double rate = w->phases
                ? (double)w->plan[phase].rate / w->plan[phase].active
                : (double)lab->rate_pps;
            double wait;
            count = udp_fixed_allow(&budget, phase, rate, now, count, &wait);
            if (!count) {
                wait_for(wait, lab->spin_us);
                continue;
            }
        } else if (lab->smooth) {
            double rate = w->phases
                ? (double)w->plan[phase].rate / w->plan[phase].active
                : (double)lab->rate_pps;
            double refill = rate * 1.25;
            credit += (now - updated) * refill;
            updated = now;
            if (credit > WIDTH) credit = WIDTH;
            if (credit < 1) {
                wait_for((1 - credit) / refill, lab->spin_us);
                continue;
            }
            if (credit < count) count = (unsigned)credit;
            credit -= count;
        }
        /* Preserve the inexpensive single-record path at low rates. */
        if (count == 1) {
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            uint8_t *wire = batch.packets.wire[0];
            fill(payload, sent + 1);
            if (sent == UINT64_MAX ||
                dp_b240_builder_build_packet(&builder, sent + 1, (uint64_t)(now * 1000),
                                             payload, wire) ||
                send(lab->fd, wire, DP_PACKET_LEN, MSG_DONTWAIT) != DP_PACKET_LEN) {
                error = 1;
                break;
            }
            sent++;
            if (w->phases) w->plan[phase].sent++;
            calls++;
            continue;
        }
        if (build_records(&builder, &batch, sent, count, (uint64_t)(now * 1000))) {
            error = 1;
            break;
        }
        /* A short send advances by exactly the completed datagrams.
         * Never regenerate or resend the prefix. Abort on any send error. */
        for (unsigned off = 0; off < count;) {
            int n = sendmmsg(lab->fd, batch.msg + off, count - off, MSG_DONTWAIT);
            if (n <= 0) { error = 1; break; }
            calls++;
            for (int i = 0; i < n; i++)
                if (batch.msg[off + i].msg_len != DP_PACKET_LEN) error = 1;
            off += (unsigned)n;
            sent += (unsigned)n;
            if (w->phases) w->plan[phase].sent += (unsigned)n;
            if (error) break;
        }
        if (error) break;
    }
    if (lab->packets && sent != (uint64_t)lab->packets) error = 1;
    w->elapsed = udp_now() - start;
    w->cpu_seconds = thread_seconds() - cpu;
    w->packets = sent;
    w->calls = calls;
    dp_b240_builder_free(&builder);
    return error || !sent;
}

static void print_latency(const latency_t *lat) {
    printf("samples=%llu missing=%llu overflow=%llu",
           (unsigned long long)lat->samples, (unsigned long long)lat->missing,
           (unsigned long long)lat->bins[LATENCY_BINS - 1]);
    printf(" late_1ms=%llu late_at_read=%llu late_processing=%llu",
           (unsigned long long)lat->late, (unsigned long long)lat->late_at_read,
           (unsigned long long)lat->late_processing);
    if (lat->samples)
        printf(" p50_us=%u p95_us=%u p99_us=%u", latency_percentile(lat, 50),
               latency_percentile(lat, 95), latency_percentile(lat, 99));
    putchar('\n');
}

/* Snapshot after the workers have joined, before closing any socket.
 * Match kernel socket inodes, never ports. An unavailable counter is
 * different from a measured zero. Read no peer addresses into the log. */
static void socket_stats(const worker_t *workers, unsigned count) {
    unsigned long long inode[MAX_WORKERS] = {0};
    uint64_t drops[MAX_WORKERS] = {0}, queued[MAX_WORKERS] = {0};
    int found[MAX_WORKERS] = {0};
    for (unsigned i = 0; i < count; i++) {
        struct stat st;
        if (!fstat(workers[i].lab.fd, &st)) inode[i] = st.st_ino;
    }
    FILE *table = fopen("/proc/net/udp", "r");
    if (table) {
        char line[1024];
        while (fgets(line, sizeof(line), table)) {
            unsigned long long id, lost, rx;
            /* Linux IPv4 UDP table: sl local remote state tx:rx timer
             * retransmits uid timeout inode ref pointer drops. */
            if (sscanf(line, "%*s %*s %*s %*s %*x:%llx %*s %*s %*s %*s %llu %*s %*s %llu",
                       &rx, &id, &lost) != 3 || !id) continue;
            for (unsigned i = 0; i < count; i++) {
                if (inode[i] != id) continue;
                drops[i] = lost;
                queued[i] = rx;
                found[i] = 1;
            }
        }
        fclose(table);
    }
    unsigned measured = 0;
    unsigned long long sum = 0, pending = 0;
    for (unsigned i = 0; i < count; i++) {
        int bytes = -1;
        socklen_t len = sizeof(bytes);
        if (getsockopt(workers[i].lab.fd, SOL_SOCKET, SO_RCVBUF, &bytes, &len)) bytes = -1;
        printf("socket=%u rcvbuf_bytes=%d drops=%lld rx_queue_bytes=%lld\n",
               i, bytes, found[i] ? (long long)drops[i] : -1LL,
               found[i] ? (long long)queued[i] : -1LL);
        measured += found[i];
        sum += drops[i];
        pending += queued[i];
    }
    printf("sockets_measured=%u socket_drops=%lld pending_bytes=%lld\n", measured,
           measured == count ? (long long)sum : -1LL,
           measured == count ? (long long)pending : -1LL);
}

/* Merge after join. Compute percentiles from all samples, never by
 * averaging worker percentiles. Account for the slowest sender. */
static int report(const worker_t *workers, unsigned count) {
    worker_t total = {0};
    unsigned failed = 0;
    for (unsigned i = 0; i < count; i++) {
        const worker_t *w = workers + i;
        failed += w->failed;
        total.packets += w->packets;
        total.rejected += w->rejected;
        total.malformed += w->malformed;
        total.calls += w->calls;
        total.reduced += w->reduced;
        total.cpu_seconds += w->cpu_seconds;
        if (total.elapsed < w->elapsed) total.elapsed = w->elapsed;
        if (w->packets && (!total.first || w->first < total.first)) {
            total.first = w->first;
            total.first_count = w->first_count;
        } else if (w->first == total.first) total.first_count += w->first_count;
        if (total.last < w->last) total.last = w->last;
        for (unsigned j = 0; j <= WIDTH; j++) total.widths[j] += w->widths[j];
        if (w->lab.latency) {
            total.latency.samples += w->latency.samples;
            total.latency.missing += w->latency.missing;
            total.latency.late += w->latency.late;
            total.latency.late_at_read += w->latency.late_at_read;
            total.latency.late_processing += w->latency.late_processing;
            for (unsigned j = 0; j < LATENCY_BINS; j++)
                total.latency.bins[j] += w->latency.bins[j];
        }
        if (count > 1)
            printf("worker=%u cpu=%d packets=%llu rejects=%llu bad_lengths=%llu failed=%d cpu_s=%.6f\n",
                   i, w->cpu, (unsigned long long)w->packets, (unsigned long long)w->rejected,
                   (unsigned long long)w->malformed, w->failed, w->cpu_seconds);
    }
    if (workers->lab.server) {
        double span = total.last - total.first;
        printf("accepted=%llu rejected=%llu malformed=%llu span_s=%.6f record_Mbit_s=%.3f\n",
               (unsigned long long)total.packets, (unsigned long long)total.rejected,
               (unsigned long long)total.malformed, span,
               span > 0 ? (total.packets - total.first_count) * (DP_PACKET_LEN * 8.0) / span / 1e6 : 0);
        printf("rx_batches=%llu reduced=%llu prefilter=%s gcm=%s",
               (unsigned long long)total.calls, (unsigned long long)total.reduced,
               workers->prefilter ? workers->prefilter : "none",
               workers->gcm ? workers->gcm : "none");
        for (unsigned j = 0; j <= WIDTH; j++)
            if (total.widths[j]) printf(" width%u=%llu", j, (unsigned long long)total.widths[j]);
        putchar('\n');
        if (workers->lab.latency) print_latency(&total.latency);
        if (workers->lab.stats) socket_stats(workers, count);
    } else {
        for (unsigned j = 0; j < workers->phases; j++) {
            uint64_t target = 0, actual = 0;
            unsigned active = 0;
            for (unsigned i = 0; i < count; i++) {
                const phase_t *p = &workers[i].plan[j];
                if (p->records) active++;
                target += p->records;
                actual += p->sent;
            }
            printf("phase=%u active=%u target=%llu issued=%llu unissued=%llu\n",
                   j, active, (unsigned long long)target, (unsigned long long)actual,
                   (unsigned long long)(target - actual));
        }
        printf("sent=%llu error=%d elapsed_s=%.6f tx_batches=%llu\n",
               (unsigned long long)total.packets, failed != 0, total.elapsed,
               (unsigned long long)total.calls);
    }
    printf("workers=%u failed_workers=%u data_cpu_s=%.6f\n", count, failed, total.cpu_seconds);
    return failed != 0;
}

static void *run_worker(void *arg) {
    worker_t *w = arg;
    udp_lab_t *lab = &w->lab;
    dp_b240_session_config_t cfg = {
        .sender_id = UINT64_C(0x0102030405060708), .receiver_id = UINT64_C(0x1112131415161718),
        .session_id = UINT64_C(0x2122232425262728) + w->index, .aad_flags = 0x3344u,
        .nonce_prefix = {0xa1, 0xb2, 0xc3, 0xd4}
    };
    if (w->cpu >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(w->cpu, &set);
        if (pthread_setaffinity_np(pthread_self(), sizeof(set), &set)) {
            fprintf(stderr, "worker %u CPU binding failed\n", w->index);
            goto done;
        }
    }
    if (w->setup(lab, &cfg)) {
        fprintf(stderr, "worker %u session setup failed\n", w->index);
        goto done;
    }
    OPENSSL_cleanse(lab->key, sizeof(lab->key));
    w->failed = lab->server ? receive_data(w, &cfg) : send_data(w, &cfg);
done:
    if (w->failed) abort_gate(w->gate);
    OPENSSL_cleanse(&cfg, sizeof(cfg));
    OPENSSL_cleanse(lab->key, sizeof(lab->key));
    return NULL;
}

static int run_group(worker_t *workers, unsigned count) {
    gate_t gate = {.lock = PTHREAD_MUTEX_INITIALIZER, .ready = PTHREAD_COND_INITIALIZER,
                   .count = count};
    unsigned launched = 0;
    for (unsigned i = 0; i < count; i++) {
        worker_t *w = workers + i;
        w->gate = &gate;
        if (count == 1) {
            run_worker(w);
            break;
        }
        if (pthread_create(&w->thread, NULL, run_worker, w)) {
            fprintf(stderr, "worker %u creation failed\n", i);
            abort_gate(&gate);
            break;
        }
        launched++;
    }
    for (unsigned i = 0; i < launched; i++)
        if (pthread_join(workers[i].thread, NULL)) abort();
    pthread_cond_destroy(&gate.ready);
    pthread_mutex_destroy(&gate.lock);
    return report(workers, count);
}

static int number(const char *s, long lo, long hi, long *out) {
    char *end;
    errno = 0;
    long n = strtol(s, &end, 10);
    if (errno || end == s || *end || n < lo || n > hi) return -1;
    *out = n;
    return 0;
}

static int address(const char *s, struct in_addr *ip, int local) {
    if (inet_pton(AF_INET, s, ip) != 1) return -1;
    uint32_t v = ntohl(ip->s_addr);
    return (!v || v >= 0xe0000000u || (local && v != INADDR_LOOPBACK)) ? -1 : 0;
}

static int parse_cpus(const char *list, int *ids, unsigned count) {
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed)) return -1;
    for (unsigned i = 0; i < count; i++) {
        char *end;
        if (*list < '0' || *list > '9') return -1;
        long cpu = strtol(list, &end, 10);
        if (cpu < 0 || cpu >= CPU_SETSIZE || !CPU_ISSET(cpu, &allowed) ||
            *end != (i + 1 == count ? '\0' : ',')) return -1;
        CPU_CLR(cpu, &allowed);
        ids[i] = (int)cpu;
        list = end + 1;
    }
    return 0;
}

/* The local bridge restarts the sequence at one on every worker. Never
 * allow a repeated encryption key, even when the HMAC keys differ. */
static int load_keys(const char *path, worker_t *workers, unsigned count, int local) {
    uint8_t raw[MAX_WORKERS * 96], zero[32] = {0};
    size_t stride = local ? 96 : 32;
    int rc = -1;
    if (read_keys(path, raw, count * stride)) goto done;
    for (unsigned i = 0; i < count; i++) {
        uint8_t *key = raw + i * stride;
        for (size_t j = 0; j < stride; j += 32)
            if (!CRYPTO_memcmp(key + j, zero, 32)) goto done;
        for (unsigned j = 0; j < i; j++)
            if (!CRYPTO_memcmp(key, raw + j * stride, 32)) goto done;
        memcpy(workers[i].lab.key, key, stride);
    }
    rc = 0;
done:
    OPENSSL_cleanse(raw, sizeof(raw));
    return rc;
}

static int open_socket(udp_lab_t *lab, struct sockaddr_in addr) {
    lab->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lab->fd < 0) return -1;
    if (!lab->server) {
        lab->peer = addr;
        return connect(lab->fd, (struct sockaddr *)&addr, sizeof(addr));
    }
    int on = 1, bytes = (int)lab->rcvbuf;
    if (lab->latency && setsockopt(lab->fd, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof(on)))
        return -1;
    if (setsockopt(lab->fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes))) return -1;
    return bind(lab->fd, (struct sockaddr *)&addr, sizeof(addr));
}

int udp_lab_main(int argc, char **argv, int local,
                 int (*setup)(udp_lab_t *, dp_b240_session_config_t *)) {
    udp_lab_t lab = {.duration_ms = 10000, .handshake_ms = 5000, .rcvbuf = 8 * 1024 * 1024};
    long port = local ? 9443 : 9444;
    long count = 1, capacity = 0;
    const char *profile = NULL;
    const char *host = NULL, *bind_ip = NULL, *cpus = NULL, *key_file = NULL;
    const char *key_arg = local ? "--test-keys" : "--psk-file";
    if (argc < 2 || argc % 2 || (strcmp(argv[1], "server") && strcmp(argv[1], "client")))
        goto usage;
    lab.server = !strcmp(argv[1], "server");
    lab.batch = lab.server ? WIDTH : 1;
    for (int i = 2; i < argc; i += 2) {
        const char *k = argv[i], *v = argv[i + 1];
        if (!strcmp(k, "--port")) {
            if (number(v, 1, 65535, &port)) goto usage;
        } else if (!strcmp(k, "--duration-ms")) {
            if (number(v, 1, 3600000, &lab.duration_ms)) goto usage;
        } else if (!local && !strcmp(k, "--handshake-ms")) {
            if (number(v, 1, 60000, &lab.handshake_ms)) goto usage;
        } else if (!strcmp(k, "--batch")) {
            if (number(v, 1, WIDTH, &lab.batch)) goto usage;
        } else if (lab.server && !strcmp(k, "--stats")) {
            if (number(v, 0, 1, &lab.stats)) goto usage;
        } else if (lab.server && !strcmp(k, "--rcvbuf")) {
            if (number(v, 1024, 67108864, &lab.rcvbuf)) goto usage;
        } else if (lab.server && !strcmp(k, "--latency")) {
            if (number(v, 0, 1, &lab.latency)) goto usage;
        } else if (!lab.server && !strcmp(k, "--packets")) {
            if (number(v, 1, 1000000000, &lab.packets)) goto usage;
        } else if (!lab.server && !strcmp(k, "--rate-pps")) {
            if (number(v, 0, 100000000, &lab.rate_pps)) goto usage;
        } else if (!strcmp(k, "--fixed")) {
            if (number(v, 0, 1, &lab.fixed)) goto usage;
        } else if (!lab.server && !strcmp(k, "--smooth")) {
            if (number(v, 0, 1, &lab.smooth)) goto usage;
        } else if (!strcmp(k, "--spin-us")) {
            if (number(v, 0, 1000, &lab.spin_us)) goto usage;
        } else if (!lab.server && !strcmp(k, "--load-pps") && !profile) {
            profile = v;
        } else if (!lab.server && !strcmp(k, "--worker-pps")) {
            if (number(v, 1, 100000000, &capacity)) goto usage;
        } else if (!strcmp(k, "--workers")) {
            if (number(v, 1, MAX_WORKERS, &count)) goto usage;
        } else if (!strcmp(k, "--cpus") && !cpus) cpus = v;
        else if (!strcmp(k, key_arg) && !key_file) key_file = v;
        else if (!lab.server && !strcmp(k, "--host") && !host) host = v;
        else if (lab.server && !strcmp(k, "--bind") && !bind_ip) bind_ip = v;
        else goto usage;
    }
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    const char *ip = lab.server ? (bind_ip ? bind_ip : "127.0.0.1") : host;
    if (!key_file || !ip || address(ip, &addr.sin_addr, local) ||
        port + count - 1 > 65535 || !!profile != !!capacity ||
        (profile && (lab.rate_pps || lab.packets)) ||
        (lab.smooth && lab.fixed) ||
        ((lab.smooth || (lab.fixed && !lab.server)) && !profile && !lab.rate_pps)) goto usage;
    int ids[MAX_WORKERS];
    if (cpus && parse_cpus(cpus, ids, (unsigned)count)) goto usage;
    worker_t *workers = calloc((size_t)count, sizeof(*workers));
    if (!workers) return 1;
    if (profile && plan_load(profile, capacity, lab.duration_ms, workers, (unsigned)count)) {
        free(workers);
        goto usage;
    }
    int rc = 1;
    for (long i = 0; i < count; i++) {
        workers[i].lab = lab;
        workers[i].lab.fd = -1;
        workers[i].setup = setup;
        workers[i].cpu = cpus ? ids[i] : -1;
        workers[i].index = (unsigned)i;
        workers[i].failed = 1;
    }
    if (load_keys(key_file, workers, (unsigned)count, local)) {
        fprintf(stderr, "session setup failed: check private key file, size and distinct keys\n");
        goto done;
    }
    /* No worker starts or reports readiness on partial port allocation. */
    for (long i = 0; i < count; i++) {
        addr.sin_port = htons((uint16_t)(port + i));
        if (open_socket(&workers[i].lab, addr)) {
            perror("UDP socket setup");
            goto done;
        }
    }
    if (lab.server) {
        printf("bound=%s:%ld\n", ip, port);
        fflush(stdout);
    }
    rc = run_group(workers, (unsigned)count);
done:
    for (long i = 0; i < count; i++) {
        if (workers[i].lab.fd >= 0) close(workers[i].lab.fd);
        OPENSSL_cleanse(workers[i].lab.key, sizeof(workers[i].lab.key));
    }
    free(workers);
    return rc;
usage:
    fprintf(stderr, "usage: %s server [--bind IP] [--latency 0|1] [--stats 0|1] [--rcvbuf bytes] | client --host IP [--rate-pps N] [--packets N] [--smooth 0|1]\n"
            "  %s FILE [--batch 1..32] [--port N] [--duration-ms N] %s\n"
            "  [--fixed 0|1] [--spin-us 0..1000] client profile: --load-pps R1,R2,... --worker-pps N\n"
            "  [--workers 1..%d] [--cpus ID,ID,...] contiguous ports, %d private bytes per worker\n"
            "  --packets and --rate-pps apply to EACH worker\n", argv[0], key_arg,
            local ? "(loopback only)" : "[--handshake-ms N]", MAX_WORKERS, local ? 96 : 32);
    return 2;
}
