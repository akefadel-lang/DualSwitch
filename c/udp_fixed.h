/* Round 66: local sender limits only. No packet, queue or peer inputs. */
#ifndef DP_UDP_FIXED_H
#define DP_UDP_FIXED_H

typedef struct {
    double credit, updated;
    unsigned phase;
} udp_budget_t;

/* One credit per 10 kpps, rounded up. Keep room for four due packets
 * at low rates to tolerate timer granularity. Cap at one Batch32. */
static inline unsigned udp_burst_limit(double pps) {
    if (pps <= 40000.0) return 4;
    if (pps >= 320000.0) return 32;
    unsigned whole = (unsigned)(pps / 10000.0);
    return whole + (whole * 10000.0 < pps);
}

/* The caller has already limited 'due' to records whose deadlines passed.
 * Catch up at most 5 percent faster than nominal, independent of lateness.
 * Drop unused credits at a phase boundary, never packet sequence numbers. */
static inline unsigned udp_fixed_allow(udp_budget_t *b, unsigned phase, double pps,
                                       double now, unsigned due, double *wait) {
    unsigned limit = udp_burst_limit(pps);
    double refill = pps * 1.05;
    *wait = 0;
    if (b->phase != phase) {
        b->phase = phase;
        b->credit = limit;
    } else {
        b->credit += (now - b->updated) * refill;
        if (b->credit > limit) b->credit = limit;
    }
    b->updated = now;
    if (b->credit < 1) {
        *wait = (1 - b->credit) / refill;
        return 0;
    }
    unsigned count = b->credit < due ? (unsigned)b->credit : due;
    b->credit -= count;
    return count;
}
#endif
