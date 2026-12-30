/* No clocks, sockets or scheduler dependencies in these boundary tests. */
#include <assert.h>
#include <stdio.h>
#include "udp_fixed.h"

int main(void) {
    assert(udp_burst_limit(1) == 4);
    assert(udp_burst_limit(40000) == 4);
    assert(udp_burst_limit(40000.5) == 5);
    assert(udp_burst_limit(310000) == 31);
    assert(udp_burst_limit(310001) == 32);
    assert(udp_burst_limit(100000000) == 32);

    udp_budget_t b = {.phase = 32};
    double wait;
    assert(udp_fixed_allow(&b, 0, 100000, 0, 32, &wait) == 10);
    assert(udp_fixed_allow(&b, 0, 100000, 0, 1, &wait) == 0);
    assert(wait > 9.5e-6 && wait < 9.6e-6);
    assert(udp_fixed_allow(&b, 0, 100000, 9e-6, 32, &wait) == 0);
    assert(udp_fixed_allow(&b, 0, 100000, 10e-6, 32, &wait) == 1);
    assert(wait == 0);
    assert(udp_fixed_allow(&b, 0, 100000, 1, 2, &wait) == 2);
    assert(udp_fixed_allow(&b, 0, 100000, 1, 32, &wait) == 8);
    assert(udp_fixed_allow(&b, 1, 320000, 1, 1, &wait) == 1);
    assert(udp_fixed_allow(&b, 3, 10000, 1, 32, &wait) == 4);
    assert(udp_fixed_allow(&b, 3, 10000, 1, 1, &wait) == 0);
    puts("PASS fixed burst boundaries, refill, due limits, skipped phases");
    return 0;
}
