/* Shared Linux UDP lab driver. The setup callback initializes one
 * client-to-server session before any Block240 records are processed. */
#ifndef DP_UDP_LAB_H
#define DP_UDP_LAB_H
#include "dp_block240.h"
#include <netinet/in.h>

typedef struct {
    int server, fd;
    struct sockaddr_in peer;
    uint8_t key[96]; /* private input for this session only */
    long duration_ms, handshake_ms, rate_pps, batch, packets, latency;
    long stats, rcvbuf, spin_us, smooth, fixed;
} udp_lab_t;

double udp_now(void);
int udp_lab_main(int argc, char **argv, int loopback_test,
                 int (*setup)(udp_lab_t *, dp_b240_session_config_t *));
#endif
