/* Synthetic loopback only. Generate a fresh 96-byte private test file for
 * each pair of processes. Never reuse this file after either side restarts. */
#include "udp_lab.h"
#include <string.h>

static int setup(udp_lab_t *lab, dp_b240_session_config_t *cfg) {
    memcpy(cfg->encryption_key, lab->key, 32);
    memcpy(cfg->hmac_key_a, lab->key + 32, 32);
    memcpy(cfg->hmac_key_b, lab->key + 64, 32);
    return 0;
}

int main(int argc, char **argv) {
    return udp_lab_main(argc, argv, 1, setup);
}
