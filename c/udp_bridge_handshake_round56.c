/* Round 61: single-peer UDP lab. Authenticate the control exchange with
 * OpenSSL DTLS 1.2 ECDHE-PSK, then export fresh client-to-server keys.
 * The data phase uses ordinary 338-byte Block240 datagrams, not TLS records.
 * Use a distinct random 32-byte PSK per authorized pair of endpoints. */
#define _GNU_SOURCE
#include "udp_lab.h"

#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

static const char identity[] = "DualSwitch-Block240-v1";
static const char label[] = "EXPERIMENTAL-DualSwitch-Block240-v1-client-to-server";

static unsigned copy_psk(SSL *ssl, unsigned char *key, unsigned capacity) {
    const uint8_t *psk = SSL_get_app_data(ssl);
    if (!psk || capacity < 32) return 0;
    memcpy(key, psk, 32);
    return 32;
}

static unsigned client_psk(SSL *ssl, const char *hint, char *id,
                           unsigned id_len, unsigned char *key, unsigned capacity) {
    (void)hint;
    if (id_len < sizeof(identity)) return 0;
    memcpy(id, identity, sizeof(identity));
    return copy_psk(ssl, key, capacity);
}

static unsigned server_psk(SSL *ssl, const char *id, unsigned char *key,
                           unsigned capacity) {
    if (!id || strcmp(identity, id)) return 0;
    return copy_psk(ssl, key, capacity);
}

/* Pin the socket to one endpoint before creating the datagram BIO.
 * This only selects the candidate. DTLS must still authenticate it. */
static int select_peer(udp_lab_t *lab, double end) {
    while (udp_now() < end) {
        struct pollfd p = {lab->fd, POLLIN, 0};
        double left = end - udp_now();
        if (left <= 0) break;
        int n = poll(&p, 1, (int)(left * 1000) + 1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        uint8_t head[13];
        socklen_t len = sizeof(lab->peer);
        ssize_t size = recvfrom(lab->fd, head, sizeof(head), MSG_PEEK | MSG_TRUNC,
                                (struct sockaddr *)&lab->peer, &len);
        if (size < 0) return -1;
        if (size >= (ssize_t)sizeof(head) && size <= 1500 && head[0] == 22 &&
            len == sizeof(lab->peer) && lab->peer.sin_family == AF_INET)
            return connect(lab->fd, (struct sockaddr *)&lab->peer, len);
        if (recv(lab->fd, head, sizeof(head), 0) < 0) return -1;
    }
    return -1;
}

static int negotiate(SSL *ssl, int fd, double end) {
    for (;;) {
        if (udp_now() >= end) return -1;
        ERR_clear_error();
        int rc = SSL_do_handshake(ssl);
        if (rc == 1) return udp_now() < end ? 0 : -1;
        int err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return -1;
        struct pollfd p = {fd, err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0};
        double wait = end - udp_now();
        if (wait <= 0) return -1;
        struct timeval timer;
        if (DTLSv1_get_timeout(ssl, &timer)) {
            double retry = (double)timer.tv_sec + timer.tv_usec / 1e6;
            if (retry < wait) wait = retry;
        }
        rc = poll(&p, 1, (int)(wait * 1000) + 1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
        if (!rc && udp_now() < end && DTLSv1_handle_timeout(ssl) < 0) return -1;
    }
}

static int setup(udp_lab_t *lab, dp_b240_session_config_t *cfg) {
    uint8_t psk[32], material[96];
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int rc = -1;
    double start = udp_now(), end = start + lab->handshake_ms / 1000.0;
    memcpy(psk, lab->key, sizeof(psk));
    ctx = SSL_CTX_new(DTLS_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION) ||
        !SSL_CTX_set1_groups_list(ctx, "X25519") ||
        !SSL_CTX_set_cipher_list(ctx, "ECDHE-PSK-CHACHA20-POLY1305")) goto done;
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_psk_client_callback(ctx, client_psk);
    SSL_CTX_set_psk_server_callback(ctx, server_psk);
    if (lab->server && select_peer(lab, end)) goto done;
    ssl = SSL_new(ctx);
    if (!ssl || !SSL_set_app_data(ssl, psk)) goto done;
    BIO *bio = BIO_new_dgram(lab->fd, BIO_NOCLOSE);
    if (!bio) goto done;
    SSL_set_bio(ssl, bio, bio);
    if (BIO_ctrl_set_connected(bio, &lab->peer) <= 0) goto done;
    if (lab->server) SSL_set_accept_state(ssl);
    else SSL_set_connect_state(ssl);
    if (negotiate(ssl, lab->fd, end) || SSL_session_reused(ssl) ||
        SSL_get_extms_support(ssl) != 1 ||
        SSL_export_keying_material(ssl, material, sizeof(material), label,
                                   sizeof(label) - 1, NULL, 0, 0) != 1) goto done;
    memcpy(cfg->encryption_key, material, 32);
    memcpy(cfg->hmac_key_a, material + 32, 32);
    memcpy(cfg->hmac_key_b, material + 64, 32);
    printf("authenticated=%s cipher=%s setup_ms=%.3f\n",
           SSL_get_version(ssl), SSL_get_cipher_name(ssl), (udp_now() - start) * 1000);
    rc = 0;
done:
    if (rc) ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    OPENSSL_cleanse(psk, sizeof(psk));
    OPENSSL_cleanse(material, sizeof(material));
    return rc;
}

int main(int argc, char **argv) {
    return udp_lab_main(argc, argv, 0, setup);
}
