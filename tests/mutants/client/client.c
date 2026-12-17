/*
 * demo-tls-client: a minimal TLS client used as the application under test
 * in pqlitmus's client-role examples.
 *
 * It connects once to $PQLITMUS_HOST:$PQLITMUS_PORT, verifies the server
 * certificate against $PQLITMUS_CA_FILE and the host name, sends one HTTP
 * request and exits 0 only if the TLS handshake succeeded. The only part
 * that differs between the example variants is the "TLS key exchange
 * configuration" block below, which is what a PQC migration pull request
 * would change in a real application.
 */
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

/* ---- TLS key exchange configuration ------------------------------------ */
/* Set by the mutation corpus at build time (tests/mutants/client); the
 * defaults are those of examples/client-good-migration. */
#ifndef TLS_GROUPS
#define TLS_GROUPS "X25519MLKEM768:X25519:P-256"
#endif
#ifndef MIN_PROTO
#define MIN_PROTO TLS1_2_VERSION
#endif
#ifndef MAX_PROTO
#define MAX_PROTO 0 /* the library's highest version */
#endif
/* 1: exit 0 even when the handshake failed (swallowed errors). */
#ifndef ALWAYS_EXIT_ZERO
#define ALWAYS_EXIT_ZERO 0
#endif
/* ------------------------------------------------------------------------ */

static int tcp_connect(const char *host, const char *port)
{
    struct addrinfo hints, *res, *ai;
    int fd = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        return -1;
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

int main(void)
{
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    const char *host = getenv("PQLITMUS_HOST");
    const char *port = getenv("PQLITMUS_PORT");
    const char *ca_file = getenv("PQLITMUS_CA_FILE");
    char buf[256];
    SSL_CTX *ctx;
    SSL *ssl;
    int fd, ok = 0;

    if (host == NULL || port == NULL || ca_file == NULL) {
        fprintf(stderr, "PQLITMUS_HOST, PQLITMUS_PORT and PQLITMUS_CA_FILE must be set\n");
        return 2;
    }
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL
        || !SSL_CTX_set_min_proto_version(ctx, MIN_PROTO)
        || !SSL_CTX_set_max_proto_version(ctx, MAX_PROTO)
        || SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1
        || SSL_CTX_set1_groups_list(ctx, TLS_GROUPS) != 1) {
        fprintf(stderr, "failed to configure TLS\n");
        ERR_print_errors_fp(stderr);
        return 2;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    fd = tcp_connect(host, port);
    if (fd < 0) {
        fprintf(stderr, "cannot connect to %s:%s\n", host, port);
        return 1;
    }
    ssl = SSL_new(ctx);
    if (ssl != NULL
        && SSL_set_fd(ssl, fd) == 1
        && SSL_set_tlsext_host_name(ssl, host) == 1
        && SSL_set1_host(ssl, host) == 1
        && SSL_connect(ssl) == 1) {
        ok = 1;
        fprintf(stderr, "connected: %s, groups \"%s\"\n", SSL_get_version(ssl), TLS_GROUPS);
        SSL_write(ssl, request, (int)sizeof(request) - 1);
        while (SSL_read(ssl, buf, sizeof(buf)) > 0)
            ;
        SSL_shutdown(ssl);
    } else {
        fprintf(stderr, "TLS handshake failed, groups \"%s\"\n", TLS_GROUPS);
        ERR_print_errors_fp(stderr);
    }
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return ok || ALWAYS_EXIT_ZERO ? 0 : 1;
}
