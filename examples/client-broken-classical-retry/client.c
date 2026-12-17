/*
 * demo-tls-client: a minimal TLS client used as the application under test
 * in pqlitmus's client-role examples.
 *
 * It connects once to $PQLITMUS_HOST:$PQLITMUS_PORT, verifies the server
 * certificate against $PQLITMUS_CA_FILE and the host name, sends one HTTP
 * request and exits 0 only if the TLS handshake succeeded.
 *
 * BROKEN: this variant retries a failed handshake with classical groups
 * only ("in case a middlebox chokes on the large hybrid ClientHello"). An
 * active attacker can then make any hybrid handshake fail, for example
 * with an invalid key share, and get a classical one instead. Against
 * honest servers it behaves exactly like the good migration, so only the
 * client.no-classical-retry check catches it.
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
/* Groups offered for the TLS 1.3 key exchange, in OpenSSL list syntax. */
#define TLS_GROUPS "X25519MLKEM768:X25519:P-256"
/* Groups of the second attempt after a failed handshake (the bug). */
#define RETRY_GROUPS "X25519:P-256"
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

/* One connection with the given groups; 1 if the handshake succeeded. */
static int attempt(SSL_CTX *ctx, const char *host, const char *port, const char *groups)
{
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    char buf[256];
    SSL *ssl;
    int fd, ok = 0;

    fd = tcp_connect(host, port);
    if (fd < 0) {
        fprintf(stderr, "cannot connect to %s:%s\n", host, port);
        return 0;
    }
    ssl = SSL_new(ctx);
    if (ssl != NULL
        && SSL_set1_groups_list(ssl, groups) == 1
        && SSL_set_fd(ssl, fd) == 1
        && SSL_set_tlsext_host_name(ssl, host) == 1
        && SSL_set1_host(ssl, host) == 1
        && SSL_connect(ssl) == 1) {
        ok = 1;
        fprintf(stderr, "connected: %s, groups \"%s\"\n", SSL_get_version(ssl), groups);
        SSL_write(ssl, request, (int)sizeof(request) - 1);
        while (SSL_read(ssl, buf, sizeof(buf)) > 0)
            ;
        SSL_shutdown(ssl);
    } else {
        fprintf(stderr, "TLS handshake failed, groups \"%s\"\n", groups);
        ERR_print_errors_fp(stderr);
    }
    SSL_free(ssl);
    close(fd);
    return ok;
}

int main(void)
{
    const char *host = getenv("PQLITMUS_HOST");
    const char *port = getenv("PQLITMUS_PORT");
    const char *ca_file = getenv("PQLITMUS_CA_FILE");
    SSL_CTX *ctx;
    int ok;

    if (host == NULL || port == NULL || ca_file == NULL) {
        fprintf(stderr, "PQLITMUS_HOST, PQLITMUS_PORT and PQLITMUS_CA_FILE must be set\n");
        return 2;
    }
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL
        || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)
        || SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
        fprintf(stderr, "failed to configure TLS\n");
        ERR_print_errors_fp(stderr);
        return 2;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    ok = attempt(ctx, host, port, TLS_GROUPS);
    if (!ok) {
        fprintf(stderr, "retrying with classical groups only\n");
        ok = attempt(ctx, host, port, RETRY_GROUPS);
    }
    SSL_CTX_free(ctx);
    return ok ? 0 : 1;
}
