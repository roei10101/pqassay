/*
 * demo-tls-client: a minimal TLS client used as the application under test
 * in pqassay's client-role examples.
 *
 * It connects once to $PQASSAY_HOST:$PQASSAY_PORT, verifies the server
 * certificate against $PQASSAY_CA_FILE and the host name, sends one HTTP
 * request and exits 0 only if the TLS handshake succeeded. This variant is
 * configured for the CNSA 2.0 transition (see the "TLS configuration" block).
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

/* ---- TLS configuration: CNSA 2.0 transition ----------------------------- */
/* ML-KEM-1024 first for CNSA 2.0 servers, then the hybrid and classical
 * groups for the others. OpenSSL's default cipher suites and signature
 * algorithms include TLS_AES_256_GCM_SHA384 and ML-DSA-87. */
#define TLS_GROUPS "MLKEM1024:X25519MLKEM768:X25519:P-256"
/* BROKEN: AES-128 and ChaCha20 only, so a CNSA 2.0 server that requires
 * TLS_AES_256_GCM_SHA384 (CNSA 2.0 TLS profile, section 7.1) is refused. */
#define TLS_CIPHERSUITES "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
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
    const char *host = getenv("PQASSAY_HOST");
    const char *port = getenv("PQASSAY_PORT");
    const char *ca_file = getenv("PQASSAY_CA_FILE");
    char buf[256];
    SSL_CTX *ctx;
    SSL *ssl;
    int fd, ok = 0;

    if (host == NULL || port == NULL || ca_file == NULL) {
        fprintf(stderr, "PQASSAY_HOST, PQASSAY_PORT and PQASSAY_CA_FILE must be set\n");
        return 2;
    }
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL
        || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)
        || SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1
        || SSL_CTX_set1_groups_list(ctx, TLS_GROUPS) != 1
        || SSL_CTX_set_ciphersuites(ctx, TLS_CIPHERSUITES) != 1) {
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
    return ok ? 0 : 1;
}
