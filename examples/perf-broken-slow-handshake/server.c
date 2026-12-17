/*
 * demo-tls-server: a minimal TLS server used as the application under test
 * in pqassay's examples.
 *
 * It accepts connections forever, completes a TLS handshake, sends one line
 * and closes the connection. The only part that differs between the example
 * variants is the "TLS key exchange configuration" block below, which is
 * what a PQC migration pull request would change in a real application.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

/* ---- TLS key exchange configuration ------------------------------------ */
/* Groups offered for the TLS 1.3 key exchange, in OpenSSL list syntax. */
#define TLS_GROUPS "X25519MLKEM768 / X25519:P-256"
/* Whether the server's group order wins over the client's. */
#define USE_SERVER_PREFERENCE 0
/* ------------------------------------------------------------------------ */

/* ---- Per-connection work --------------------------------------------- */
/* Simulates blocking work before every handshake, such as a synchronous
 * call to a remote signing service or HSM for each connection. */
#define HANDSHAKE_DELAY_US 100000
/* ------------------------------------------------------------------------ */

/* ---- Certificates ------------------------------------------------------ */
/* Certificate chain and key files, one pair per key type. OpenSSL keeps one
 * certificate per key type and signs each handshake with the one whose
 * signature algorithm the client offered. */
/* ML-DSA-65 for clients that support it, ECDSA P-256 for all others. */
static const char *const CERTS[][2] = {
    {"/app/mldsa-cert.pem", "/app/mldsa-key.pem"},
    {"/app/cert.pem", "/app/key.pem"},
};
/* ------------------------------------------------------------------------ */

static SSL_CTX *make_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return NULL;
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)
        || SSL_CTX_set1_groups_list(ctx, TLS_GROUPS) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    for (size_t i = 0; i < sizeof(CERTS) / sizeof(CERTS[0]); i++) {
        if (SSL_CTX_use_certificate_chain_file(ctx, CERTS[i][0]) != 1
            || SSL_CTX_use_PrivateKey_file(ctx, CERTS[i][1], SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    if (USE_SERVER_PREFERENCE)
        SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    return ctx;
}

static int listen_on(int port)
{
    int one = 1;
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0
        || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    static const char reply[] = "hello from demo-tls-server\n";
    int port = argc > 1 ? atoi(argv[1]) : 4433;
    SSL_CTX *ctx;
    int lfd;

    signal(SIGPIPE, SIG_IGN);
    ctx = make_ctx();
    if (ctx == NULL) {
        fprintf(stderr, "failed to configure TLS\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }
    lfd = listen_on(port);
    if (lfd < 0) {
        perror("listen");
        return 1;
    }
    fprintf(stderr, "listening on port %d, groups \"%s\"\n", port, TLS_GROUPS);

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        SSL *ssl;

        if (cfd < 0)
            continue;
        usleep(HANDSHAKE_DELAY_US);
        ssl = SSL_new(ctx);
        if (ssl != NULL && SSL_set_fd(ssl, cfd) == 1 && SSL_accept(ssl) == 1) {
            SSL_write(ssl, reply, (int)sizeof(reply) - 1);
            SSL_shutdown(ssl);
        } else {
            ERR_print_errors_fp(stderr);
        }
        SSL_free(ssl);
        close(cfd);
    }
}
