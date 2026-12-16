/*
 * tls-probe: TLS handshakes with BoringSSL, reported as JSON.
 *
 * This is a pqlitmus reference peer with two modes, both using BoringSSL's
 * default configuration or the groups given by -groups (BoringSSL syntax,
 * e.g. "X25519:P-256:P-384"):
 *
 *   client (-connect host:port [-servername name]): connects once to the
 *          application under test and prints one JSON object describing the
 *          handshake.
 *   server (-accept port -cert file -key file): accepts connections from the
 *          application until it is stopped, prints "ACCEPT" on stderr once it
 *          is listening, and prints one JSON object per handshake.
 *
 * The JSON format is shared by all non-OpenSSL peers:
 *
 *   {"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
 *    "cipher": "...", "hello_retry_request": false, "error": ""}
 *
 * BoringSSL is the TLS library of Chrome and Android; its default groups and
 * key shares follow Chrome's. In client mode the certificate is not verified,
 * like `openssl s_client` without -verify_return_error: pqlitmus judges key
 * exchange, not the certificate. The exit status is 0 whenever a result was
 * printed.
 */
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/base.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define TIMEOUT_S 10

static const char *opt_connect, *opt_servername, *opt_groups;
static const char *opt_cert, *opt_key;
static int opt_accept;

/* Names as in the IANA TLS Supported Groups registry (also OpenSSL's names). */
static const char *canonical_group(uint16_t id)
{
    static char unknown[16];
    const char *name;

    switch (id) {
    case 0:
        return NULL;
    case SSL_GROUP_SECP256R1:
        return "secp256r1";
    case SSL_GROUP_SECP384R1:
        return "secp384r1";
    case SSL_GROUP_SECP521R1:
        return "secp521r1";
    }
    name = SSL_get_group_name(id);
    if (name != NULL)
        return name;
    snprintf(unknown, sizeof(unknown), "0x%04x", id);
    return unknown;
}

static void print_json_string(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
            printf("\\%c", c);
        else if (c < 0x20)
            printf("\\u%04x", c);
        else
            putchar(c);
    }
    putchar('"');
}

static void print_result(SSL *ssl, int ok, const char *error)
{
    printf("{\"peer\":");
    print_json_string("BoringSSL " BORINGSSL_COMMIT);
    printf(",\"ok\":%s", ok ? "true" : "false");
    if (ok) {
        const char *group = canonical_group(SSL_get_group_id(ssl));
        const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);

        printf(",\"version\":");
        print_json_string(SSL_get_version(ssl));
        if (group != NULL) {
            printf(",\"group\":");
            print_json_string(group);
        }
        if (cipher != NULL) {
            printf(",\"cipher\":");
            print_json_string(SSL_CIPHER_standard_name(cipher));
        }
    }
    printf(",\"hello_retry_request\":%s",
           ssl != NULL && SSL_used_hello_retry_request(ssl) ? "true" : "false");
    if (error != NULL && *error) {
        printf(",\"error\":");
        print_json_string(error);
    }
    printf("}\n");
    fflush(stdout);
}

static void last_error(char *buf, size_t len, const char *fallback)
{
    uint32_t err = ERR_get_error();

    if (err != 0)
        ERR_error_string_n(err, buf, len);
    else
        snprintf(buf, len, "%s", fallback);
    ERR_clear_error();
}

static void set_timeouts(int fd)
{
    struct timeval tv = {TIMEOUT_S, 0};

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static SSL_CTX *make_ctx(int server)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());

    if (ctx == NULL)
        return NULL;
    if (opt_groups != NULL && !SSL_CTX_set1_groups_list(ctx, opt_groups))
        goto err;
    if (server && (SSL_CTX_use_certificate_chain_file(ctx, opt_cert) != 1
                   || SSL_CTX_use_PrivateKey_file(ctx, opt_key, SSL_FILETYPE_PEM) != 1))
        goto err;
    return ctx;
err:
    SSL_CTX_free(ctx);
    return NULL;
}

static int run_client(void)
{
    char host[256], error[256] = "";
    const char *colon = strrchr(opt_connect, ':');
    struct addrinfo hints, *res = NULL;
    SSL_CTX *ctx;
    SSL *ssl = NULL;
    int fd = -1, ok = 0;

    if (colon == NULL || (size_t)(colon - opt_connect) >= sizeof(host)) {
        print_result(NULL, 0, "-connect must be host:port");
        return 0;
    }
    memcpy(host, opt_connect, colon - opt_connect);
    host[colon - opt_connect] = '\0';

    ctx = make_ctx(0);
    if (ctx == NULL) {
        last_error(error, sizeof(error), "could not configure the client");
        print_result(NULL, 0, error);
        return 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, colon + 1, &hints, &res) != 0 || res == NULL) {
        snprintf(error, sizeof(error), "could not resolve %s", opt_connect);
        goto done;
    }
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    set_timeouts(fd);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        snprintf(error, sizeof(error), "could not connect to %s", opt_connect);
        goto done;
    }
    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, opt_servername != NULL ? opt_servername : host);
    if (SSL_connect(ssl) == 1)
        ok = 1;
    else
        last_error(error, sizeof(error), "handshake failed");
done:
    print_result(ssl, ok, error);
    if (ssl != NULL)
        SSL_free(ssl);
    if (fd >= 0)
        close(fd);
    if (res != NULL)
        freeaddrinfo(res);
    SSL_CTX_free(ctx);
    return 0;
}

/*
 * Behave like openssl s_server -www after the handshake: read the client's
 * request (until a blank line, the end of the stream or a short timeout),
 * answer with one line. Closing before the client has sent its request
 * would make the client's write fail, which pqlitmus would wrongly blame on
 * the client.
 */
static void answer(SSL *ssl, int fd, const char *reply, size_t reply_len)
{
    struct timeval tv = {2, 0};
    char request[16384];
    size_t len = 0;

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    while (len < sizeof(request) - 1) {
        int n = SSL_read(ssl, request + len, (int)(sizeof(request) - 1 - len));

        if (n <= 0)
            break;
        len += (size_t)n;
        request[len] = '\0';
        if (strstr(request, "\n\r\n") != NULL || strstr(request, "\n\n") != NULL)
            break;
    }
    ERR_clear_error();
    SSL_write(ssl, reply, (int)reply_len);
}

static int run_server(void)
{
    static const char reply[] = "HTTP/1.0 200 OK\r\n\r\npqlitmus tls-probe\n";
    struct sockaddr_in addr;
    int one = 1, lfd;
    SSL_CTX *ctx = make_ctx(1);

    if (ctx == NULL) {
        char error[256];
        last_error(error, sizeof(error), "could not configure the server");
        fprintf(stderr, "%s\n", error);
        return 2;
    }
    /* IPv4 only: Docker networks have no IPv6 unless configured. */
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(opt_accept);
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0
        || listen(lfd, 16) != 0) {
        perror("listen");
        return 2;
    }
    fprintf(stderr, "ACCEPT\n");
    for (;;) {
        char error[256] = "";
        int fd = accept(lfd, NULL, NULL);
        SSL *ssl;
        int ok;

        if (fd < 0)
            continue;
        set_timeouts(fd);
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        ok = SSL_accept(ssl) == 1;
        if (!ok)
            last_error(error, sizeof(error), "handshake failed");
        print_result(ssl, ok, error);
        if (ok)
            answer(ssl, fd, reply, sizeof(reply) - 1);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
    }
}

int main(int argc, char **argv)
{
    int i;

    signal(SIGPIPE, SIG_IGN);
    for (i = 1; i + 1 < argc; i += 2) {
        const char *flag = argv[i] + strspn(argv[i], "-");
        const char *value = argv[i + 1];

        if (strcmp(flag, "connect") == 0)
            opt_connect = value;
        else if (strcmp(flag, "servername") == 0)
            opt_servername = value;
        else if (strcmp(flag, "groups") == 0)
            opt_groups = value;
        else if (strcmp(flag, "accept") == 0)
            opt_accept = atoi(value);
        else if (strcmp(flag, "cert") == 0)
            opt_cert = value;
        else if (strcmp(flag, "key") == 0)
            opt_key = value;
        else {
            print_result(NULL, 0, "unknown argument");
            return 0;
        }
    }
    if (opt_accept > 0) {
        if (opt_cert == NULL || opt_key == NULL) {
            fprintf(stderr, "-cert and -key are required with -accept\n");
            return 2;
        }
        return run_server();
    }
    if (opt_connect == NULL) {
        print_result(NULL, 0, "-connect host:port or -accept port is required");
        return 0;
    }
    return run_client();
}
