/*
 * pqlitmus reference peer: libssh.
 *
 * Same interface and output as the Go ssh-probe (reference/go-ssh):
 *
 *   libssh-probe [-kex LIST] [-port N] [-timeout Ns] [-user NAME] HOST
 *       Connect once, finish the key exchange and send a "none" user
 *       authentication request, the first message under the new keys.
 *       An answer to it shows that both sides derived the same keys.
 *   libssh-probe -serve -hostkey FILE -authorized FILE [-kex LIST]
 *                [-port N] [-timeout Ns] [-user NAME]
 *       Accept one connection, let NAME log in with a key listed in FILE,
 *       answer "exec" and "shell" with exit status 0 and close.
 *
 * Prints one JSON line on stdout:
 *   {"peer": "...", "ok": bool, "kex": "...", "authenticated": bool, "error": "..."}
 *
 * The key exchange itself is libssh's; this program only drives it. The
 * server side uses libssh's message API, which is deprecated in favour of
 * callbacks but still supported, and is the same in 0.11 and 0.12.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libssh/libssh.h>
#include <libssh/server.h>

struct result {
    int ok;
    int authenticated;
    char kex[128];
    char error[1024];
};

static void json_string(const char *s)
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

static void print_result(const struct result *r)
{
    char peer[64];
    /* ssh_version() returns "0.12.2/openssl/zlib". */
    snprintf(peer, sizeof(peer), "libssh %s", ssh_version(0));
    peer[strcspn(peer, "/")] = '\0';
    printf("{\"peer\": ");
    json_string(peer);
    printf(", \"ok\": %s", r->ok ? "true" : "false");
    if (r->kex[0]) {
        printf(", \"kex\": ");
        json_string(r->kex);
    }
    if (r->authenticated)
        printf(", \"authenticated\": true");
    if (r->error[0]) {
        printf(", \"error\": ");
        json_string(r->error);
    }
    printf("}\n");
    fflush(stdout);
}

static void set_error(struct result *r, const char *what, const char *detail)
{
    snprintf(r->error, sizeof(r->error), "%s%s%s", what, detail ? ": " : "",
             detail ? detail : "");
}

static void record_kex(struct result *r, ssh_session session)
{
    const char *kex = ssh_get_kex_algo(session);
    if (kex)
        snprintf(r->kex, sizeof(r->kex), "%s", kex);
}

static int run_client(const char *host, unsigned int port, long timeout,
                      const char *kex, const char *user, struct result *r)
{
    ssh_session session = ssh_new();
    int strict = 0, process_config = 0;

    if (session == NULL) {
        set_error(r, "ssh_new failed", NULL);
        return 1;
    }
    ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &process_config);
    ssh_options_set(session, SSH_OPTIONS_HOST, host);
    ssh_options_set(session, SSH_OPTIONS_PORT, &port);
    ssh_options_set(session, SSH_OPTIONS_USER, user);
    ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
    ssh_options_set(session, SSH_OPTIONS_STRICTHOSTKEYCHECK, &strict);
    ssh_options_set(session, SSH_OPTIONS_KNOWNHOSTS, "/dev/null");
    if (kex && ssh_options_set(session, SSH_OPTIONS_KEY_EXCHANGE, kex) != SSH_OK) {
        set_error(r, "invalid key exchange list", ssh_get_error(session));
        ssh_free(session);
        return 1;
    }
    if (ssh_connect(session) != SSH_OK) {
        set_error(r, "key exchange failed", ssh_get_error(session));
        record_kex(r, session);
        ssh_free(session);
        return 0;
    }
    record_kex(r, session);
    /* The host key is not checked: the probe tests the key exchange, and
     * ssh_connect already verified the server's signature over it. */
    switch (ssh_userauth_none(session, NULL)) {
    case SSH_AUTH_SUCCESS:
    case SSH_AUTH_DENIED:
    case SSH_AUTH_PARTIAL:
        r->ok = 1;
        break;
    default:
        set_error(r, "no answer under the new keys", ssh_get_error(session));
    }
    ssh_disconnect(session);
    ssh_free(session);
    return 0;
}

/* Whether KEY is listed in the authorized_keys file PATH. */
static int key_authorized(ssh_key key, const char *path)
{
    char line[8192];
    int found = 0;
    FILE *f = fopen(path, "r");

    if (f == NULL)
        return 0;
    while (!found && fgets(line, sizeof(line), f)) {
        char *type = strtok(line, " \t\r\n");
        char *b64 = strtok(NULL, " \t\r\n");
        ssh_key listed = NULL;
        if (type == NULL || b64 == NULL || type[0] == '#')
            continue;
        if (ssh_pki_import_pubkey_base64(b64, ssh_key_type_from_name(type), &listed) == SSH_OK) {
            found = ssh_key_cmp(key, listed, SSH_KEY_CMP_PUBLIC) == 0;
            ssh_key_free(listed);
        }
    }
    fclose(f);
    return found;
}

static void serve_session(ssh_session session, struct result *r, const char *authorized,
                          const char *user)
{
    ssh_channel channel = NULL;
    ssh_message msg;

    while ((msg = ssh_message_get(session)) != NULL) {
        int type = ssh_message_type(msg), subtype = ssh_message_subtype(msg);
        int handled = 0;

        if (type == SSH_REQUEST_AUTH) {
            /* Any authentication request arrives under the new keys. */
            r->ok = 1;
            if (subtype == SSH_AUTH_METHOD_PUBLICKEY
                && strcmp(ssh_message_auth_user(msg), user) == 0
                && key_authorized(ssh_message_auth_pubkey(msg), authorized)) {
                int state = ssh_message_auth_publickey_state(msg);
                if (state == SSH_PUBLICKEY_STATE_NONE) {
                    ssh_message_auth_reply_pk_ok_simple(msg);
                    handled = 1;
                } else if (state == SSH_PUBLICKEY_STATE_VALID) {
                    /* libssh verified the signature over the session id. */
                    ssh_message_auth_reply_success(msg, 0);
                    r->authenticated = 1;
                    handled = 1;
                }
            }
            if (!handled) {
                ssh_message_auth_set_methods(msg, SSH_AUTH_METHOD_PUBLICKEY);
                ssh_message_reply_default(msg);
                handled = 1;
            }
        } else if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_SESSION
                   && r->authenticated && channel == NULL) {
            channel = ssh_message_channel_request_open_reply_accept(msg);
            handled = channel != NULL;
        } else if (type == SSH_REQUEST_CHANNEL && channel != NULL
                   && (subtype == SSH_CHANNEL_REQUEST_EXEC
                       || subtype == SSH_CHANNEL_REQUEST_SHELL)) {
            ssh_message_channel_request_reply_success(msg);
            ssh_channel_request_send_exit_status(channel, 0);
            ssh_channel_send_eof(channel);
            ssh_channel_close(channel);
            /* Keep reading until the client disconnects: disconnecting
             * first races with the client's processing of the exit status,
             * and OpenSSH then reports "closed by remote host" (255). */
            handled = 1;
        } else if (type == SSH_REQUEST_CHANNEL && subtype == SSH_CHANNEL_REQUEST_ENV) {
            ssh_message_channel_request_reply_success(msg);
            handled = 1;
        }
        if (!handled)
            ssh_message_reply_default(msg);
        ssh_message_free(msg);
    }
    if (channel != NULL)
        ssh_channel_free(channel);
}

static int run_server(unsigned int port, long timeout, const char *kex, const char *hostkey,
                      const char *authorized, const char *user, struct result *r)
{
    ssh_bind bind = ssh_bind_new();
    ssh_session session = ssh_new();
    char port_str[16];

    if (bind == NULL || session == NULL) {
        set_error(r, "ssh_bind_new failed", NULL);
        return 1;
    }
    snprintf(port_str, sizeof(port_str), "%u", port);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT_STR, port_str);
    if (ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, hostkey) != SSH_OK) {
        set_error(r, "cannot load the host key", ssh_get_error(bind));
        return 1;
    }
    if (kex && ssh_bind_options_set(bind, SSH_BIND_OPTIONS_KEY_EXCHANGE, kex) != SSH_OK) {
        set_error(r, "invalid key exchange list", ssh_get_error(bind));
        return 1;
    }
    if (ssh_bind_listen(bind) != SSH_OK) {
        set_error(r, "cannot listen", ssh_get_error(bind));
        return 1;
    }
    /* Readiness marker for pqlitmus, on stderr so stdout stays one JSON line. */
    fprintf(stderr, "ssh-probe: listening on port %u\n", port);
    fflush(stderr);
    ssh_bind_set_blocking(bind, 1);
    alarm((unsigned int)timeout);
    if (ssh_bind_accept(bind, session) != SSH_OK) {
        set_error(r, "no connection from the application", ssh_get_error(bind));
        return 0;
    }
    ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
    if (ssh_handle_key_exchange(session) != SSH_OK) {
        set_error(r, "key exchange failed", ssh_get_error(session));
        record_kex(r, session);
    } else {
        record_kex(r, session);
        serve_session(session, r, authorized, user);
        if (!r->ok && !r->error[0])
            set_error(r, "the application sent nothing under the new keys",
                      ssh_get_error(session));
    }
    ssh_disconnect(session);
    ssh_free(session);
    ssh_bind_free(bind);
    return 0;
}

static void usage(void)
{
    fprintf(stderr, "usage: libssh-probe [-kex LIST] [-port N] [-timeout Ns] [-user NAME] HOST\n"
                    "       libssh-probe -serve -hostkey FILE -authorized FILE [options]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *kex = NULL, *hostkey = NULL, *authorized = NULL, *user = "pqlitmus";
    const char *host = NULL;
    unsigned int port = 22;
    long timeout = 10;
    int serve = 0, rc;
    struct result r;

    memset(&r, 0, sizeof(r));
    for (int i = 1; i < argc; i++) {
        /* Accept "-flag value" and "--flag value", like Go's flag package. */
        const char *a = argv[i][0] == '-' && argv[i][1] == '-' ? argv[i] + 1 : argv[i];
        int has_value = i + 1 < argc;
        if (strcmp(a, "-serve") == 0)
            serve = 1;
        else if (strcmp(a, "-kex") == 0 && has_value)
            kex = argv[++i];
        else if (strcmp(a, "-port") == 0 && has_value)
            port = (unsigned int)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "-timeout") == 0 && has_value)
            timeout = strtol(argv[++i], NULL, 10); /* "30s" -> 30 */
        else if (strcmp(a, "-user") == 0 && has_value)
            user = argv[++i];
        else if (strcmp(a, "-hostkey") == 0 && has_value)
            hostkey = argv[++i];
        else if (strcmp(a, "-authorized") == 0 && has_value)
            authorized = argv[++i];
        else if (a[0] != '-' && host == NULL)
            host = argv[i];
        else
            usage();
    }
    if (timeout <= 0)
        timeout = 10;
    if (ssh_init() != SSH_OK) {
        set_error(&r, "ssh_init failed", NULL);
        print_result(&r);
        return 1;
    }
    if (serve) {
        if (host != NULL || hostkey == NULL || authorized == NULL)
            usage();
        rc = run_server(port, timeout, kex, hostkey, authorized, user, &r);
    } else {
        if (host == NULL)
            usage();
        rc = run_client(host, port, timeout, kex, user, &r);
    }
    print_result(&r);
    ssh_finalize();
    return rc;
}
