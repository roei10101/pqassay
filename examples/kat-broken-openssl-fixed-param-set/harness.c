/*
 * kat-harness: the pqlitmus known-answer test contract, implemented with
 * OpenSSL 3.5 (EVP API, ML-KEM-512/768/1024 and X25519).
 *
 * pqlitmus writes one JSON request per line on stdin and expects one JSON
 * response per line on stdout, matched by "id". Byte strings are hex.
 *
 *   {"id":"..","op":"mlkemN.keygen","seed":".."}          -> {"id":"..","ek":".."}
 *   {"id":"..","op":"mlkemN.encaps","ek":"..","m":".."}   -> {"id":"..","c":"..","k":".."}
 *   {"id":"..","op":"mlkemN.decaps","seed":"..","c":".."} -> {"id":"..","k":".."}
 *   {"id":"..","op":"x25519","private":"..","public":".."} -> {"id":"..","shared":".."}
 *
 * for N = 512, 768, 1024. A rejected input answers {"id":"..","error":".."}.
 *
 * BROKEN on purpose: see mlkem_alg().
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <json-c/json.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define MAX_BYTES 4096

struct buf {
    unsigned char b[MAX_BYTES];
    size_t n;
};

static int unhex(const char *s, struct buf *out)
{
    size_t len = s ? strlen(s) : 0;
    if (len % 2 || len / 2 > sizeof(out->b))
        return 0;
    for (size_t i = 0; i < len / 2; i++) {
        unsigned int v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return 0;
        out->b[i] = (unsigned char)v;
    }
    out->n = len / 2;
    return 1;
}

static void put_hex(json_object *resp, const char *key, const unsigned char *b, size_t n)
{
    char *s = malloc(2 * n + 1);
    for (size_t i = 0; i < n; i++)
        sprintf(s + 2 * i, "%02x", b[i]);
    s[2 * n] = '\0';
    json_object_object_add(resp, key, json_object_new_string(s));
    free(s);
}

static const char *field(json_object *req, const char *key)
{
    json_object *v;
    return json_object_object_get_ex(req, key, &v) ? json_object_get_string(v) : NULL;
}

/* The OpenSSL algorithm name of the parameter set: the code under test.
 *
 * BROKEN on purpose: the wrapper was written for ML-KEM-768 and later
 * given a size parameter, but the algorithm name stayed hard-coded, so
 * every size runs ML-KEM-768. Nothing fails at build time, and the hybrid
 * handshakes (all ML-KEM-768) keep working. */
static const char *mlkem_alg(int size)
{
    switch (size) {
    case 512:
    case 768:
    case 1024:
        return "ML-KEM-768";
    }
    return NULL;
}

/* Key pair from a 64-byte seed d || z (FIPS 203 ML-KEM.KeyGen_internal). */
static EVP_PKEY *keypair_from_seed(int size, const struct buf *seed)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, mlkem_alg(size), NULL);
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed->b, seed->n),
        OSSL_PARAM_END,
    };
    if (ctx == NULL || seed->n != 64 || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_params(ctx, params) <= 0 || EVP_PKEY_generate(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static const char *mlkem_keygen(int size, json_object *req, json_object *resp)
{
    struct buf seed, ek;
    EVP_PKEY *pkey;
    if (!unhex(field(req, "seed"), &seed))
        return "bad hex";
    if ((pkey = keypair_from_seed(size, &seed)) == NULL)
        return "key generation failed";
    ek.n = sizeof(ek.b);
    if (EVP_PKEY_get_raw_public_key(pkey, ek.b, &ek.n) <= 0) {
        EVP_PKEY_free(pkey);
        return "cannot export the encapsulation key";
    }
    EVP_PKEY_free(pkey);
    put_hex(resp, "ek", ek.b, ek.n);
    return NULL;
}

static const char *mlkem_encaps(int size, json_object *req, json_object *resp)
{
    struct buf ek, m, c, k;
    EVP_PKEY *pkey;
    EVP_PKEY_CTX *ctx;
    const char *err = NULL;
    if (!unhex(field(req, "ek"), &ek) || !unhex(field(req, "m"), &m))
        return "bad hex";
    /* Importing the key runs the FIPS 203 length and modulus checks. */
    pkey = EVP_PKEY_new_raw_public_key_ex(NULL, mlkem_alg(size), NULL, ek.b, ek.n);
    if (pkey == NULL)
        return "invalid encapsulation key";
    OSSL_PARAM params[] = {
        /* Fixed randomness m: deterministic encapsulation for testing. */
        OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, m.b, m.n),
        OSSL_PARAM_END,
    };
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    c.n = sizeof(c.b);
    k.n = sizeof(k.b);
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, params) <= 0
        || EVP_PKEY_encapsulate(ctx, c.b, &c.n, k.b, &k.n) <= 0)
        err = "encapsulation failed";
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    if (err)
        return err;
    put_hex(resp, "c", c.b, c.n);
    put_hex(resp, "k", k.b, k.n);
    return NULL;
}

static const char *mlkem_decaps(int size, json_object *req, json_object *resp)
{
    struct buf seed, c, k;
    EVP_PKEY *pkey;
    EVP_PKEY_CTX *ctx;
    const char *err = NULL;
    if (!unhex(field(req, "seed"), &seed) || !unhex(field(req, "c"), &c))
        return "bad hex";
    if ((pkey = keypair_from_seed(size, &seed)) == NULL)
        return "key generation failed";
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    k.n = sizeof(k.b);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0
        || EVP_PKEY_decapsulate(ctx, k.b, &k.n, c.b, c.n) <= 0)
        err = "decapsulation failed";
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    if (err)
        return err;
    put_hex(resp, "k", k.b, k.n);
    return NULL;
}

static const char *x25519(json_object *req, json_object *resp)
{
    struct buf priv, pub, shared;
    EVP_PKEY *a = NULL, *b = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    const char *err = NULL;
    if (!unhex(field(req, "private"), &priv) || !unhex(field(req, "public"), &pub))
        return "bad hex";
    a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv.b, priv.n);
    b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub.b, pub.n);
    shared.n = sizeof(shared.b);
    if (a == NULL || b == NULL)
        err = "invalid key";
    else if ((ctx = EVP_PKEY_CTX_new(a, NULL)) == NULL || EVP_PKEY_derive_init(ctx) <= 0
             || EVP_PKEY_derive_set_peer(ctx, b) <= 0
             || EVP_PKEY_derive(ctx, shared.b, &shared.n) <= 0)
        err = "derivation failed"; /* OpenSSL rejects an all-zero result */
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    if (err)
        return err;
    put_hex(resp, "shared", shared.b, shared.n);
    return NULL;
}

static void handle(json_object *req, json_object *resp)
{
    const char *op = field(req, "op"), *err;
    int size = 0;
    char what[16] = "";

    if (op == NULL)
        op = "";
    if (sscanf(op, "mlkem%d.%15s", &size, what) == 2 && mlkem_alg(size) != NULL) {
        if (strcmp(what, "keygen") == 0)
            err = mlkem_keygen(size, req, resp);
        else if (strcmp(what, "encaps") == 0)
            err = mlkem_encaps(size, req, resp);
        else if (strcmp(what, "decaps") == 0)
            err = mlkem_decaps(size, req, resp);
        else
            goto unsupported;
    } else if (strcmp(op, "x25519") == 0) {
        err = x25519(req, resp);
    } else {
        goto unsupported;
    }
    if (err)
        json_object_object_add(resp, "error", json_object_new_string(err));
    return;
unsupported:
    json_object_object_add(resp, "unsupported", json_object_new_boolean(1));
}

int main(void)
{
    static char line[1 << 16];
    while (fgets(line, sizeof(line), stdin)) {
        json_object *req = json_tokener_parse(line), *resp = json_object_new_object();
        if (req == NULL) {
            fprintf(stderr, "bad request\n");
            return 1;
        }
        json_object_object_add(resp, "id", json_object_new_string(field(req, "id") ?: ""));
        handle(req, resp);
        puts(json_object_to_json_string_ext(resp, JSON_C_TO_STRING_PLAIN));
        json_object_put(req);
        json_object_put(resp);
    }
    return 0;
}
