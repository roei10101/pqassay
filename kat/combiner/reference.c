/*
 * combiner-reference: computes the expected values of the hybrid combiner
 * known-answer tests with OpenSSL 3.5, so pqassay never derives them itself.
 * Used only by tools/gen_combiner_vectors.py when the vectors are
 * regenerated; pqassay runs never build or run it.
 *
 * One request per line on stdin, one answer per line on stdout. Byte
 * strings are lowercase hex; a refused input answers "ERR".
 *
 *   mlkem768-keygen SEED            -> EK DK      (FIPS 203 key from a 64-byte seed)
 *   mlkem768-encaps EK M            -> C K        (encapsulation with fixed randomness M)
 *   x25519-public PRIVATE           -> PUBLIC
 *   x25519-derive PRIVATE PUBLIC    -> SHARED     (refuses an all-zero result)
 *   x25519mlkem768-decaps DK XPRIV SHARE -> K     (OpenSSL's X25519MLKEM768 KEM, the
 *                                                  combiner its TLS 1.3 stack uses)
 *   sha256 DATA                     -> DIGEST
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define MAX_BYTES 8192

static int unhex(const char *s, unsigned char *out, size_t *len)
{
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > MAX_BYTES)
        return 0;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int b;
        if (sscanf(s + 2 * i, "%2x", &b) != 1)
            return 0;
        out[i] = (unsigned char)b;
    }
    *len = n / 2;
    return 1;
}

static void puthex(const unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static EVP_PKEY *from_octets(const char *alg, const char *name,
                             const unsigned char *b, size_t n, int selection)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(name, (void *)b, n), OSSL_PARAM_END
    };
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int get_octets(EVP_PKEY *pkey, const char *name, unsigned char *out, size_t *len)
{
    return EVP_PKEY_get_octet_string_param(pkey, name, out, MAX_BYTES, len) == 1;
}

static int mlkem_keygen(const unsigned char *seed, size_t n)
{
    unsigned char ek[MAX_BYTES], dk[MAX_BYTES];
    size_t eklen, dklen;
    EVP_PKEY *k = from_octets("ML-KEM-768", OSSL_PKEY_PARAM_ML_KEM_SEED, seed, n, EVP_PKEY_KEYPAIR);
    int ok = k != NULL && get_octets(k, OSSL_PKEY_PARAM_PUB_KEY, ek, &eklen)
             && get_octets(k, OSSL_PKEY_PARAM_PRIV_KEY, dk, &dklen);
    if (ok) {
        puthex(ek, eklen);
        putchar(' ');
        puthex(dk, dklen);
    }
    EVP_PKEY_free(k);
    return ok;
}

static int mlkem_encaps(const unsigned char *ek, size_t eklen, unsigned char *m, size_t mlen)
{
    unsigned char c[MAX_BYTES], k[64];
    size_t clen = sizeof(c), klen = sizeof(k);
    EVP_PKEY *pub = from_octets("ML-KEM-768", OSSL_PKEY_PARAM_PUB_KEY, ek, eklen, EVP_PKEY_PUBLIC_KEY);
    EVP_PKEY_CTX *ctx = pub ? EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL) : NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m, mlen), OSSL_PARAM_END
    };
    int ok = ctx != NULL && EVP_PKEY_encapsulate_init(ctx, params) > 0
             && EVP_PKEY_encapsulate(ctx, c, &clen, k, &klen) > 0;
    if (ok) {
        puthex(c, clen);
        putchar(' ');
        puthex(k, klen);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pub);
    return ok;
}

static int x25519_public(const unsigned char *priv, size_t n)
{
    unsigned char pub[32];
    size_t publen = sizeof(pub);
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, n);
    int ok = k != NULL && EVP_PKEY_get_raw_public_key(k, pub, &publen) == 1;
    if (ok)
        puthex(pub, publen);
    EVP_PKEY_free(k);
    return ok;
}

static int x25519_derive(const unsigned char *priv, size_t n, const unsigned char *pub, size_t m)
{
    unsigned char out[32];
    size_t outlen = sizeof(out);
    EVP_PKEY *a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, n);
    EVP_PKEY *b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, m);
    EVP_PKEY_CTX *ctx = a ? EVP_PKEY_CTX_new_from_pkey(NULL, a, NULL) : NULL;
    int ok = ctx != NULL && b != NULL && EVP_PKEY_derive_init(ctx) > 0
             && EVP_PKEY_derive_set_peer(ctx, b) > 0
             && EVP_PKEY_derive(ctx, out, &outlen) > 0;
    if (ok)
        puthex(out, outlen);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    return ok;
}

static int hybrid_decaps(const unsigned char *dk, size_t dklen, const unsigned char *xpriv,
                         size_t xlen, const unsigned char *share, size_t sharelen)
{
    unsigned char prv[MAX_BYTES], k[128];
    size_t klen = sizeof(k);
    EVP_PKEY *key;
    EVP_PKEY_CTX *ctx;
    int ok;

    if (dklen + xlen > sizeof(prv))
        return 0;
    /* X25519MLKEM768 private key: the ML-KEM-768 key, then the X25519 key. */
    memcpy(prv, dk, dklen);
    memcpy(prv + dklen, xpriv, xlen);
    key = from_octets("X25519MLKEM768", OSSL_PKEY_PARAM_PRIV_KEY, prv, dklen + xlen, EVP_PKEY_KEYPAIR);
    ctx = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    ok = ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
         && EVP_PKEY_decapsulate(ctx, k, &klen, share, sharelen) > 0;
    if (ok)
        puthex(k, klen);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

static int sha256(const unsigned char *b, size_t n)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen;
    int ok = EVP_Digest(b, n, md, &mdlen, EVP_sha256(), NULL) == 1;
    if (ok)
        puthex(md, mdlen);
    return ok;
}

int main(void)
{
    static char line[6 * MAX_BYTES];
    static unsigned char a[MAX_BYTES], b[MAX_BYTES], c[MAX_BYTES];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *op = strtok(line, " \n"), *s1 = strtok(NULL, " \n");
        char *s2 = strtok(NULL, " \n"), *s3 = strtok(NULL, " \n");
        size_t na = 0, nb = 0, nc = 0;
        int ok = 0;

        if (op == NULL)
            continue;
        if ((s1 && !unhex(s1, a, &na)) || (s2 && !unhex(s2, b, &nb)) || (s3 && !unhex(s3, c, &nc))) {
            fprintf(stderr, "bad hex in request %s\n", op);
            return 1;
        }
        if (strcmp(op, "mlkem768-keygen") == 0 && s1)
            ok = mlkem_keygen(a, na);
        else if (strcmp(op, "mlkem768-encaps") == 0 && s2)
            ok = mlkem_encaps(a, na, b, nb);
        else if (strcmp(op, "x25519-public") == 0 && s1)
            ok = x25519_public(a, na);
        else if (strcmp(op, "x25519-derive") == 0 && s2)
            ok = x25519_derive(a, na, b, nb);
        else if (strcmp(op, "x25519mlkem768-decaps") == 0 && s3)
            ok = hybrid_decaps(a, na, b, nb, c, nc);
        else if (strcmp(op, "sha256") == 0 && s1)
            ok = sha256(a, na);
        else {
            fprintf(stderr, "unknown request %s\n", op);
            return 1;
        }
        if (!ok)
            fputs("ERR", stdout);
        putchar('\n');
        fflush(stdout);
    }
    return 0;
}
