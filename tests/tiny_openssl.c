/* Independent deterministic ML-DSA signing oracle for the compact verifier.
 * All key material below is derived from public test data. */
#include "lattice/tiny.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned level;
    const char *algorithm;
    size_t pklen, siglen, cbytes, omega, k;
} profile;

static const profile levels[] = {
    {44, "ML-DSA-44", 1312, 2420, 32, 80, 4},
    {65, "ML-DSA-65", 1952, 3309, 48, 55, 6},
    {87, "ML-DSA-87", 2592, 4627, 64, 75, 8}
};

typedef struct {
    uint8_t pk[2592 + 1], sig[4627 + 1];
    uint8_t msg[131072], ctx[256];
    size_t mlen, clen;
} specimen;

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "Failure in %s\n", what);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static void fill(uint8_t *buf, size_t n, unsigned tag)
{
    for (size_t i = 0; i < n; ++i)
        buf[i] = (uint8_t)(tag + 131u * i + (i >> 8));
}

static EVP_PKEY *keygen(const profile *p, unsigned tag, uint8_t *pk)
{
    uint8_t seed[32];
    fill(seed, sizeof(seed), tag);
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed)),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, p->algorithm, NULL);
    EVP_PKEY *key = NULL;
    size_t n = 0;
    check(g && EVP_PKEY_keygen_init(g) > 0 &&
          EVP_PKEY_CTX_set_params(g, params) > 0 &&
          EVP_PKEY_generate(g, &key) > 0, "ML-DSA deterministic key generation");
    EVP_PKEY_CTX_free(g);
    check(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                         pk, p->pklen, &n) == 1 && n == p->pklen,
          "extracting public key");
    return key;
}

static void sign_test(const profile *p, EVP_SIGNATURE *algorithm,
                      EVP_PKEY *key, specimen *v, size_t mlen, size_t clen, int firmware)
{
    int deterministic = 1;
    v->mlen = mlen;
    v->clen = clen;
    check(mlen <= sizeof v->msg && clen <= 255, "fixture lengths");
    if (firmware) {
        static const char label[] = "lattice-demo-firmware-v1";
        static const char context[] = "lattice-firmware-v1";
        check(clen == sizeof context - 1, "firmware context");
        memcpy(v->ctx, context, clen);
        EVP_MD_CTX *xof = EVP_MD_CTX_new();
        check(xof && EVP_DigestInit_ex(xof, EVP_shake256(), NULL) &&
              EVP_DigestUpdate(xof, label, sizeof label - 1) &&
              EVP_DigestFinalXOF(xof, v->msg, mlen), "public example image");
        EVP_MD_CTX_free(xof);
    } else {
        fill(v->msg, mlen, 13u);
        fill(v->ctx, clen, 0u);
    }
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, v->ctx, clen),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *s = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t n = p->siglen;
    check(s && EVP_PKEY_sign_message_init(s, algorithm, params) == 1 &&
          EVP_PKEY_sign(s, v->sig, &n, v->msg, mlen) == 1 && n == p->siglen,
          "deterministic signing");
    EVP_PKEY_CTX_free(s);
}

static int verify_oracle(const profile *p, EVP_SIGNATURE *algorithm,
                         specimen *v)
{
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, v->ctx, v->clen),
        OSSL_PARAM_END
    };
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, p->algorithm, NULL, v->pk, p->pklen);
    check(key != NULL, "importing public key");
    EVP_PKEY_CTX *s = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    check(s && EVP_PKEY_verify_message_init(s, algorithm, params) == 1,
          "verification initialization");
    int rc = EVP_PKEY_verify(s, v->sig, p->siglen, v->msg, v->mlen);
    EVP_PKEY_CTX_free(s);
    EVP_PKEY_free(key);
    check(rc == 0 || rc == 1, "verification status");
    ERR_clear_error();
    return rc;
}

static void hex(const char *label, const uint8_t *buf, size_t n)
{
    printf("%s=", label);
    for (size_t i = 0; i < n; ++i)
        printf("%02x", (unsigned)buf[i]);
    putchar('\n');
}

static void fixture(const profile *p, EVP_SIGNATURE *alg, EVP_PKEY *key,
                    specimen *v)
{
    sign_test(p, alg, key, v, 69, 9, 0);
    check(verify_oracle(p, alg, v), "offline signature");
    printf("level=%u\n", p->level);
    hex("pk", v->pk, p->pklen);
    hex("sig", v->sig, p->siglen);
    hex("msg", v->msg, v->mlen);
    hex("ctx", v->ctx, v->clen);
}

static void compare(const profile *p, EVP_SIGNATURE *alg, specimen *v,
                    int expected, const char *label)
{
    check(verify_oracle(p, alg, v) == expected, label);
    for (unsigned mode = 0; mode < 3; ++mode) {
        size_t len = lat_tiny_workspace(mode);
        check(len != 0, "workspace size");
        void *ws = malloc(len);
        check(ws != NULL, "workspace allocation");
        /* Do not give the verifier a zero-filled scratch buffer. */
        memset(ws, 0xa5, len);
        int rc = lat_tiny_verify(p->level, v->pk, p->pklen, v->sig, p->siglen,
                                 v->mlen ? v->msg : NULL, v->mlen,
                                 v->clen ? v->ctx : NULL, v->clen, ws, len, mode);
        free(ws);
        if (rc != expected) {
            fprintf(stderr, "%s mode %u %s, msg=%zu ctx=%zu, got %d expected %d\n",
                    p->algorithm, mode, label, v->mlen, v->clen, rc, expected);
            exit(EXIT_FAILURE);
        }
    }
}

static void exercise(const profile *p, EVP_SIGNATURE *alg, specimen *v)
{
    /* The SHAKE256 representative absorbs 64 + 2 bytes before ctx and msg.
     * Lengths 69, 70, 71 and 205, 206, 207 straddle two rate boundaries. */
    static const size_t cases[][2] = {
        {0, 0}, {1, 0}, {69, 0}, {70, 0}, {71, 0}, {205, 0}, {206, 0}, {207, 0},
        {0, 255}, {68, 1}, {1, 69}, {69, 9}, {136, 137}, {65537, 255}
    };
    for (unsigned k = 0; k < 2; ++k) {
        EVP_PKEY *key = keygen(p, p->level + k, v->pk);
        for (size_t i = k; i < sizeof(cases)/sizeof(cases[0]); i += 2) {
            sign_test(p, alg, key, v, cases[i][0], cases[i][1], 0);
            compare(p, alg, v, 1, "valid signature");
        }
        EVP_PKEY_free(key);
    }
    /* Last positive case uses a long message and full-length binary context. */
    v->msg[v->mlen - 1] ^= 1;
    compare(p, alg, v, 0, "wrong message");
    v->msg[v->mlen - 1] ^= 1;
    v->ctx[0] ^= 1;
    compare(p, alg, v, 0, "wrong context");
    v->ctx[0] ^= 1;
    --v->clen;
    compare(p, alg, v, 0, "shortened context");
    ++v->clen;

    const size_t pk_offsets[] = {0, p->pklen - 1};
    const size_t sig_offsets[] = {p->cbytes - 1, p->cbytes,
                                  p->siglen - p->omega - p->k, p->siglen - 1};
    for (size_t i = 0; i < sizeof(pk_offsets)/sizeof(pk_offsets[0]); ++i) {
        uint8_t *b = v->pk + pk_offsets[i];
        *b ^= 1;
        compare(p, alg, v, 0, "changed public key");
        *b ^= 1;
    }
    for (size_t i = 0; i < sizeof(sig_offsets)/sizeof(sig_offsets[0]); ++i) {
        uint8_t *b = v->sig + sig_offsets[i];
        *b ^= 1;
        compare(p, alg, v, 0, "changed signature");
        *b ^= 1;
    }
    printf("%s matched OpenSSL in all three modes, 14 valid and 9 altered cases\n",
           p->algorithm);
}

int main(int argc, char **argv)
{
    static specimen v;
    int fixtures = argc == 2 && strcmp(argv[1], "--fixtures") == 0;
    int firmware = argc == 2 && strcmp(argv[1], "--firmware") == 0;
    if (argc != 1 && !fixtures && !firmware) {
        fprintf(stderr, "Usage: %s [--fixtures | --firmware]\n", argv[0]);
        return EXIT_FAILURE;
    }
    for (size_t i = 0; i < sizeof(levels)/sizeof(levels[0]); ++i) {
        const profile *p = &levels[i];
        EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, p->algorithm, NULL);
        check(alg != NULL, "loading ML-DSA provider");
        if (firmware && p->level == 87) {
            EVP_PKEY *key = keygen(p, p->level, v.pk);
            sign_test(p, alg, key, &v, sizeof v.msg, sizeof "lattice-firmware-v1" - 1, 1);
            compare(p, alg, &v, 1, "firmware");
            puts("level=87");
            hex("pk", v.pk, p->pklen);
            hex("sig", v.sig, p->siglen);
            hex("ctx", v.ctx, v.clen);
            EVP_PKEY_free(key);
        } else if (fixtures) {
            EVP_PKEY *key = keygen(p, p->level, v.pk);
            fixture(p, alg, key, &v);
            EVP_PKEY_free(key);
        } else if (!firmware) {
            exercise(p, alg, &v);
        }
        EVP_SIGNATURE_free(alg);
    }
    return EXIT_SUCCESS;
}
