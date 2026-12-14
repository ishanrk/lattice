/* Test-only fixture generator, never linked into a measured verifier.
 * Every seed is public. Never use this randombytes function for real keys. */
#include <stdio.h>
#include <stdlib.h>
#include "sign.h"
#include "fips202.h"
#include "randombytes.h"
#include "cases.h"

static uint8_t domain[] = "lattice-verify-v1\0\0\0";
static const size_t base = sizeof(domain) - 4;

/* The pinned implementation requests one key seed and one signing randomizer. */
void randombytes(uint8_t *out, size_t n)
{
    if (n != 32 || ++domain[base + 2] > 2) abort();
    shake256(out, n, domain, sizeof(domain) - 1);
}

int main(void)
{
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    struct fixture f;
    const uint8_t empty[] = {0};
    domain[base] = LEVEL;
    for (unsigned i = 0; i < FIXTURES; ++i) {
        size_t n = 0;
        domain[base + 1] = (uint8_t)i;
        domain[base + 2] = 0;
        shake256(f.msg, sizeof(f.msg), domain, sizeof(domain) - 1);
        if (crypto_sign_keypair(f.pk, sk) ||
            crypto_sign_signature(f.sig, &n, f.msg, sizeof(f.msg), empty, 0, sk) ||
            n != sizeof(f.sig) || domain[base + 2] != 2 ||
            crypto_sign_verify(f.sig, n, f.msg, sizeof(f.msg), empty, 0, f.pk) ||
            fwrite(&f, sizeof(f), 1, stdout) != 1) return EXIT_FAILURE;
    }
    return fflush(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
