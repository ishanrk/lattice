#ifndef LAT_BENCH_CASES_H
#define LAT_BENCH_CASES_H
#include <stdint.h>
#include "params.h"
enum { FIXTURES = 8, LEVEL = 10 * K + L };
struct fixture {
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sig[CRYPTO_BYTES];
    uint8_t msg[69];
};
_Static_assert(sizeof(struct fixture) == CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES + 69,
               "unexpected fixture padding");
#endif
