/* Evaluate the ordinary scalar round at every point of weight at most two.
 * The expected coefficients are produced by the coordinate specification.
 * At most one row of second-order coefficients is needed in memory. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "round.h"

enum { BITS = 1600, VARS = BITS + 64 };
static uint64_t linear[VARS][25], quadratic[VARS][25];
static uint64_t input[26];
static unsigned long evaluations;

static unsigned read16(FILE *f)
{
    const int hi = fgetc(f);
    const int lo = fgetc(f);
    if (hi == EOF || lo == EOF)
        exit(EXIT_FAILURE);
    return ((unsigned)hi << 8) | (unsigned)lo;
}

/* Each table contains a count followed by (variable, output bit) pairs.
 * All fields are unsigned 16-bit integers, high byte first. */
static void read_table(FILE *f, uint64_t table[VARS][25], unsigned first)
{
    memset(table, 0, VARS * sizeof table[0]);
    unsigned count = read16(f);
    for (unsigned i = 0; i < count; ++i) {
        const unsigned var = read16(f);
        const unsigned bit = read16(f);
        if (var < first || var >= VARS || bit >= BITS)
            exit(EXIT_FAILURE);
        const uint64_t mask = UINT64_C(1) << (bit % 64);
        if (table[var][bit / 64] & mask)
            exit(EXIT_FAILURE);
        table[var][bit / 64] |= mask;
    }
}

static void toggle(unsigned i)
{
    input[i / 64] ^= UINT64_C(1) << (i % 64);
}

/* An index equal to VARS means the corresponding input is absent. */
static void check(unsigned a, unsigned b)
{
    uint64_t got[25];
    lat_keccak_round(got, input, input[25]);
    for (unsigned k = 0; k < 25; ++k) {
        uint64_t want = a == VARS ? 0 : linear[a][k];
        if (b < VARS)
            want ^= linear[b][k] ^ quadratic[b][k];
        if (got[k] != want) {
            fprintf(stderr, "C round mismatch at inputs %u,%u, output lane %u\n",
                    a, b, k);
            exit(EXIT_FAILURE);
        }
    }
    ++evaluations;
}

int main(int argc, char **argv)
{
    (void)lat_keccak_f1600;
    if (argc != 2)
        return EXIT_FAILURE;
    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return EXIT_FAILURE;
    read_table(f, linear, 0);
    check(VARS, VARS);
    for (unsigned i = 0; i < VARS; ++i) {
        toggle(i);
        check(i, VARS);
        read_table(f, quadratic, i + 1);
        for (unsigned j = i + 1; j < VARS; ++j) {
            toggle(j);
            check(i, j);
            toggle(j);
        }
        toggle(i);
    }
    if (fgetc(f) != EOF || ferror(f) || fclose(f))
        return EXIT_FAILURE;
    printf("%lu\n", evaluations);
    return 0;
}
