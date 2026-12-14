/* Evaluate the ordinary C round at every point of weight at most two.
 * The expected coefficients are produced by the coordinate specification.
 * At most one row of second-order coefficients is needed in memory. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(CHECK_AVX2) && (defined(LAT_SHAKE4_FORCE_PORTABLE) || \
    !(defined(__x86_64__) || defined(__i386__)) || \
    !(defined(__GNUC__) || defined(__clang__)))
int main(void) { puts("SKIP"); return 0; }
#else

#ifdef CHECK_AVX2
#define LAT_KECCAK_X4
#define TARGET __attribute__((target("avx2")))
enum { WIDTH = 4 };
#else
#define TARGET
enum { WIDTH = 1 };
#endif
#include "round.h"

enum { BITS = 1600, VARS = BITS + 64 };
/* The last row is all zeros and denotes an absent input. */
static uint64_t linear[VARS + 1][25], quadratic[VARS + 1][25];
static uint64_t input[25][WIDTH], rc;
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

/* Every state bit has WIDTH independent copies. Iota uses one shared word. */
static unsigned copies(unsigned i)
{
    return i < BITS ? WIDTH : 1;
}

static void toggle(unsigned i, unsigned stream)
{
    const uint64_t mask = UINT64_C(1) << (i % 64);
    if (i < BITS)
        input[i / 64][stream] ^= mask;
    else
        rc ^= mask;
}

static TARGET void check(unsigned a, unsigned s, unsigned b, unsigned t)
{
    lat_lane src[25], dst[25];
    uint64_t got[25][WIDTH];
    _Static_assert(sizeof got == sizeof dst, "unexpected Keccak lane size");
    memcpy(src, input, sizeof src);
    lat_keccak_round(dst, src, rc);
    memcpy(got, dst, sizeof got);

    for (unsigned r = 0; r < WIDTH; ++r) {
        /* Project the assignment onto stream r. Cross-stream products
         * vanish because at most one state variable survives projection. */
        const unsigned u = a >= BITS || r == s ? a : VARS;
        const unsigned v = b >= BITS || r == t ? b : VARS;
        const unsigned pair = u == VARS ? VARS : v;
        for (unsigned k = 0; k < 25; ++k) {
            uint64_t want = linear[u][k] ^ linear[v][k] ^ quadratic[pair][k];
            if (got[k][r] != want) {
                fprintf(stderr, "mismatch at (%u,%u) (%u,%u), stream %u lane %u\n",
                        a, s, b, t, r, k);
                exit(EXIT_FAILURE);
            }
        }
    }
    ++evaluations;
}

int main(int argc, char **argv)
{
    (void)lat_keccak_f1600;
#ifdef CHECK_AVX2
    if (!__builtin_cpu_supports("avx2")) {
        puts("SKIP");
        return 0;
    }
#endif
    if (argc != 2)
        return EXIT_FAILURE;
    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return EXIT_FAILURE;
    read_table(f, linear, 0);
    check(VARS, 0, VARS, 0);
    /* Lexicographic order on (bit, stream) includes equal bit indices in
     * distinct streams as well as every pair at different bit indices. */
    for (unsigned i = 0; i < VARS; ++i) {
        read_table(f, quadratic, i + 1);
        for (unsigned s = 0; s < copies(i); ++s) {
            toggle(i, s);
            check(i, s, VARS, 0);
            for (unsigned j = i; j < VARS; ++j) {
                for (unsigned t = i == j ? s + 1 : 0; t < copies(j); ++t) {
                    toggle(j, t);
                    check(i, s, j, t);
                    toggle(j, t);
                }
            }
            toggle(i, s);
        }
    }
    if (fgetc(f) != EOF || ferror(f) || fclose(f))
        return EXIT_FAILURE;
    printf("%lu\n", evaluations);
    return 0;
}
#endif
