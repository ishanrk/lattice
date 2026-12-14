#ifndef LAT_TINY_INTERNAL_H
#define LAT_TINY_INTERNAL_H
#include "tiny_xof.h"

/* On Thumb keep the loop-heavy fold out of the caller, and avoid
 * nested frames above the permutation when finalizing a hash or
 * refilling a tile. Other compilers may choose different frames. */
#if (defined(__GNUC__) || defined(__clang__)) && defined(__thumb__)
#define TINY_INLINE inline __attribute__((always_inline))
#define TINY_SEPARATE __attribute__((noinline))
#else
#define TINY_INLINE inline
#define TINY_SEPARATE
#endif

#define Q UINT32_C(8380417)
enum { N = 256, RATE_A = 168, RATE_H = 136, FIXED = 400 };
typedef struct {
    uint8_t k, l, bits, seed, tau, beta, omega;
} params;
static const params p44 = {4, 4, 18, 32, 39, 78, 80};
static const params p65 = {6, 5, 20, 48, 49, 196, 55};
static const params p87 = {8, 7, 20, 64, 60, 120, 75};

static uint32_t load(const uint8_t *a)
{
    return a[0] | ((uint32_t)a[1] << 8) | ((uint32_t)a[2] << 16);
}

/* Both response widths, 18 and 20 bits, fit in three bytes at every
 * bit offset they reach. The final read stops at the last byte. */
static unsigned field(const uint8_t *a, unsigned i, unsigned bits)
{
    unsigned pos = i * bits;
    return (load(a + pos / 8) >> (pos % 8)) & ((1u << bits) - 1);
}

/* A label keeps its insertion sign even if moved by a later insertion. */
static TINY_INLINE void challenge(uint64_t *s, const uint8_t *seed, const params *p, uint8_t *c)
{
    unsigned pos = 0;
    tiny_init(s);
    tiny_absorb(s, &pos, RATE_H, seed, p->seed);
    tiny_final(s, pos, RATE_H);
    for (pos = 0; pos < 8; ++pos)
        c[pos] = tiny_byte(s, pos);
    for (unsigned i = 0; i < p->tau; ++i) {
        unsigned j, at = N - p->tau + i;
        do {
            if (pos == RATE_H) {
                tiny_perm(s);
                pos = 0;
            }
            j = tiny_byte(s, pos++);
        } while (j > at);
        for (unsigned u = 0; u < i; ++u)
            if (c[8 + u] == j)
                c[8 + u] = (uint8_t)at;
        c[8 + i] = (uint8_t)j;
    }
}

static uint32_t subtract_ct(uint32_t v, const uint8_t *t1, const uint8_t *c,
                            unsigned tau, unsigned i)
{
    int32_t sum = 0;
    for (unsigned k = 0; k < tau; ++k) {
        unsigned j = c[8 + k], bit = 10 * ((i - j) & 255);
        const uint8_t *u = t1 + bit / 8;
        int32_t x = ((u[0] | ((uint32_t)u[1] << 8)) >> (bit % 8)) & 1023u;
        unsigned minus = ((c[k / 8] >> (k % 8)) & 1u) ^ (i < j);
        sum += minus ? -x : x;
    }
    /* |sum| <= 60 * 1023, so the full signed computation fits int32_t. */
    int32_t d = ((int32_t)v - 8192 * sum) % (int32_t)Q;
    return (uint32_t)(d < 0 ? d + (int32_t)Q : d);
}

static unsigned high(uint32_t v, unsigned hint, unsigned radix)
{
    unsigned alpha = (Q - 1) / radix;
    unsigned hi = (v + alpha / 2 - 1) / alpha;
    int32_t lo = (int32_t)v - (int32_t)(hi * alpha);
    if (hi == radix) {
        hi = 0;
        --lo;
    }
    return hint ? (hi + (lo > 0 ? 1 : radix - 1)) % radix : hi;
}

static int valid_encoding(const params *p, const uint8_t *z, const uint8_t *h)
{
    unsigned limit = 1u << p->bits;
    for (unsigned i = 0; i < N * p->l; ++i) {
        unsigned x = field(z, i, p->bits);
        if (x <= p->beta || x >= limit - p->beta)
            return 0;
    }
    unsigned last = 0;
    for (unsigned r = 0; r < p->k; ++r) {
        unsigned end = h[p->omega + r];
        if (end < last || end > p->omega)
            return 0;
        for (unsigned i = last + 1; i < end; ++i)
            if (h[i - 1] >= h[i])
                return 0;
        last = end;
    }
    for (unsigned i = last; i < p->omega; ++i)
        if (h[i])
            return 0;
    return 1;
}

#endif
