/* Compile with a temporary copy of the production round that treats each
 * lane as a node in an expression graph. Indices 1..25 are the inputs,
 * 26 is the iota word. A struct prevents accidental arithmetic on indices. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    unsigned id;
} lat_lane;

static unsigned next = 27;

static lat_lane combine(char op, lat_lane a, lat_lane b)
{
    if (!a.id || a.id >= next || !b.id || b.id >= next)
        abort();
    printf("%u %c %u %u\n", next, op, a.id, b.id);
    return (lat_lane){ next++ };
}

static lat_lane rotate(lat_lane a, unsigned n)
{
    if (!a.id || a.id >= next || !n || n >= 64)
        abort();
    printf("%u R %u %u\n", next, a.id, n);
    return (lat_lane){ next++ };
}

#define LAT_K_TARGET
#define K_XOR(a, b) combine('X', (a), (b))
#define K_ANDNOT(a, b) combine('N', (a), (b))
#define K_ROL(a, n) rotate((a), (n))
#define K_CONST(c) (c)
#include "round_symbolic.h"

int main(void)
{
    lat_lane src[25], dst[25] = {{0}};
    for (unsigned i = 0; i < 25; ++i)
        src[i].id = i + 1;
    lat_keccak_round(dst, src, (lat_lane){26});
    for (unsigned i = 0; i < 25; ++i)
        printf("%u O %u 0\n", i, dst[i].id);
    return 0;
}
