#include "tiny_xof.h"

_Static_assert(25 * sizeof(uint64_t) == 200, "Keccak state must occupy 200 bytes");

/* None of the 24 nonzero rho offsets is 32. Split the rotation into
 * 32-bit operations so small cores need no variable 64-bit shifts. */
static uint64_t rho(uint64_t v, unsigned n)
{
    uint32_t lo = (uint32_t)v, hi = (uint32_t)(v >> 32);
    if (n > 32) {
        const uint32_t tmp = lo;
        lo = hi;
        hi = tmp;
        n -= 32;
    }
    const uint32_t top = (hi << n) | (lo >> (32 - n));
    const uint32_t bottom = (lo << n) | (hi >> (32 - n));
    return ((uint64_t)top << 32) | bottom;
}

static uint64_t column(const uint64_t *p)
{
    return p[0] ^ p[5] ^ p[10] ^ p[15] ^ p[20];
}

void tiny_perm(uint64_t *s)
{
    static const uint8_t dest[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };
    static const uint8_t shift[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    /* Iota bits 31 and 63 occupy spare positions 2 and 4 in this table. */
    static const uint16_t rc[24] = {
        0x0001, 0x8082, 0x809a, 0x8014, 0x808b, 0x0005,
        0x8095, 0x8019, 0x008a, 0x0088, 0x800d, 0x000e,
        0x808f, 0x009b, 0x8099, 0x8013, 0x8012, 0x0090,
        0x800a, 0x001e, 0x8095, 0x8090, 0x0005, 0x801c
    };

    uint64_t *a = s;
    for (unsigned round = 0; round < 24; ++round) {
        /* Theta retains the old parity of column zero across the wrap. */
        const uint64_t first = column(a);
        uint64_t prev = column(a + 4), here = first;
        for (unsigned x = 0; x < 5; ++x) {
            const uint64_t next = x == 4 ? first : column(a + x + 1);
            const uint64_t d = prev ^ ((next << 1) | (next >> 63));
            for (unsigned j = x; j < 25; j += 5)
                a[j] ^= d;
            prev = here;
            here = next;
        }

        /* Rho and pi follow the single cycle of the 24 non-origin lanes. */
        uint64_t carry = a[1];
        for (unsigned i = 0; i < 24; ++i) {
            unsigned j = dest[i];
            uint64_t old = a[j];
            a[j] = rho(carry, shift[i]);
            carry = old;
        }

        for (unsigned j = 0; j < 25; j += 5) {
            uint64_t *row = a + j;
            const uint64_t u = row[0], v = row[1];
            row[0] ^= ~v & row[2];
            row[1] ^= ~row[2] & row[3];
            row[2] ^= ~row[3] & row[4];
            row[3] ^= ~row[4] & u;
            row[4] ^= ~u & v;
        }
        const uint64_t c = rc[round];
        a[0] ^= (c & 0x808b) | ((c & 4) << 29) | ((c & 16) << 59);
    }
}

static void inject(uint64_t *s, unsigned i, uint8_t byte)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    ((unsigned char *)s)[i] ^= byte;
#else
    const uint32_t word = (uint32_t)byte << (8 * (i & 3));
    s[i / 8] ^= (i & 4) ? (uint64_t)word << 32 : word;
#endif
}

void tiny_init(uint64_t *s)
{
    for (unsigned i = 0; i < 25; ++i)
        s[i] = 0;
}

void tiny_absorb(uint64_t *s, unsigned *pos, unsigned rate,
                 const uint8_t *in, size_t len)
{
    unsigned i = *pos;
    while (len) {
        inject(s, i++, *in++);
        if (i == rate) {
            tiny_perm(s);
            i = 0;
        }
        --len;
    }
    *pos = i;
}

void tiny_final(uint64_t *s, unsigned pos, unsigned rate)
{
    inject(s, pos, 0x1f);
    inject(s, rate - 1, 0x80);
    tiny_perm(s);
}
