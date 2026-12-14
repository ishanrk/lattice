/* Test the exact internal C transforms. Supply synthetic public matrix
 * streams in place of Keccak so every spectral coordinate is reachable. */
#include "../src/tiny.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "Failure at line %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

static unsigned selected, block, accepted;

static void put_byte(uint64_t *s, unsigned i, unsigned x)
{
    s[i / 8] |= (uint64_t)(x & 255u) << (8 * (i % 8));
}

void tiny_init(uint64_t *s)
{
    (void)s;
    accepted = block = 0;
}

void tiny_absorb(uint64_t *s, unsigned *pos, unsigned rate, const uint8_t *in, size_t len)
{
    (void)s;
    CHECK(rate == 168 && in && ((*pos == 0 && len == 32) || (*pos == 32 && len == 2)));
    *pos += (unsigned)len;
}

/* Two all-rejected blocks followed by a rejected draw after each run of
 * 13 acceptances. Bit 23 alternates and must have no effect. */
void tiny_perm(uint64_t *s)
{
    memset(s, 0, 200);
    for (unsigned i = 0; i < 56; ++i) {
        unsigned draw = 56 * block + i;
        uint32_t x = Q;
        if (block >= 2 && draw % 14 != 13)
            x = accepted++ == selected;
        x |= (draw & 1) << 23;
        put_byte(s, 3 * i, x);
        put_byte(s, 3 * i + 1, x >> 8);
        put_byte(s, 3 * i + 2, x >> 16);
    }
    ++block;
}

void tiny_final(uint64_t *s, unsigned pos, unsigned rate)
{
    CHECK(pos == 34 && rate == 168);
    tiny_perm(s);
}

/* Scalar integer division is deliberately independent of Montgomery code. */
static uint32_t product(uint32_t x, uint32_t y)
{
    return (uint32_t)(((uint64_t)x * y) % Q);
}

static uint32_t power(uint32_t x, unsigned n)
{
    uint32_t r = 1;
    for (; n; n >>= 1, x = product(x, x))
        if (n & 1)
            r = product(r, x);
    return r;
}

static uint32_t root(unsigned i)
{
    unsigned n = 0;
    for (unsigned j = 0; j < 8; ++j, i >>= 1)
        n = 2*n + (i & 1);
    return power(1753, 2*n + 1);
}

static void unit(uint8_t *z, unsigned bits, unsigned index)
{
    memset(z, 0, 32 * bits);
    for (unsigned i = 0; i < N; ++i) {
        unsigned x = (1u << (bits - 1)) - (i == index);
        for (unsigned b = 0; b < bits; ++b)
            if ((x >> b) & 1)
                z[(bits*i + b) / 8] |= 1u << ((bits*i + b) % 8);
    }
}

static void forward_basis(void)
{
    uint8_t z[640], t[768];
    for (unsigned bits = 18; bits <= 20; bits += 2)
        for (unsigned i = 0; i < N; ++i) {
            unit(z, bits, i);
            for (unsigned mode = 0; mode < 3; ++mode) {
                unsigned m = plans[mode].tile;
                for (unsigned base = 0; base < N; base += m) {
                    fold(t, z, bits, m, base / m);
                    transform(t, m, base, 0);
                    for (unsigned j = 0; j < m; ++j)
                        CHECK(load(t + 3*j) == power(root(base + j), i));
                }
            }
        }
    puts("PASS all monomials, response widths and transform tiles");
}

/* For z = X^i and A-hat = e_j the coefficient at r equals
 * root(j)^(i-r) / 256. Compare all outputs, including zero crossings. */
static void bilinear(unsigned exhaustive)
{
    uint64_t s[25];
    uint8_t z[640], pk[32] = {0}, acc[1536];
    unsigned pairs = 0;
    for (unsigned i = 0; i < (exhaustive ? N : 1u); ++i) {
        params one = (i & 1) ? p44 : p87;
        one.l = 1;
        unit(z, one.bits, i);
        for (selected = 0; selected < N; ++selected) {
            uint32_t x = root(selected), inv = power(x, Q-2);
            uint32_t scale = product(power(N, Q-2), power(x, i));
            for (unsigned mode = 0; mode < 3; ++mode) {
                const plan *sched = &plans[mode];
                uint32_t want = scale;
                for (unsigned off = 0; off < N; off += sched->window) {
                    matvec(s, &one, sched, pk, z, 0, off, acc);
                    CHECK(block == 7);
                    for (unsigned j = 0; j < sched->window; ++j) {
                        CHECK(load(acc + 3*j) == want);
                        want = product(want, inv);
                    }
                }
            }
            ++pairs;
        }
    }
    printf("PASS %u basis pairs, %u final coefficients in three schedules\n",
           pairs, pairs * N * 3);
}

static void hints(void)
{
    for (unsigned r = 16; r <= 44; r += 28) {
        int32_t alpha = (int32_t)(Q - 1) / (int32_t)r;
        for (int32_t a = 0; a < (int32_t)Q; ++a) {
            int32_t low = a % alpha;
            if (low > alpha / 2)
                low -= alpha;
            unsigned top = (unsigned)((a - low) / alpha);
            if (a - low == (int32_t)Q - 1) {
                top = 0;
                --low;
            }
            unsigned up = (top + 1) % r;
            unsigned down = top ? top - 1 : r - 1;
            CHECK(high((uint32_t)a, 0, r) == top);
            CHECK(high((uint32_t)a, 1, r) == (low > 0 ? up : down));
        }
    }
    puts("PASS both hints and both rounding moduli on all 8,380,417 residues");
}

int main(int argc, char **argv)
{
    CHECK(argc == 1 || (argc == 2 && !strcmp(argv[1], "--full")));
    CHECK(lat_tiny_workspace(LAT_TINY_COMPACT) == LAT_TINY_COMPACT_BYTES);
    CHECK(lat_tiny_workspace(LAT_TINY_MINIMAL) == LAT_TINY_MINIMAL_BYTES);
    CHECK(lat_tiny_workspace(LAT_TINY_FAST) == LAT_TINY_FAST_BYTES);
    CHECK(lat_tiny_workspace(3) == 0 && lat_tiny_check(NULL, NULL, 0) == -1);
    forward_basis();
    hints();
    bilinear(argc == 2);
    return 0;
}
