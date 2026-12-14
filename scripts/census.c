/*
 * Exhaustive check of four-lane partitions under square-matrix transpose.
 * C11.  No hashing, randomness or cryptographic code is involved.
 *
 * A bit represents a pair of depth-four positions, with depth three
 * everywhere else.  The bit is set when the extra group costs (one or
 * two) differ before and after transposition.  Position zero is included.
 * See docs/minimum.md for the optimality of the smaller test sets.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

struct pair {
    unsigned a, b, ta, tb;
};

struct census {
    unsigned k, n, npairs, rank, min_weight;
    struct pair pair[54];
    unsigned transpose[16];
    unsigned owner[16], group[4], image[4];
    uint64_t basis[54], histogram[55];
    uint64_t layouts, symmetric;
};

static void require(int ok, const char *message)
{
    if (!ok) {
        fprintf(stderr, "census failed: %s\n", message);
        exit(EXIT_FAILURE);
    }
}

/* Compare the sorted pair (a,b) with the sorted transposed pair.
 * Strict comparison discards the fixed pairs and keeps one per orbit. */
static void representatives(struct census *c)
{
    for (unsigned i = 0; i < c->n; ++i)
        c->transpose[i] = (i % c->k) * c->k + i / c->k;

    for (unsigned a = 0; a < c->n; ++a) {
        for (unsigned b = a + 1; b < c->n; ++b) {
            unsigned x = c->transpose[a], y = c->transpose[b];
            unsigned lo = x < y ? x : y, hi = x < y ? y : x;
            if (a < lo || (a == lo && b < hi)) {
                require(c->npairs < 54, "too many representatives");
                c->pair[c->npairs++] = (struct pair){a, b, lo, hi};
            }
        }
    }
}

/* Independent criterion: the image of each whole group is a whole
 * group.  Since transpose is bijective, no extra bijection test is needed. */
static int preserves_groups(const struct census *c)
{
    for (unsigned g = 0; g < c->n / 4; ++g) {
        unsigned h;
        for (h = 0; h < c->n / 4; ++h)
            if (c->image[g] == c->group[h])
                break;
        if (h == c->n / 4)
            return 0;
    }
    return 1;
}

static void insert_row(struct census *c, uint64_t row)
{
    for (unsigned j = 0; j < c->npairs && row; ++j) {
        if ((row >> j) & 1u) {
            if (c->basis[j]) {
                row ^= c->basis[j];
            } else {
                c->basis[j] = row;
                ++c->rank;
                return;
            }
        }
    }
}

static void visit(struct census *c)
{
    uint64_t mismatch = 0;
    unsigned weight = 0;
    for (unsigned j = 0; j < c->npairs; ++j) {
        struct pair p = c->pair[j];
        unsigned hit = (c->owner[p.a] == c->owner[p.b]) !=
                       (c->owner[p.ta] == c->owner[p.tb]);
        mismatch |= (uint64_t)hit << j;
        weight += hit;
    }
    int symmetric = preserves_groups(c);
    require((mismatch == 0) == symmetric, "pair tests disagree with transpose");
    /* Compact masks use the lexicographic order above, low bit first. */
    uint64_t compact = c->k == 3 ? UINT64_C(0x910) : UINT64_C(0x53ac9343426f4);
    require(((mismatch & compact) == 0) == symmetric, "compact suite failed");
    ++c->layouts;
    c->symmetric += symmetric;
    ++c->histogram[weight];
    if (weight && weight < c->min_weight)
        c->min_weight = weight;
    if (c->rank < c->npairs)
        insert_row(c, mismatch);
}

/* Force the smallest remaining position into the next group.  The other
 * three positions are increasing.  Each unlabeled partition appears once. */
static void enumerate(struct census *c, unsigned remaining, unsigned depth)
{
    if (!remaining) {
        visit(c);
        return;
    }
    unsigned a = 0;
    while (!(remaining & (1u << a)))
        ++a;
    for (unsigned b = a + 1; b < c->n; ++b) {
        if (!(remaining & (1u << b))) continue;
        for (unsigned d = b + 1; d < c->n; ++d) {
            if (!(remaining & (1u << d))) continue;
            for (unsigned e = d + 1; e < c->n; ++e) {
                if (!(remaining & (1u << e))) continue;
                unsigned group = (1u << a) | (1u << b) | (1u << d) | (1u << e);
                c->group[depth] = group;
                c->image[depth] = (1u << c->transpose[a]) | (1u << c->transpose[b]) |
                                  (1u << c->transpose[d]) | (1u << c->transpose[e]);
                c->owner[a] = c->owner[b] = c->owner[d] = c->owner[e] = depth;
                enumerate(c, remaining ^ group, depth + 1);
            }
        }
    }
}

static void run(unsigned k)
{
    struct census c = {0};
    c.k = k;
    c.n = k == 3 ? 8 : 16;   /* the scalar position 8 transposes to itself */
    c.min_weight = 55;
    representatives(&c);
    require(c.npairs == (k == 3 ? 12u : 54u), "representative count");
    enumerate(&c, (1u << c.n) - 1, 0);
    require(c.layouts == (k == 3 ? 35u : 2627625u), "partition count");
    require(c.symmetric == (k == 3 ? 3u : 1125u), "symmetric count");
    require(c.rank == (k == 3 ? 3u : 48u), "mismatch span rank");
    require(c.min_weight == 6, "minimum nonzero witness count");
    printf("k=%u tests=%u layouts=%" PRIu64 " symmetric=%" PRIu64
           " asymmetric=%" PRIu64 " rank_GF2=%u min_witnesses=%u\n",
           k, c.npairs, c.layouts, c.symmetric, c.layouts - c.symmetric,
           c.rank, c.min_weight);
    printf("witness_count:layout_count");
    for (unsigned i = 0; i <= c.npairs; ++i)
        if (c.histogram[i])
            printf(" %u:%" PRIu64, i, c.histogram[i]);
    putchar('\n');
}

int main(void)
{
    run(3);
    run(4);
    return EXIT_SUCCESS;
}
