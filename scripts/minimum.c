/*
 * Check the smallest nonadaptive suite of two-position transpose tests.
 * The search uses only layouts with at most 9 mismatches for the lower
 * bound.  The upper bound is checked on every layout, including the rest.
 *
 * Build: cc -O3 -std=c11 scripts/minimum.c -o minimum
 * See docs/minimum.md for the reduction to hitting sets.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned small3[][2] = {{1,4}, {2,4}, {4,5}};
static const unsigned small4[][2] = {
    {0,3}, {0,7}, {0,11}, {1,2}, {1,3}, {1,6}, {1,7}, {1,10},
    {1,15}, {2,5}, {2,6}, {2,12}, {2,14}, {2,15}, {3,7}, {3,11},
    {3,15}, {5,6}, {5,11}, {6,10}, {6,11}, {6,13}, {7,10}, {7,14}
};

enum { MAX_ROWS = 46000, MAX_SUITE = 24 };
static unsigned positions, fixed, swaps, target;
static uint64_t test[16][16], compact, rows[MAX_ROWS];
static unsigned groups[4][4], sizes[4];
static unsigned layouts, symmetric, nrows;
static unsigned perm[24][16], nperm, classes;
static uint32_t clauses[MAX_SUITE + 1][MAX_ROWS];
static uint64_t nodes;

static void check(int ok, const char *reason)
{
    if (!ok) {
        fprintf(stderr, "minimum: %s\n", reason);
        exit(EXIT_FAILURE);
    }
}

static unsigned weight(uint64_t v)
{
    unsigned n = 0;
    while (v) {
        v &= v - 1;
        ++n;
    }
    return n;
}

static void assign(unsigned a, unsigned b, unsigned bit)
{
    test[a][b] = test[b][a] = UINT64_C(1) << bit;
}

/* A fixed point and a swapped pair give one test. Two distinct swapped
 * pairs give two tests, according to which endpoints are paired. */
static void index_tests(unsigned k)
{
    unsigned diag[4], point[6][2];
    fixed = swaps = 0;
    positions = k == 3 ? 8 : 16;
    memset(test, 0, sizeof test);
    for (unsigned i = 0; i < positions; ++i) {
        unsigned j = (i % k) * k + i / k;
        if (i == j)
            diag[fixed++] = i;
        if (i < j) {
            point[swaps][0] = i;
            point[swaps++][1] = j;
        }
    }
    for (unsigned i = 0; i < swaps; ++i)
        for (unsigned d = 0; d < fixed; ++d)
            for (unsigned s = 0; s < 2; ++s)
                assign(diag[d], point[i][s], i * fixed + d);
    unsigned bit = fixed * swaps;
    for (unsigned i = 0; i < swaps; ++i)
        for (unsigned j = i + 1; j < swaps; ++j) {
            for (unsigned s = 0; s < 2; ++s)
                for (unsigned t = 0; t < 2; ++t)
                    assign(point[i][s], point[j][t], bit + (s ^ t));
            bit += 2;
        }
    check(bit == (k == 3 ? 12u : 54u), "unexpected orbit count");

    const unsigned (*suite)[2] = k == 3 ? small3 : small4;
    target = k == 3 ? sizeof small3 / sizeof small3[0] : sizeof small4 / sizeof small4[0];
    compact = 0;
    for (unsigned i = 0; i < target; ++i)
        compact |= test[suite[i][0]][suite[i][1]];
    check(weight(compact) == target, "compact suite has duplicate or fixed tests");
}

/* Assign each position in turn to any nonfull group or to the unique new
 * group.  Each co-grouped pair toggles its orbit bit once.  Two toggles
 * cancel exactly when both pair orientations share a group. */
static void enumerate(unsigned pos, unsigned used, uint64_t row)
{
    if (pos == positions) {
        ++layouts;
        if (!row) {
            ++symmetric;
            return;
        }
        check((row & compact) != 0, "compact suite misses an asymmetric layout");
        if (weight(row) <= 9) {
            check(nrows < MAX_ROWS, "row storage exhausted");
            rows[nrows++] = row;
        }
        return;
    }
    for (unsigned g = 0; g <= used && g < positions / 4; ++g) {
        if (sizes[g] == 4)
            continue;
        uint64_t next = row;
        for (unsigned i = 0; i < sizes[g]; ++i)
            next ^= test[pos][groups[g][i]];
        groups[g][sizes[g]++] = pos;
        enumerate(pos + 1, used + (g == used), next);
        --sizes[g];
    }
}

static int order(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Is there a hitting set of at most budget tests for every active clause?
 * A clause is the set of remaining tests that witness one layout. */
static int cover(unsigned depth, unsigned n, uint32_t available, unsigned budget)
{
    ++nodes;
    if (n == 0) return 1;
    if (budget == 0) return 0;
    uint32_t *cur = clauses[depth], *next = clauses[depth + 1];
    uint32_t packed = 0, shortest = 0;
    unsigned lower = 0, best = 33;
    for (unsigned i = 0; i < n; ++i) {
        uint32_t live = cur[i] & available;
        if (!live) return 0;
        /* Pairwise disjoint clauses need distinct tests. */
        if (!(live & packed)) {
            if (++lower > budget) return 0;
            packed |= live;
        }
        unsigned size = weight(live);
        if (size < best) {
            best = size;
            shortest = live;
        }
    }
    /* Try each possible first chosen test of the shortest clause. */
    while (shortest) {
        uint32_t bit = shortest & (0u - shortest);
        unsigned kept = 0;
        for (unsigned i = 0; i < n; ++i)
            if (!(cur[i] & bit))
                next[kept++] = cur[i];
        available &= ~bit;
        if (cover(depth + 1, kept, available, budget - 1))
            return 1;
        shortest &= ~bit;
    }
    return 0;
}

/* Each column records which fixed points are tested against one swapped
 * pair.  Store every permutation of the fixed-point labels on a column. */
static void permutations(unsigned d, unsigned used, unsigned map[4])
{
    if (d == fixed) {
        for (unsigned x = 0; x < (1u << fixed); ++x) {
            unsigned image = 0;
            for (unsigned j = 0; j < fixed; ++j)
                if ((x >> j) & 1u)
                    image |= 1u << map[j];
            perm[nperm][x] = image;
        }
        ++nperm;
        return;
    }
    for (unsigned j = 0; j < fixed; ++j)
        if (!((used >> j) & 1u)) {
            map[d] = j;
            permutations(d + 1, used | (1u << j), map);
        }
}

/* Column order is irrelevant.  A histogram, with three bits per count
 * for at most six columns, uniquely represents the multiset of columns. */
static int canonical(const unsigned col[6])
{
    uint64_t original = 0;
    for (unsigned p = 0; p < nperm; ++p) {
        uint64_t code = 0;
        for (unsigned i = 0; i < swaps; ++i)
            code += UINT64_C(1) << (3 * perm[p][col[i]]);
        if (p == 0) original = code; /* identity */
        if (code < original) return 0;
    }
    return 1;
}

static void columns(unsigned i, unsigned start, unsigned col[6], uint64_t chosen)
{
    if (i != swaps) {
        for (unsigned x = start; x < (1u << fixed); ++x) {
            col[i] = x;
            columns(i + 1, x, col, chosen | ((uint64_t)x << (i * fixed)));
        }
        return;
    }
    if (!canonical(col)) return;
    ++classes;
    unsigned cost = weight(chosen);
    if (cost >= target) return;
    unsigned n = 0;
    for (unsigned r = 0; r < nrows; ++r) {
        if (rows[r] & chosen) continue;
        uint32_t rest = (uint32_t)(rows[r] >> (fixed * swaps));
        if (!rest) return; /* No choice of the other tests can hit this row. */
        clauses[0][n++] = rest;
    }
    uint32_t available = (1u << (swaps * (swaps - 1))) - 1u;
    check(!cover(0, n, available, target - 1 - cost),
          "reduced constraints admit a smaller set");
}

static void solve(unsigned k)
{
    unsigned map[4], col[6];
    nperm = layouts = symmetric = classes = nrows = 0;
    nodes = 0;
    index_tests(k);
    enumerate(0, 0, 0);
    check(layouts == (k == 3 ? 35u : 2627625u), "layout count");
    check(symmetric == (k == 3 ? 3u : 1125u), "symmetric count");
    qsort(rows, nrows, sizeof rows[0], order);
    unsigned unique = 0;
    for (unsigned r = 0; r < nrows; ++r)
        if (!unique || rows[unique - 1] != rows[r])
            rows[unique++] = rows[r];
    nrows = unique;
    check(nrows == (k == 3 ? 7u : 14370u), "reduced constraint count");
    permutations(0, 0, map);
    columns(0, 0, col, 0);
    check(classes == (k == 3 ? 13u : 3250u), "canonical class count");
    printf("k=%u layouts=%u reduced_constraints=%u classes=%u "
           "nodes=%" PRIu64 " minimum=%u\n",
           k, layouts, nrows, classes, nodes, target);
}

int main(void)
{
    solve(3);
    solve(4);
    return EXIT_SUCCESS;
}
