/* Public input ML-DSA verification with a choice of three memory budgets. */
#include "lattice/tiny.h"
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

typedef struct {
    uint16_t tile, window;
} plan;
/* The projection below emits two adjacent tiles per short window.
 * Both the 64-byte mu and the 68-byte labeled challenge fit into
 * recycled workspace. Each window encodes a whole number of bytes. */
static const plan plans[] = {{64, 256}, {32, 64}, {256, 256}};
static const uint32_t zeta[N] = {
#include "tiny_roots.inc"
};

size_t lat_tiny_workspace(unsigned mode)
{
    if (mode >= sizeof plans / sizeof plans[0])
        return 0;
    return (FIXED + 3u * (plans[mode].tile + plans[mode].window) + 7u) & ~7u;
}

/* All modular operands are canonical. The unsigned Montgomery numerator
 * is divisible by R=2^32 and at most (q-1)^2 + (R-1)q < 2qR. */
static uint32_t reduce(uint32_t x)
{
    return x >= Q ? x - Q : x;
}

static uint32_t mul(uint32_t x, uint32_t y)
{
    const uint64_t u = (uint64_t)x * y;
    const uint32_t t = (uint32_t)u * UINT32_C(4236238847);
    return reduce((uint32_t)((u + (uint64_t)t * Q) >> 32));
}

static uint32_t load(const uint8_t *a)
{
    return a[0] | ((uint32_t)a[1] << 8) | ((uint32_t)a[2] << 16);
}

static void store(uint8_t *a, uint32_t x)
{
    a[0] = (uint8_t)x;
    a[1] = (uint8_t)(x >> 8);
    a[2] = (uint8_t)(x >> 16);
}

/* Both response widths, 18 and 20 bits, fit in three bytes at every
 * bit offset they reach. The final read stops at the last byte. */
static unsigned field(const uint8_t *a, unsigned i, unsigned bits)
{
    unsigned pos = i * bits;
    return (load(a + pos / 8) >> (pos % 8)) & ((1u << bits) - 1);
}

/* All roots in tile g have the same m-th power. Return that power in
 * Montgomery representation. Only used for m < 256. */
static uint32_t factor(unsigned m, unsigned g)
{
    uint32_t r = zeta[N / (2 * m) + g / 2];
    return (g & 1) ? Q - r : r;
}

static TINY_SEPARATE void fold(uint8_t *t, const uint8_t *z, unsigned bits, unsigned m, unsigned g)
{
    uint32_t r = m == N ? 0 : factor(m, g);
    uint32_t gamma = 1u << (bits - 1);
    for (unsigned i = 0; i < m; ++i) {
        unsigned j = i + N - m;
        uint32_t x = reduce(Q + gamma - field(z, j, bits));
        while (j >= m) {
            j -= m;
            uint32_t y = reduce(Q + gamma - field(z, j, bits));
            x = reduce(y + mul(x, r));
        }
        store(t + 3 * i, x);
    }
}

/* The subtree begins at absolute spectral offset base. The inverse
 * deliberately leaves a factor m for the final reconstruction. */
static void transform(uint8_t *t, unsigned m, unsigned base, unsigned inverse)
{
    for (unsigned step = 1; step < m; step *= 2) {
        unsigned len = inverse ? step : m / (2 * step);
        for (unsigned j = 0; j < m; j += 2 * len) {
            unsigned k = (N + base + j) / (2 * len);
            uint32_t root = inverse ? Q - zeta[(2 * N - 1 - base - j) / (2 * len)]
                                    : zeta[k];
            for (unsigned i = j; i < j + len; ++i) {
                uint8_t *a = t + 3 * i, *b = a + 3 * len;
                uint32_t x = load(a), y = load(b);
                if (!inverse)
                    y = mul(y, root);
                uint32_t delta = reduce(x + Q - y);
                store(a, reduce(x + y));
                store(b, inverse ? mul(delta, root) : delta);
            }
        }
    }
}

static void expand(uint64_t *s, const uint8_t *pk, unsigned row, unsigned col)
{
    uint8_t suffix[2] = {(uint8_t)col, (uint8_t)row};
    unsigned pos = 0;
    tiny_init(s);
    tiny_absorb(s, &pos, RATE_A, pk, 32);
    tiny_absorb(s, &pos, RATE_A, suffix, 2);
    tiny_final(s, pos, RATE_A);
}

/* FIPS 204 RejNTTPoly. A block contains exactly 56 complete draws.
 * Keep the same position across adjacent tiles, including rejections. */
static TINY_INLINE uint32_t sample(uint64_t *s, unsigned *pos)
{
    for (;;) {
        if (*pos == RATE_A) {
            tiny_perm(s);
            *pos = 0;
        }
        unsigned j = *pos;
        *pos += 3;
        uint32_t x = tiny_byte(s, j) | ((uint32_t)tiny_byte(s, j + 1) << 8)
                   | ((uint32_t)(tiny_byte(s, j + 2) & 127u) << 16);
        if (x < Q)
            return x;
    }
}

/* Compute one coefficient window of the complete A*z row.
 * Full windows accumulate in the spectral domain. Short windows project
 * each residue modulo X^m-r_g onto two adjacent output blocks. */
static void matvec(uint64_t *s, const params *p, const plan *mode,
                   const uint8_t *pk, const uint8_t *z, unsigned row,
                   unsigned offset, uint8_t *acc)
{
    unsigned m = mode->tile, width = mode->window;
    uint8_t *t = acc + 3 * width;
    for (unsigned i = 0; i < 3 * width; ++i)
        acc[i] = 0;
    for (unsigned col = 0; col < p->l; ++col, z += 32u * p->bits) {
        unsigned pos = 0;
        expand(s, pk, row, col);
        for (unsigned base = 0; base < N; base += m) {
            unsigned g = base / m;
            fold(t, z, p->bits, m, g);
            transform(t, m, base, 0);
            if (width == N) {
                for (unsigned j = 0; j < m; ++j) {
                    uint8_t *a = acc + 3 * (base + j);
                    uint32_t v = mul(load(t + 3 * j), sample(s, &pos));
                    store(a, reduce(load(a) + v));
                }
            } else {
                for (unsigned j = 0; j < m; ++j)
                    store(t + 3 * j, mul(load(t + 3 * j), sample(s, &pos)));
                transform(t, m, base, 1);
                /* The reverse tile carries the reciprocal m-th power. */
                uint32_t inv = factor(m, N / m - 1 - g), power = zeta[0];
                for (unsigned j = 0; j < offset; j += m)
                    power = mul(power, inv);
                uint32_t next = mul(power, inv);
                for (unsigned j = 0; j < m; ++j) {
                    uint8_t *a = acc + 3 * j, *b = a + 3 * m;
                    uint32_t x = load(t + 3 * j);
                    store(a, reduce(load(a) + mul(x, power)));
                    store(b, reduce(load(b) + mul(x, next)));
                }
            }
        }
    }
    if (width == N)
        transform(acc, N, 0, 1);
    /* Both paths have scale 256/R. Multiply by R^2/256 using REDC. */
    for (unsigned j = 0; j < width; ++j)
        store(acc + 3 * j, mul(load(acc + 3 * j), 41978));
}

/* A label keeps its insertion sign even if moved by a later insertion. */
static void challenge(uint64_t *s, const uint8_t *seed, const params *p, uint8_t *c)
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

/* Reuse one 64-byte slice of the polynomial workspace for tr and mu. */
static TINY_INLINE void start_hash(uint64_t *s, uint8_t *mu, const uint8_t *pk, size_t pklen,
                       const uint8_t *ctx, size_t ctxlen,
                       const uint8_t *msg, size_t msglen)
{
    uint8_t prefix[2] = {0, (uint8_t)ctxlen};
    unsigned pos = 0;
    tiny_init(s);
    tiny_absorb(s, &pos, RATE_H, pk, pklen);
    tiny_final(s, pos, RATE_H);
    for (unsigned i = 0; i < 64; ++i)
        mu[i] = tiny_byte(s, i);
    tiny_init(s);
    pos = 0;
    tiny_absorb(s, &pos, RATE_H, mu, 64);
    tiny_absorb(s, &pos, RATE_H, prefix, 2);
    tiny_absorb(s, &pos, RATE_H, ctx, ctxlen);
    tiny_absorb(s, &pos, RATE_H, msg, msglen);
    tiny_final(s, pos, RATE_H);
    for (unsigned i = 0; i < 64; ++i)
        mu[i] = tiny_byte(s, i);
    tiny_init(s);
    pos = 0;
    tiny_absorb(s, &pos, RATE_H, mu, 64);
}

int lat_tiny_check(const lat_tiny_request *req, void *workspace, size_t workspace_len)
{
    if (!req)
        return -1;
    unsigned level = req->level, mode = req->mode;
    const uint8_t *pk = req->pk, *sig = req->sig, *msg = req->msg, *ctx = req->ctx;
    size_t pklen = req->pklen, siglen = req->siglen, msglen = req->msglen, ctxlen = req->ctxlen;
    const params *p = level == 44 ? &p44 : level == 65 ? &p65 : level == 87 ? &p87 : NULL;
    size_t needed = lat_tiny_workspace(mode);
    if (!p || !pk || !sig || (!msg && msglen) || (!ctx && ctxlen) || ctxlen > 255 ||
        !needed || !workspace || ((uintptr_t)workspace & 7) || workspace_len < needed)
        return -1;
    if (pklen != 32u + 320u * p->k ||
        siglen != p->seed + 32u * p->bits * p->l + p->omega + p->k)
        return 0;
    const uint8_t *z = sig + p->seed, *h = z + 32u * p->bits * p->l;
    if (!valid_encoding(p, z, h))
        return 0;
    const plan *schedule = &plans[mode];
    uint64_t *hash = workspace, *stream = hash + 25;
    uint8_t *acc = (uint8_t *)workspace + FIXED;
    uint8_t *c = acc + 3 * schedule->window;
    start_hash(hash, acc, pk, pklen, ctx, ctxlen, msg, msglen);
    unsigned cursor = 0, pos = 64;
    unsigned bits = level == 44 ? 6 : 4;
    for (unsigned r = 0; r < p->k; ++r) {
        for (unsigned offset = 0; offset < N; offset += schedule->window) {
            matvec(stream, p, schedule, pk, z, r, offset, acc);
            /* Reuse the released transform scratch space to store c. */
            challenge(stream, sig, p, c);
            unsigned pending = 0, nbits = 0;
            for (unsigned j = 0; j < schedule->window; ++j) {
                unsigned i = offset + j;
                unsigned hint = cursor < h[p->omega + r] && h[cursor] == i;
                cursor += hint;
                uint32_t w = subtract_ct(load(acc + 3 * j), pk + 32 + 320 * r, c, p->tau, i);
                pending |= high(w, hint, bits == 6 ? 44 : 16) << nbits;
                nbits += bits;
                if (nbits >= 8) {
                    uint8_t byte = (uint8_t)pending;
                    tiny_absorb(hash, &pos, RATE_H, &byte, 1);
                    nbits -= 8;
                    pending >>= 8;
                }
            }
        }
    }
    tiny_final(hash, pos, RATE_H);
    unsigned diff = 0;
    for (unsigned j = 0; j < p->seed; ++j)
        diff |= sig[j] ^ tiny_byte(hash, j);
    return diff == 0;
}

int lat_tiny_verify(unsigned level, const uint8_t *pk, size_t pklen,
                    const uint8_t *sig, size_t siglen,
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *ctx, size_t ctxlen,
                    void *workspace, size_t workspace_len, unsigned mode)
{
    const lat_tiny_request req = {
        level, pk, pklen, sig, siglen, msg, msglen, ctx, ctxlen, mode
    };
    return lat_tiny_check(&req, workspace, workspace_len);
}
