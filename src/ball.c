#include "lattice/ball.h"
#include "lattice/shake.h"

#include <string.h>

_Static_assert(sizeof(lat_ball) == 64, "unexpected bit-plane padding");

static int valid_weight(unsigned tau)
{
    return tau == 39 || tau == 49 || tau == 60;
}

int lat_ball_init(lat_ball_stream *s, unsigned tau)
{
    if (!s || !valid_weight(tau))
        return -1;
    memset(s, 0, sizeof(*s));
    s->tau = (uint8_t)tau;
    return 0;
}

/* At the start of each step all positions >= i are empty. Move both bits
 * of the old value before overwriting j, even if i and j share a word. */
static void insert(lat_ball *c, unsigned i, unsigned j, uint64_t sign)
{
    const unsigned wi = i >> 6, wj = j >> 6;
    const unsigned bi = i & 63u, bj = j & 63u;
    const uint64_t old_support = (c->support[wj] >> bj) & 1u;
    const uint64_t old_sign = (c->negative[wj] >> bj) & 1u;
    const uint64_t mask = UINT64_C(1) << bj;

    c->support[wi] |= old_support << bi;
    c->negative[wi] |= old_sign << bi;
    c->support[wj] |= mask;
    c->negative[wj] = (c->negative[wj] & ~mask) | (sign << bj);
}

int lat_ball_feed(lat_ball_stream *s, const uint8_t *data, size_t len,
                  size_t *used)
{
    if (!s || !used || (!data && len) || !valid_weight(s->tau) ||
        s->sign_bytes > 8 || s->accepted > s->tau ||
        (s->sign_bytes < 8 && s->accepted))
        return -1;

    size_t pos = 0;
    while (s->sign_bytes < 8 && pos < len) {
        s->signs |= (uint64_t)data[pos++] << (8u * s->sign_bytes);
        ++s->sign_bytes;
    }
    while (s->accepted < s->tau && pos < len) {
        const unsigned i = 256u - s->tau + s->accepted;
        const unsigned j = data[pos++];
        if (j > i)
            continue;
        insert(&s->value, i, j, (s->signs >> s->accepted) & 1u);
        ++s->accepted;
    }
    *used = pos;
    return s->accepted == s->tau;
}

int lat_sample_in_ball(lat_ball *out, const uint8_t *seed, size_t seedlen,
                       size_t *used)
{
    lat_shake ctx;
    lat_ball_stream s;
    size_t total = 0;
    /* Eight divides the 136-byte rate. Read-ahead therefore never adds a
     * permutation, even when a challenge finishes at a block boundary. */
    uint8_t buf[8];
    unsigned tau;

    if (!out || !seed)
        return -1;
    switch (seedlen) {
    case 32: tau = 39; break;
    case 48: tau = 49; break;
    case 64: tau = 60; break;
    default: return -1;
    }
    lat_ball_init(&s, tau);
    lat_shake256_init(&ctx);
    lat_shake_absorb(&ctx, seed, seedlen);
    for (;;) {
        size_t n;
        lat_shake_squeeze(&ctx, buf, sizeof(buf));
        int rc = lat_ball_feed(&s, buf, sizeof(buf), &n);
        if (rc < 0)
            return -1;
        total = n > SIZE_MAX - total ? SIZE_MAX : total + n;
        if (rc == 1)
            break;
    }
    *out = s.value;
    if (used)
        *used = total;
    return 0;
}

static int weight(const lat_ball *c)
{
    if (!c)
        return -1;
    unsigned n = 0;
    for (unsigned w = 0; w < 4; ++w) {
        uint64_t bits = c->support[w];
        if (c->negative[w] & ~bits)
            return -1;
        for (; bits; bits &= bits - 1)
            ++n;
    }
    return valid_weight(n) ? (int)n : -1;
}

static unsigned low_bit(uint64_t x)
{
    /* Only called on a nonzero word. */
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned)__builtin_ctzll(x);
#else
    unsigned n = 0;
    while (!(x & 1u)) {
        ++n;
        x >>= 1;
    }
    return n;
#endif
}

int lat_ball_indices(uint8_t out[60], const lat_ball *c)
{
    if (!out || weight(c) < 0)
        return -1;
    int n = 0;
    for (unsigned w = 0; w < 4; ++w) {
        uint64_t bits = c->support[w];
        while (bits) {
            out[n++] = (uint8_t)(64u*w + low_bit(bits));
            bits &= bits - 1;
        }
    }
    return n;
}

static int32_t sign_at(const lat_ball *c, unsigned i)
{
    return 1 - 2 * (int32_t)((c->negative[i >> 6] >> (i & 63u)) & 1u);
}

int lat_ball_expand(int8_t out[256], const lat_ball *c)
{
    uint8_t support[60];
    int n = lat_ball_indices(support, c);
    if (!out || n < 0)
        return -1;
    memset(out, 0, 256 * sizeof(*out));
    for (int h = 0; h < n; ++h)
        out[support[h]] = (int8_t)sign_at(c, support[h]);
    return 0;
}

int lat_ball_mul(int32_t out[256], const lat_ball *c, const int16_t a[256])
{
    uint8_t support[60];
    int n = lat_ball_indices(support, c);
    if (!out || !a || n < 0)
        return -1;

    /* Each nonzero monomial contributes one signed rotation. Splitting at
     * the wrap leaves two contiguous loops. Every partial sum has magnitude
     * at most 60*32768, including sign changes applied to INT16_MIN. */
    memset(out, 0, 256 * sizeof(*out));
    for (int h = 0; h < n; ++h) {
        unsigned j = support[h];
        int32_t sign = sign_at(c, j);
        for (unsigned i = 0; i < 256u-j; ++i)
            out[i+j] += sign * a[i];
        for (unsigned i = 256u-j; i < 256; ++i)
            out[i+j-256u] -= sign * a[i];
    }
    return 0;
}
