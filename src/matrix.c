#include "lattice/matrix.h"
#include "lattice/shake.h"
#include <string.h>

enum { N = 256, RATE = 168, WIDTH = 4 };
typedef struct {
    unsigned idx;
    size_t filled;
} cursor;

/* Park at most four unfinished streams, regardless of matrix size.
 * A full queue is serviced before accepting its next lane. */
typedef struct {
    lat_shake state[WIDTH];
    cursor at[WIDTH];
    unsigned used;
} queue;

static void input(uint8_t seed[34], const uint8_t *rho, unsigned k,
                  unsigned transposed, unsigned idx)
{
    memcpy(seed, rho, 32);
    seed[32] = (uint8_t)(transposed ? idx/k : idx%k);
    seed[33] = (uint8_t)(transposed ? idx%k : idx/k);
}

static void consume(uint16_t *out, cursor *at, const uint8_t *buf, lat_work *w)
{
    at->filled += lat_reject12(out + N*at->idx + at->filled, N-at->filled, buf);
    ++w->blocks[at->idx];
    ++w->useful_blocks;
}

static void finish(uint16_t *out, lat_shake *state, cursor at, unsigned base, lat_work *w)
{
    uint8_t buf[RATE];
    /* The first 224 candidates cannot fill a polynomial. The first
     * scalar call on a parked stream is already a refill. */
    while (at.filled < N) {
        lat_shake_squeeze(state, buf, RATE);
        ++w->scalar_calls;
        if (base)
            --base;
        else
            ++w->refills;
        consume(out, &at, buf, w);
    }
}

static void wave(uint16_t *out, lat_shake4 *state, cursor at[4], lat_work *w)
{
    uint8_t block[WIDTH][RATE];
    uint8_t *dst[WIDTH] = {block[0], block[1], block[2], block[3]};
    lat_shake128x4_block(state, dst);
    ++w->vector_calls;
    for (unsigned j = 0; j < WIDTH; ++j)
        if (at[j].filled != N)
            consume(out, &at[j], block[j], w);
}

/* Resume exactly four streams. A fifth or later block is handled by
 * the same rule, even if an entire wave rejects every candidate. */
static void service(uint16_t *out, queue *q, lat_work *w)
{
    lat_shake4 state;
    const lat_shake *src[WIDTH] = {q->state, q->state+1, q->state+2, q->state+3};
    lat_shake128x4_import(&state, src);
    do {
        ++w->refills;
        wave(out, &state, q->at, w);
    } while (q->at[0].filled < N && q->at[1].filled < N &&
             q->at[2].filled < N && q->at[3].filled < N);
    q->used = 0;
    for (unsigned j = 0; j < WIDTH; ++j) {
        if (q->at[j].filled == N)
            continue;
        lat_shake128x4_export(&state, j, &q->state[q->used]);
        q->at[q->used++] = q->at[j];
    }
}

static void batch(uint16_t *out, const uint8_t *rho, unsigned k,
                  unsigned transposed, const uint8_t idx[4], queue *q, lat_work *w)
{
    lat_shake4 state;
    uint8_t seed[WIDTH][34];
    const uint8_t *src[WIDTH] = {seed[0], seed[1], seed[2], seed[3]};
    cursor at[WIDTH];
    for (unsigned j = 0; j < WIDTH; ++j) {
        input(seed[j], rho, k, transposed, idx[j]);
        at[j] = (cursor){idx[j], 0};
    }
    lat_shake128x4_init(&state, src, 34);
    for (unsigned b = 0; b < 3; ++b)
        wave(out, &state, at, w);
    for (unsigned j = 0; j < WIDTH; ++j) {
        if (!q) {
            while (at[j].filled < N) {
                ++w->refills;
                wave(out, &state, at, w);
            }
        } else if (at[j].filled < N) {
            lat_shake128x4_export(&state, j, &q->state[q->used]);
            q->at[q->used++] = at[j];
            if (q->used == WIDTH)
                service(out, q, w);
        }
    }
}

int lat_matrix(uint16_t *out, const uint8_t *rho, unsigned k, unsigned transpose,
               unsigned policy, lat_work *stats)
{
    static const uint8_t order[] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    static const uint8_t tile3[] = {0,1,3,4, 2,5,6,7, 8};
    static const uint8_t tile4[] = {0,1,4,5, 2,3,6,7, 8,9,12,13, 10,11,14,15};
    if (!out || !rho || k < 2 || k > 4 || transpose > 1 || policy > LAT_TILED)
        return -1;
    const uint8_t *idx = order;
    if (policy == LAT_TILED && k != 2)
        idx = k == 3 ? tile3 : tile4;
    lat_work w = {0};
    queue q;
    q.used = 0;
    unsigned pos = 0;
    if (policy != LAT_SCALAR)
        for (; pos + WIDTH <= k*k; pos += WIDTH)
            batch(out, rho, k, transpose, idx+pos, policy == LAT_PACKED ? &q : NULL, &w);
    for (; pos < k*k; ++pos) {
        uint8_t seed[34];
        lat_shake ctx;
        input(seed, rho, k, transpose, pos);
        lat_shake128_init(&ctx);
        lat_shake_absorb(&ctx, seed, 34);
        finish(out, &ctx, (cursor){pos, 0}, 3, &w);
    }
    for (unsigned i = 0; i < q.used; ++i)
        finish(out, &q.state[i], q.at[i], 0, &w);
    if (stats)
        *stats = w;
    return 0;
}
