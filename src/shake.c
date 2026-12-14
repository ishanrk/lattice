#include "lattice/shake.h"
#include "keccak_round.h"

#include <string.h>

/* The byte order of a Keccak lane is always little endian. */
static uint64_t load_lane(const uint8_t *p)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t v;
    memcpy(&v, p, sizeof v);
    return v;
#else
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
#endif
}

static void store_lane(uint8_t *p, uint64_t v)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    memcpy(p, &v, sizeof v);
#else
    for (unsigned i = 0; i < 8; ++i)
        p[i] = (uint8_t)(v >> (8 * i));
#endif
}

void lat_shake128_init(lat_shake *ctx)
{
    *ctx = (lat_shake){.rate = LAT_SHAKE128_RATE};
}

void lat_shake256_init(lat_shake *ctx)
{
    *ctx = (lat_shake){.rate = LAT_SHAKE256_RATE};
}

void lat_shake_absorb(lat_shake *ctx, const uint8_t *in, size_t inlen)
{
    if (ctx->squeezing)
        return;
    size_t pos = ctx->position;
    while (inlen != 0) {
        if (pos % 8 == 0 && inlen >= 8) {
            ctx->lanes[pos / 8] ^= load_lane(in);
            in += 8;
            inlen -= 8;
            pos += 8;
        } else {
            ctx->lanes[pos / 8] ^= (uint64_t)*in++ << (8 * (pos % 8));
            --inlen;
            ++pos;
        }
        if (pos == ctx->rate) {
            lat_keccak_f1600(ctx->lanes);
            pos = 0;
        }
    }
    ctx->position = pos;
}

void lat_shake_squeeze(lat_shake *ctx, uint8_t *out, size_t outlen)
{
    size_t pos = ctx->position;
    if (!ctx->squeezing) {
        /* SHAKE suffix and first padding bit, then the final padding bit.
         * Both can occupy the last byte of the same block. */
        ctx->lanes[pos / 8] ^= UINT64_C(0x1f) << (8 * (pos % 8));
        ctx->lanes[ctx->rate / 8 - 1] ^= UINT64_C(1) << 63;
        ctx->squeezing = 1;
        pos = ctx->rate;
    }
    while (outlen != 0) {
        if (pos == ctx->rate) {
            lat_keccak_f1600(ctx->lanes);
            pos = 0;
        }
        if (pos % 8 == 0 && outlen >= 8) {
            store_lane(out, ctx->lanes[pos / 8]);
            out += 8;
            outlen -= 8;
            pos += 8;
        } else {
            *out++ = (uint8_t)(ctx->lanes[pos / 8] >> (8 * (pos % 8)));
            --outlen;
            ++pos;
        }
    }
    ctx->position = pos;
}

void lat_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    lat_shake ctx;
    lat_shake128_init(&ctx);
    lat_shake_absorb(&ctx, in, inlen);
    lat_shake_squeeze(&ctx, out, outlen);
}

void lat_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    lat_shake ctx;
    lat_shake256_init(&ctx);
    lat_shake_absorb(&ctx, in, inlen);
    lat_shake_squeeze(&ctx, out, outlen);
}
