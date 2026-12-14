#include "lattice/shake.h"

#include <string.h>

#if !defined(LAT_SHAKE4_FORCE_PORTABLE) && \
    (defined(__x86_64__) || defined(__i386__)) && \
    (defined(__GNUC__) || defined(__clang__))
#define LAT_KECCAK_X4
#include "keccak_round.h"

#define AVX2 __attribute__((target("avx2")))

static int use_avx2(void)
{
    return __builtin_cpu_supports("avx2") != 0;
}

/* Transposing four adjacent words from each little-endian input yields
 * four Keccak lanes. Applying the same transpose extracts the streams. */
static inline AVX2 void transpose(__m256i v[4])
{
    const __m256i a = _mm256_unpacklo_epi64(v[0], v[1]);
    const __m256i b = _mm256_unpackhi_epi64(v[0], v[1]);
    const __m256i c = _mm256_unpacklo_epi64(v[2], v[3]);
    const __m256i d = _mm256_unpackhi_epi64(v[2], v[3]);
    v[0] = _mm256_permute2x128_si256(a, c, 0x20);
    v[1] = _mm256_permute2x128_si256(b, d, 0x20);
    v[2] = _mm256_permute2x128_si256(a, c, 0x31);
    v[3] = _mm256_permute2x128_si256(b, d, 0x31);
}

static AVX2 void absorb_part(__m256i s[25], const uint8_t *in[4],
                             size_t start, size_t n)
{
    size_t i = 0;
    for (; n - i >= 32; i += 32) {
        __m256i v[4];
        for (unsigned j = 0; j < 4; ++j)
            memcpy(&v[j], in[j] + start + i, 32);
        transpose(v);
        for (unsigned j = 0; j < 4; ++j)
            s[i / 8 + j] = _mm256_xor_si256(s[i / 8 + j], v[j]);
    }
    while (i < n) {
        uint64_t words[4] = {0};
        __m256i lane;
        const size_t take = n - i >= 8 ? 8 : n - i;
        for (unsigned j = 0; j < 4; ++j)
            memcpy(&words[j], in[j] + start + i, take);
        memcpy(&lane, words, sizeof lane);
        s[i / 8] = _mm256_xor_si256(s[i / 8], lane);
        i += take;
    }
}

static AVX2 void write_part(const __m256i s[25], uint8_t *out[4],
                            size_t start, size_t n)
{
    size_t i = 0;
    for (; n - i >= 32; i += 32) {
        __m256i v[4];
        memcpy(v, s + i / 8, sizeof v);
        transpose(v);
        for (unsigned j = 0; j < 4; ++j)
            memcpy(out[j] + start + i, &v[j], 32);
    }
    while (i < n) {
        uint64_t words[4];
        const size_t take = n - i >= 8 ? 8 : n - i;
        memcpy(words, s + i / 8, sizeof words);
        for (unsigned j = 0; j < 4; ++j)
            memcpy(out[j] + start + i, &words[j], take);
        i += take;
    }
}

static AVX2 void absorb_avx2(__m256i s[25], size_t rate,
                             const uint8_t *in[4], size_t inlen)
{
    size_t used = 0;
    memset(s, 0, 25 * sizeof *s);
    while (inlen - used >= rate) {
        absorb_part(s, in, used, rate);
        lat_keccak_f1600(s);
        used += rate;
    }
    const size_t tail = inlen - used;
    absorb_part(s, in, used, tail);
    const __m256i suffix = _mm256_set1_epi64x(0x1fLL << (8 * (tail % 8)));
    const __m256i last = _mm256_set1_epi64x(INT64_MIN);
    s[tail / 8] = _mm256_xor_si256(s[tail / 8], suffix);
    s[rate / 8 - 1] = _mm256_xor_si256(s[rate / 8 - 1], last);
}

static AVX2 void shake_avx2(size_t rate, uint8_t *out[4], size_t outlen,
                            const uint8_t *in[4], size_t inlen)
{
    __m256i s[25];
    absorb_avx2(s, rate, in, inlen);
    size_t done = 0;
    while (done < outlen) {
        const size_t take = outlen - done >= rate ? rate : outlen - done;
        lat_keccak_f1600(s);
        write_part(s, out, done, take);
        done += take;
    }
}

static AVX2 void init_avx2(lat_shake4 *ctx, const uint8_t *in[4], size_t inlen)
{
    __m256i s[25];
    absorb_avx2(s, LAT_SHAKE128_RATE, in, inlen);
    memcpy(ctx->lanes, s, sizeof s);
}

static AVX2 void block_avx2(lat_shake4 *ctx, uint8_t *out[4])
{
    __m256i s[25];
    memcpy(s, ctx->lanes, sizeof s);
    lat_keccak_f1600(s);
    memcpy(ctx->lanes, s, sizeof s);
    write_part(s, out, 0, LAT_SHAKE128_RATE);
}

#undef AVX2
#else
#define LAT_SHAKE128_RATE 168u
#endif

const char *lat_shake4_backend(void)
{
#ifdef LAT_KECCAK_X4
    if (use_avx2())
        return "avx2";
#endif
    return "portable";
}

void lat_shake128x4(uint8_t *out[4], size_t outlen,
                    const uint8_t *in[4], size_t inlen)
{
#ifdef LAT_KECCAK_X4
    if (use_avx2()) {
        shake_avx2(LAT_SHAKE128_RATE, out, outlen, in, inlen);
        return;
    }
#endif
    for (unsigned i = 0; i < 4; ++i)
        lat_shake128(out[i], outlen, in[i], inlen);
}

void lat_shake256x4(uint8_t *out[4], size_t outlen,
                    const uint8_t *in[4], size_t inlen)
{
#ifdef LAT_KECCAK_X4
    if (use_avx2()) {
        shake_avx2(LAT_SHAKE256_RATE, out, outlen, in, inlen);
        return;
    }
#endif
    for (unsigned i = 0; i < 4; ++i)
        lat_shake256(out[i], outlen, in[i], inlen);
}

static void set_lane(lat_shake4 *ctx, unsigned lane, const lat_shake *in)
{
    for (unsigned i = 0; i < 25; ++i)
        ctx->lanes[i][lane] = in->lanes[i];
}

void lat_shake128x4_export(const lat_shake4 *ctx, unsigned lane, lat_shake *out)
{
    if (lane >= 4)
        return;
    for (unsigned i = 0; i < 25; ++i)
        out->lanes[i] = ctx->lanes[i][lane];
    out->rate = LAT_SHAKE128_RATE;
    out->position = LAT_SHAKE128_RATE;
    out->squeezing = 1;
}

void lat_shake128x4_import(lat_shake4 *ctx, const lat_shake *in[4])
{
    for (unsigned i = 0; i < 4; ++i) {
        if (in[i]->rate != LAT_SHAKE128_RATE ||
            in[i]->position != LAT_SHAKE128_RATE || !in[i]->squeezing)
            return;
    }
    for (unsigned i = 0; i < 4; ++i)
        set_lane(ctx, i, in[i]);
}

void lat_shake128x4_init(lat_shake4 *ctx, const uint8_t *in[4], size_t inlen)
{
#ifdef LAT_KECCAK_X4
    if (use_avx2()) {
        init_avx2(ctx, in, inlen);
        return;
    }
#endif
    for (unsigned i = 0; i < 4; ++i) {
        lat_shake tmp;
        lat_shake128_init(&tmp);
        lat_shake_absorb(&tmp, in[i], inlen);
        lat_shake_squeeze(&tmp, NULL, 0);
        set_lane(ctx, i, &tmp);
    }
}

void lat_shake128x4_block(lat_shake4 *ctx, uint8_t *out[4])
{
#ifdef LAT_KECCAK_X4
    if (use_avx2()) {
        block_avx2(ctx, out);
        return;
    }
#endif
    for (unsigned i = 0; i < 4; ++i) {
        lat_shake tmp;
        lat_shake128x4_export(ctx, i, &tmp);
        lat_shake_squeeze(&tmp, out[i], LAT_SHAKE128_RATE);
        set_lane(ctx, i, &tmp);
    }
}
