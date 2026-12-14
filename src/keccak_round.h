#ifndef LATTICE_KECCAK_ROUND_H
#define LATTICE_KECCAK_ROUND_H

/* Keccak-f[1600] for one scalar state or four parallel AVX2 states.
 * The lane at (x,y) lives at x + 5*y. Each vector holds that lane from
 * all four streams, so no operation in a round crosses streams. */
#include <stdint.h>

#define LAT_SHAKE128_RATE 168u
#define LAT_SHAKE256_RATE 136u

#ifdef LAT_KECCAK_X4
#include <immintrin.h>
#define LAT_K_TARGET __attribute__((target("avx2")))
typedef __m256i lat_lane;
#define K_XOR(a, b) _mm256_xor_si256((a), (b))
#define K_ANDNOT(a, b) _mm256_andnot_si256((a), (b))
#define K_ROL(a, n) _mm256_or_si256(_mm256_slli_epi64((a), (n)), \
                                    _mm256_srli_epi64((a), 64 - (n)))
#define K_CONST(c) _mm256_set1_epi64x((long long)(c))
#else
#define LAT_K_TARGET
typedef uint64_t lat_lane;
#define K_XOR(a, b) ((a) ^ (b))
#define K_ANDNOT(a, b) ((~(a)) & (b))
#define K_ROL(a, n) (((a) << (n)) | ((a) >> (64 - (n))))
#define K_CONST(c) (c)
#endif

/* A complete row of chi. Inputs are the five lanes after rho and pi. */
static inline LAT_K_TARGET void lat_chi(lat_lane *out, lat_lane a, lat_lane b,
                                         lat_lane c, lat_lane d, lat_lane e)
{
    out[0] = K_XOR(a, K_ANDNOT(b, c));
    out[1] = K_XOR(b, K_ANDNOT(c, d));
    out[2] = K_XOR(c, K_ANDNOT(d, e));
    out[3] = K_XOR(d, K_ANDNOT(e, a));
    out[4] = K_XOR(e, K_ANDNOT(a, b));
}

static inline LAT_K_TARGET void lat_keccak_round(lat_lane *dst,
                                                 const lat_lane *src,
                                                 uint64_t rc)
{
    lat_lane parity[5], delta[5];
    for (unsigned x = 0; x < 5; ++x) {
        const lat_lane top = K_XOR(src[x], src[5 + x]);
        const lat_lane bottom = K_XOR(src[10 + x], src[15 + x]);
        parity[x] = K_XOR(K_XOR(top, bottom), src[20 + x]);
    }
    for (unsigned x = 0; x < 5; ++x) {
        delta[x] = K_XOR(parity[(x + 4) % 5], K_ROL(parity[(x + 1) % 5], 1));
    }

    /* Inverse pi maps (x,y) to ((x + 3*y) mod 5, x). Use fixed rotations
     * so each shift is immediate. Lane zero bypasses rotation. */
#define R(i, n) K_ROL(K_XOR(src[i], delta[(i) % 5]), (n))
    lat_chi(dst, K_XOR(src[0], delta[0]), R(6, 44), R(12, 43), R(18, 21), R(24, 14));
    lat_chi(dst + 5,  R(3, 28), R(9, 20), R(10, 3), R(16, 45), R(22, 61));
    lat_chi(dst + 10, R(1, 1), R(7, 6), R(13, 25), R(19, 8), R(20, 18));
    lat_chi(dst + 15, R(4, 27), R(5, 36), R(11, 10), R(17, 15), R(23, 56));
    lat_chi(dst + 20, R(2, 62), R(8, 55), R(14, 39), R(15, 41), R(21, 2));
#undef R
    dst[0] = K_XOR(dst[0], K_CONST(rc));
}

static LAT_K_TARGET void lat_keccak_f1600(lat_lane state[25])
{
    static const uint64_t rc[24] = {
        UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
        UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
        UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
        UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
        UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
        UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
        UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
        UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
    };
    lat_lane temp[25];
    for (unsigned i = 0; i < 24; i += 2) {
        lat_keccak_round(temp, state, rc[i]);
        lat_keccak_round(state, temp, rc[i + 1]);
    }
}

#undef K_XOR
#undef K_ANDNOT
#undef K_ROL
#undef K_CONST
#undef LAT_K_TARGET
#endif
