#include "lattice/matrix.h"

#if !defined(LAT_NO_SIMD_FILTER) && defined(__x86_64__) && \
    (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define LAT_VECTOR_FILTER 1
static int has_compress(void)
{
    return __builtin_cpu_supports("avx512f") &&
           __builtin_cpu_supports("avx512bw") &&
           __builtin_cpu_supports("avx512vbmi") &&
           __builtin_cpu_supports("avx512vbmi2") &&
           __builtin_cpu_supports("popcnt");
}

/* Load at most 48 bytes, form 32 adjacent little-endian 16-bit windows
 * and align the odd candidates. Masked loads avoid touching any byte
 * outside the 168-byte block, including on the last half tile. */
__attribute__((target("avx512f,avx512bw,avx512vbmi,avx512vbmi2,popcnt")))
static size_t vector_filter(uint16_t *out, size_t cap, const uint8_t *block)
{
#define PAIR(n) (3*(n)), (3*(n)+1), (3*(n)+1), (3*(n)+2)
    static const uint8_t indices[64] = {
        PAIR(0), PAIR(1), PAIR(2), PAIR(3), PAIR(4), PAIR(5), PAIR(6), PAIR(7),
        PAIR(8), PAIR(9), PAIR(10), PAIR(11), PAIR(12), PAIR(13), PAIR(14), PAIR(15)
    };
#undef PAIR
    const __m512i shuffle = _mm512_loadu_si512(indices);
    const __m512i q = _mm512_set1_epi16(3329);
    size_t n = 0;
    for (size_t off = 0; off < 168 && n < cap; off += 48) {
        const int last = off == 144;
        const uint64_t bytes = last ? 0xffffffULL : 0xffffffffffffULL;
        __m512i a = _mm512_maskz_loadu_epi8(bytes, block + off);
        __m512i c = _mm512_permutexvar_epi8(shuffle, a);
        c = _mm512_mask_srli_epi16(c, 0xaaaaaaaaU, c, 4);
        c = _mm512_and_si512(c, _mm512_set1_epi16(4095));
        uint32_t mask = _mm512_cmplt_epu16_mask(c, q);
        if (last)
            mask &= 0xffffU;
        const unsigned count = (unsigned)__builtin_popcount(mask);
        if (count > cap - n) {
            /* Here 0 < cap-n < count <= 32. Preserve stream order at
             * the end of a polynomial, without a speculative wide store. */
            __m512i compact = _mm512_maskz_compress_epi16(mask, c);
            uint32_t take = (UINT32_C(1) << (cap - n)) - 1;
            _mm512_mask_storeu_epi16(out + n, take, compact);
            return cap;
        }
        _mm512_mask_compressstoreu_epi16(out + n, mask, c);
        n += count;
    }
    return n;
}
#endif

const char *lat_reject12_backend(void)
{
#ifdef LAT_VECTOR_FILTER
    if (has_compress())
        return "avx512vbmi2";
#endif
    return "portable";
}

size_t lat_reject12(uint16_t *out, size_t cap, const uint8_t block[168])
{
#ifdef LAT_VECTOR_FILTER
    if (has_compress())
        return vector_filter(out, cap, block);
#endif
    size_t n = 0;
    for (size_t i = 0; i < 168 && n < cap; i += 3) {
        uint16_t x = (uint16_t)(block[i] | ((block[i+1] & 15u) << 8));
        uint16_t y = (uint16_t)((block[i+1] >> 4) | (block[i+2] << 4));
        if (x < 3329)
            out[n++] = x;
        if (n < cap && y < 3329)
            out[n++] = y;
    }
    return n;
}
