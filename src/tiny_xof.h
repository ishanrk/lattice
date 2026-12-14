#ifndef TINY_XOF_H
#define TINY_XOF_H

#include <stddef.h>
#include <stdint.h>

/* Each state consists of 25 consecutive 64-bit words. */

/* Use rate 168 for SHAKE128 and 136 for SHAKE256. Initialize *pos to
 * zero before the first absorb. Keep the same rate for the entire stream.
 * Finalization places the first output block in the state. Read positions
 * 0 through rate-1 with tiny_byte, then permute once per further block. */
void tiny_init(uint64_t *s);
void tiny_absorb(uint64_t *s, unsigned *pos, unsigned rate,
                 const uint8_t *in, size_t len);
void tiny_final(uint64_t *s, unsigned pos, unsigned rate);
void tiny_perm(uint64_t *s);

static inline uint8_t tiny_byte(const uint64_t *s, unsigned i)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return ((const unsigned char *)s)[i];
#else
    const uint64_t lane = s[i / 8];
    uint32_t word = (uint32_t)((i & 4) ? lane >> 32 : lane);
    return (uint8_t)(word >> (8 * (i & 3)));
#endif
}
#endif
