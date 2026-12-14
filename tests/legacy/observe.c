/* Test-only tracing of public verification, never linked into the library.
 * Capture the two final absorb calls in the reference translation unit. */
#include <stdint.h>
#include <string.h>
#include "mldsa_shake.h"
#include "tiny_xof.h"

enum { MU = 64, PACKED = 768, RATE = 136, TOTAL = MU + PACKED, FULL = TOTAL / RATE };
uint8_t legacy_input[TOTAL];
size_t legacy_len;

static void observe_old(mldsa_shake *s, const uint8_t *p, size_t n)
{
    if (legacy_len <= TOTAL && n <= TOTAL - legacy_len) {
        memcpy(legacy_input + legacy_len, p, n);
        legacy_len += n;
    } else {
        legacy_len = TOTAL + 1;
    }
    mldsa_shake_absorb(s, p, n);
}

#define mldsa_shake_absorb observe_old
#include "verify.c"
#undef mldsa_shake_absorb

/* Xoring a pre-permutation rate with the preceding post-permutation rate
 * recovers the bytes absorbed since that permutation. Locate the challenge
 * hash by its 64-byte public mu. The matrix streams can be interleaved. */
static uint64_t *tracked;
static uint64_t previous[25];
uint8_t tiny_input[(FULL + 1) * RATE];
unsigned observed;

void reset_trace(void)
{
    tracked = NULL;
    observed = 0;
    legacy_len = 0;
    memset(previous, 0, sizeof previous);
}

void original_perm(uint64_t *s);

void tiny_perm(uint64_t *s)
{
    if (!tracked && legacy_len == TOTAL) {
        unsigned i = 0;
        while (i < MU && tiny_byte(s, i) == legacy_input[i])
            ++i;
        if (i == MU)
            tracked = s;
    }
    if (s == tracked && observed <= FULL) {
        for (unsigned i = 0; i < RATE; ++i)
            tiny_input[observed * RATE + i] = tiny_byte(s, i) ^ tiny_byte(previous, i);
        ++observed;
    }
    original_perm(s);
    if (s == tracked)
        memcpy(previous, s, sizeof previous);
}
