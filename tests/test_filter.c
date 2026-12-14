/* Exercise every possible three-byte input to the 12-bit decoder. */
#include "lattice/matrix.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void check(const uint8_t in[168], size_t cap)
{
    uint16_t want[112], got[114];
    size_t n = 0;
    for (int i = 0; i < 168; i += 3) {
        uint32_t t = (uint32_t)in[i] + 256u*in[i+1] + 65536u*in[i+2];
        for (int j = 0; j < 2; ++j, t >>= 12) {
            unsigned x = t % 4096;
            if (x < 3329 && n < cap)
                want[n++] = (uint16_t)x;
        }
    }
    memset(got, 0xa5, sizeof got);
    assert(lat_reject12(got+1, cap, in) == n);
    assert(!memcmp(got+1, want, n*sizeof *want));
    assert(got[0] == 0xa5a5);
    for (size_t i = n+1; i < 114; ++i)
        assert(got[i] == 0xa5a5);
}

int main(void)
{
    uint8_t in[168];
    for (unsigned first=0; first < 1u<<24; first+=56) {
        for (unsigned j=0; j<56; ++j) {
            /* Multiply by an odd unit to vary the acceptance pattern.
             * This is a bijection modulo 2^24. */
            unsigned word = (first+j)*0x9e3779b1u;
            for (unsigned b=0; b<3; ++b)
                in[j*3+b] = (uint8_t)(word>>(8*b));
        }
        check(in,112);
        check(in,first%113);
    }
    for (unsigned cap=0; cap<=115; ++cap) {
        memset(in,0,sizeof in);
        check(in,cap);
        memset(in,0xff,sizeof in);
        check(in,cap);
    }
    check(in,SIZE_MAX);
    printf("12-bit filter (%s): all 16777216 triples and guarded output bounds passed\n",
           lat_reject12_backend());
    return 0;
}
