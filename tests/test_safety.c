/* Keep allocation ends at API boundaries so AddressSanitizer sees overruns. */
#include "lattice/ball.h"
#include "lattice/matrix.h"
#include "lattice/shake.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "line %d failed: %s\n", __LINE__, #test); exit(1); \
} } while (0)

static void *allocate(size_t n)
{
    void *p = malloc(n);
    CHECK(p != NULL);
    return p;
}

static void shake_edges(void)
{
    uint8_t *dst[4] = {0};
    const uint8_t *src[4] = {0};
    lat_shake128x4(dst, 0, src, 0);
    lat_shake256x4(dst, 0, src, 0);
    for (size_t n = 1; n <= 337; ++n) {
        uint8_t *ref = allocate(n);
        for (unsigned i = 0; i < 4; ++i) {
            uint8_t *base = allocate(n + 1);
            base[0] = 0xa5;
            src[i] = dst[i] = base + 1;
            memset(dst[i], (int)i, n);
        }
        lat_shake128x4(dst, n, src, n);
        lat_shake256x4(dst, n, src, n);
        for (unsigned i = 0; i < 4; ++i) {
            memset(ref, (int)i, n);
            lat_shake128(ref, n, ref, n);
            lat_shake256(ref, n, ref, n);
            CHECK(dst[i][-1] == 0xa5 && !memcmp(ref, dst[i], n));
            free(dst[i] - 1);
        }
        free(ref);
    }
}

static void filter_edges(void)
{
    uint8_t block[168];
    for (size_t i = 0; i <= 113; ++i) {
        size_t cap = i == 113 ? SIZE_MAX : i;
        size_t count = cap > 112 ? 112 : cap;
        uint16_t *out = allocate((count ? count : 1) * sizeof(*out));
        out[0] = 42;
        memset(block, 255, sizeof block);
        CHECK(lat_reject12(out, cap, block) == 0 && out[0] == 42);
        memset(block, 0, sizeof block);
        CHECK(lat_reject12(out, cap, block) == count);
        CHECK(out[0] == (count ? 0 : 42));
        free(out);
    }
}

static void matrices(void)
{
    uint8_t rho[32] = {0};
    for (unsigned k = 2; k <= 4; ++k) {
        size_t size = k * k * 256 * sizeof(uint16_t);
        uint16_t *ref = allocate(size), *out = allocate(size);
        for (unsigned t = 0; t < 2; ++t) {
            for (rho[0] = 0; rho[0] < 16; ++rho[0]) {
                CHECK(!lat_matrix(ref, rho, k, t, LAT_SCALAR, NULL));
                for (unsigned p = LAT_LOCKSTEP; p <= LAT_TILED; ++p) {
                    lat_work w;
                    memset(out, 255, size);
                    CHECK(!lat_matrix(out, rho, k, t, p, &w));
                    CHECK(!memcmp(ref, out, size) && w.useful_blocks >= 3 * k * k);
                }
            }
        }
        CHECK(lat_matrix(out, rho, k, 2, LAT_SCALAR, NULL) == -1);
        CHECK(lat_matrix(out, rho, k, 0, LAT_TILED + 1, NULL) == -1);
        CHECK(lat_matrix(out, rho, 5, 0, LAT_SCALAR, NULL) == -1);
        free(ref);
        free(out);
    }
}

static void challenges(void)
{
    int16_t a[256];
    int32_t product[256];
    uint8_t indices[60];
    int8_t expanded[256];
    for (unsigned i = 0; i < 256; ++i)
        a[i] = i % 2 ? INT16_MAX : INT16_MIN;
    for (size_t n = 32; n <= 64; n += 16) {
        unsigned tau = n == 32 ? 39 : n == 48 ? 49 : 60;
        uint8_t *seed = allocate(n);
        memset(seed, 0x80, n);
        size_t len, used;
        lat_ball c;
        lat_ball_stream s;
        CHECK(lat_sample_in_ball(&c, seed, n - 1, NULL) == -1);
        CHECK(!lat_sample_in_ball(&c, seed, n, &len));
        uint8_t *raw = allocate(len);
        lat_shake256(raw, len, seed, n);
        CHECK(!lat_ball_init(&s, tau));
        CHECK(!lat_ball_feed(&s, NULL, 0, &used) && !used);
        for (size_t i = 0; i < len; ++i) {
            CHECK(lat_ball_feed(&s, raw + i, 1, &used) == (i + 1 == len));
            CHECK(used == 1);
        }
        CHECK(!memcmp(&c, &s.value, sizeof c));
        CHECK(lat_ball_feed(&s, raw, len, &used) == 1 && !used);
        memset(indices, 0x55, sizeof indices);
        CHECK(lat_ball_indices(indices, &c) == (int)tau);
        for (unsigned i = tau; i < 60; ++i)
            CHECK(indices[i] == 0x55);
        CHECK(!lat_ball_expand(expanded, &c));
        CHECK(!lat_ball_mul(product, &c, a));
        c.negative[0] = UINT64_MAX;
        product[255] = 42;
        CHECK(lat_ball_mul(product, &c, a) == -1 && product[255] == 42);
        free(raw);
        free(seed);
    }
}

int main(void)
{
    shake_edges();
    filter_edges();
    matrices();
    challenges();
    printf("Boundary checks passed (SHAKE %s, filter %s)\n",
           lat_shake4_backend(), lat_reject12_backend());
    return 0;
}
