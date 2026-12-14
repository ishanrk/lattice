#ifndef LATTICE_MATRIX_H
#define LATTICE_MATRIX_H
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum lat_schedule {
    LAT_SCALAR = 0,
    LAT_LOCKSTEP = 1,
    LAT_PACKED = 2,
    LAT_TILED = 3
};

/* Counts of logical Keccak-f calls. One vector call processes four streams,
 * even on the portable fallback. refills counts calls past the first three
 * blocks per batch. blocks is indexed in output order. Counters wrap modulo
 * 2^32 and do not affect the sampling loop. */
typedef struct {
    uint32_t scalar_calls, vector_calls, useful_blocks, refills;
    uint32_t blocks[16];
} lat_work;

/* Expand an ML-KEM public matrix in ordinary FIPS 203 NTT order. out has
 * k*k*256 uint16_t elements, rho has 32 bytes, stats is optional. Buffers
 * must not overlap. k is 2, 3 or 4. transpose is 0 or 1. Return 0 on
 * success, -1 for invalid arguments. Work depends on PUBLIC input. */
int lat_matrix(uint16_t *out, const uint8_t *rho, unsigned k, unsigned transpose,
               unsigned policy, lat_work *stats);

/* Stable filter of a complete 168-byte SHAKE128 output block. Write the
 * first min(cap, accepted) coefficients < 3329 and return their count.
 * out holds at least min(cap,112) entries and does not overlap block.
 * Pass valid buffers even if cap is zero. */
size_t lat_reject12(uint16_t *out, size_t cap, const uint8_t block[168]);
const char *lat_reject12_backend(void);

#ifdef __cplusplus
}
#endif
#endif
