#ifndef LATTICE_BALL_H
#define LATTICE_BALL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 204 Algorithm 29. Bit i%64 of word i/64 refers to X^i.
 * A negative bit is valid only at a set support bit. */
typedef struct {
    uint64_t support[4];
    uint64_t negative[4];
} lat_ball;

/* Treat the fields as private, except value after successful completion.
 * The state can be copied between feed calls without copying any pointers. */
typedef struct {
    lat_ball value;
    uint64_t signs;
    uint8_t sign_bytes;
    uint8_t accepted;
    uint8_t tau;
} lat_ball_stream;

/* All buffers passed to one function must be disjoint. These routines
 * process public challenges with variable-time, data-dependent access. */

/* Return 0 for tau = 39, 49 or 60, or -1 on invalid input. */
int lat_ball_init(lat_ball_stream *s, unsigned tau);

/* Supply raw SHAKE256 output in order, including the eight sign bytes.
 * Return 1 when complete, 0 for more input or -1 on invalid arguments.
 * On success, used receives this call's consumed prefix length. Calling
 * again after completion consumes zero bytes. data may be null if len=0.
 * The used pointer is required here. */
int lat_ball_feed(lat_ball_stream *s, const uint8_t *data, size_t len,
                  size_t *used);

/* Hash a challenge seed. Length 32, 48 or 64 selects ML-DSA-44, 65 or 87.
 * If non-null, used receives the logical XOF byte count, saturated at
 * SIZE_MAX. Return 0 on success or -1 on invalid arguments. */
int lat_sample_in_ball(lat_ball *out, const uint8_t *seed, size_t seedlen,
                       size_t *used);

/* The three operations below reject null pointers, malformed sign planes
 * and unsupported weights with -1, leaving output untouched. */
int lat_ball_expand(int8_t out[256], const lat_ball *c); /* 0 on success */

/* Write the support in increasing order. Return its weight. The remaining
 * bytes are untouched. Signs remain available in c->negative. */
int lat_ball_indices(uint8_t out[60], const lat_ball *c);

/* Exact product c*a in Z[X]/(X^256 + 1). No modular reduction. Return 0
 * on success. int16_t coefficients include the full range of ML-DSA t0. */
int lat_ball_mul(int32_t out[256], const lat_ball *c, const int16_t a[256]);

#ifdef __cplusplus
}
#endif
#endif
