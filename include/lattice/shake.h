#ifndef LATTICE_SHAKE_H
#define LATTICE_SHAKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 202 SHAKE, with byte lengths throughout. No dynamic allocation.
 * Initialize before use. A value copy of an initialized context is an
 * independent snapshot. Treat the fields as private. */
typedef struct {
    uint64_t lanes[25];
    size_t rate;
    size_t position;
    unsigned squeezing;
} lat_shake;

void lat_shake128_init(lat_shake *ctx);
void lat_shake256_init(lat_shake *ctx);

/* Absorb zero or more chunks in order. The first squeeze, even one of
 * length zero, ends absorption. Later absorb calls leave the state alone.
 * Each squeeze returns the next bytes of the same output stream.
 * Input and output must be disjoint from the context. A byte pointer may
 * be null when its corresponding length is zero. */
void lat_shake_absorb(lat_shake *ctx, const uint8_t *in, size_t inlen);
void lat_shake_squeeze(lat_shake *ctx, uint8_t *out, size_t outlen);

/* One-shot operations consume the full input before writing the output.
 * No alignment restrictions. The output may overlap its input. */
void lat_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void lat_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* Four independent one-shot operations. Lengths apply to each stream.
 * Always pass both four-element pointer arrays. An output may overlap its
 * own input only. Keep output buffers disjoint from the pointer arrays.
 * The implementation chooses the backend at runtime. Define
 * LAT_SHAKE4_FORCE_PORTABLE when building to disable vector acceleration. */
void lat_shake128x4(uint8_t *out[4], size_t outlen,
                    const uint8_t *in[4], size_t inlen);
void lat_shake256x4(uint8_t *out[4], size_t outlen,
                    const uint8_t *in[4], size_t inlen);
const char *lat_shake4_backend(void); /* "avx2" or "portable" */

/* SHAKE128 block interface. Each call to block writes exactly 168 bytes
 * per stream. Initialization absorbs and pads all four inputs. The state
 * holds four interleaved lanes and needs no special vector alignment.
 * As for lat_shake, keep external buffers separate from the context. */
typedef struct {
    uint64_t lanes[25][4];
} lat_shake4;

void lat_shake128x4_init(lat_shake4 *ctx, const uint8_t *in[4], size_t inlen);
void lat_shake128x4_block(lat_shake4 *ctx, uint8_t *out[4]);

/* Export a snapshot for any stream numbered 0 through 3. Squeezing the
 * snapshot starts with the first undelivered byte, even immediately after
 * initialization. Out-of-range indices leave the destination unchanged.
 *
 * Import resumes any four SHAKE128 streams in the given order. Each must
 * be at a squeeze boundary, e.g. an exported state or a scalar state after
 * squeezing a multiple of 168 bytes (possibly zero). Import leaves the
 * destination unchanged if any stream is not at a valid boundary. */
void lat_shake128x4_export(const lat_shake4 *ctx, unsigned lane, lat_shake *out);
void lat_shake128x4_import(lat_shake4 *ctx, const lat_shake *in[4]);

#ifdef __cplusplus
}
#endif

#endif
