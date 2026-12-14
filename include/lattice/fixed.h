#ifndef LATTICE_FIXED_H
#define LATTICE_FIXED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LAT_FIXED_BYTES 272u
#define LAT_FIXED_44_KEY_BYTES 17704u
#define LAT_FIXED_65_KEY_BYTES 32680u
#define LAT_FIXED_87_KEY_BYTES 59944u

/* key is the entire trusted LFK1 image. Independently validate it against
 * the pinned public key during provisioning. The verifier checks layout,
 * but cannot authenticate a replacement matrix supplied by an adversary. */
typedef struct {
    const uint8_t *key;
    size_t keylen;
    const uint8_t *sig;
    size_t siglen;
    const uint8_t *msg;
    size_t msglen;
    const uint8_t *ctx;
    size_t ctxlen;
} lat_fixed_request;

/* Use a disjoint, 8-byte aligned uint64_t array of at least LAT_FIXED_BYTES.
 * Keep every input immutable. For public data only. Returns 1 on success,
 * 0 on invalid signatures, -1 on API or image layout errors. Accept only 1. */
int lat_fixed_verify(const lat_fixed_request *r, void *workspace, size_t size);

#ifdef __cplusplus
}
#endif
#endif
