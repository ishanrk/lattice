#ifndef LATTICE_TINY_H
#define LATTICE_TINY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum lat_tiny_mode {
    LAT_TINY_COMPACT = 0,
    LAT_TINY_MINIMAL = 1,
    LAT_TINY_FAST = 2
};

/* Sizes in bytes, rounded to whole words. All modes support all levels. */
#define LAT_TINY_COMPACT_BYTES 1360u
#define LAT_TINY_MINIMAL_BYTES 688u
#define LAT_TINY_FAST_BYTES 1936u

/* Returns zero for an unsupported mode. */
size_t lat_tiny_workspace(unsigned mode);

/* A bootloader with a fixed layout may keep this descriptor in flash.
 * The descriptor and every input must be immutable during verification. */
typedef struct {
    unsigned level;
    const uint8_t *pk;
    size_t pklen;
    const uint8_t *sig;
    size_t siglen;
    const uint8_t *msg;
    size_t msglen;
    const uint8_t *ctx;
    size_t ctxlen;
    unsigned mode;
} lat_tiny_request;

int lat_tiny_check(const lat_tiny_request *req, void *workspace, size_t workspace_len);

/* Pure ML-DSA, FIPS 204 Algorithm 3. Supply the context without a prefix.
 * Level is 44, 65 or 87. Result is 1 for valid, 0 for invalid (including
 * wrong encoding length), or -1 for invalid API arguments. A null message
 * or context requires zero length. Contexts have at most 255 bytes.
 *
 * Pass an 8-byte aligned uint64_t array, disjoint from all inputs, with
 * at least lat_tiny_workspace(mode) bytes. No initialization is needed.
 * Inputs must remain immutable across all passes. The verifier is for
 * public data and uses variable time. No heap or global scratch storage. */
int lat_tiny_verify(unsigned level, const uint8_t *pk, size_t pklen,
                    const uint8_t *sig, size_t siglen,
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *ctx, size_t ctxlen,
                    void *workspace, size_t workspace_len, unsigned mode);

#ifdef __cplusplus
}
#endif
#endif
