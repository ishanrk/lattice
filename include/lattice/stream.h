#ifndef LATTICE_STREAM_H
#define LATTICE_STREAM_H

#include "tiny.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned state for a single pure ML-DSA verification. Keep the public
 * key bytes readable and unchanged through finalization. Context and message
 * chunks may be released as soon as the associated operation returns.
 * Do not modify fields, or overlap the state with inputs or workspace. */
typedef struct {
    uint64_t lanes[25];
    const uint8_t *pk;
    size_t pklen;
    unsigned level;
    unsigned position;
} lat_stream;

/* init and update return 0 on success, -1 on error. Null context and
 * message pointers are valid for length zero only. Call init before any
 * other operation and reinitialize after an error or finalization. */
int lat_stream_init(lat_stream *s, unsigned level, const uint8_t *pk, size_t pklen,
                    const uint8_t *ctx, size_t ctxlen);
int lat_stream_update(lat_stream *s, const uint8_t *chunk, size_t length);

/* Consumes this stream, even on failure. The signature may arrive after
 * the last message chunk. Workspace rules and modes match lat_tiny_verify.
 * Returns 1 for valid, 0 for invalid, -1 for API error. Accept only 1. */
int lat_stream_final(lat_stream *s, const uint8_t *sig, size_t siglen,
                     void *workspace, size_t workspace_len, unsigned mode);

#ifdef __cplusplus
}
#endif
#endif
