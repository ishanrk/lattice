#include <stddef.h>
#include <stdint.h>
#include "lattice/tiny.h"

/* This request and the input bytes live in read-only flash. */
struct request {
    lat_tiny_request input;
    void *workspace;
};

_Static_assert(sizeof(struct request) == 44, "expected 11 32-bit fields");

int arm_verify(const struct request *req)
{
    size_t n = lat_tiny_workspace(req->input.mode);
    return lat_tiny_check(&req->input, req->workspace, n);
}
