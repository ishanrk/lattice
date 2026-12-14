#ifdef SINGLE_HEADER
#include "lattice_verify.h"
#else
#include <lattice/stream.h>
#endif

int streamed(const lat_tiny_request *r, void *workspace, size_t bytes)
{
    lat_stream state;
    if (lat_stream_init(&state, r->level, r->pk, r->pklen, r->ctx, r->ctxlen))
        return -1;
    for (size_t i = 0; i < r->msglen; ) {
        size_t n = r->msglen - i;
        if (n > 131)
            n = 131;
        if (lat_stream_update(&state, r->msg + i, n))
            return -1;
        i += n;
    }
    return lat_stream_final(&state, r->sig, r->siglen, workspace, bytes, r->mode);
}
