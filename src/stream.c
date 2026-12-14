#include "lattice/stream.h"
#include "tiny_xof.h"

int lat_stream_init(lat_stream *s, unsigned level, const uint8_t *pk, size_t pklen,
                    const uint8_t *ctx, size_t ctxlen)
{
    if (!s)
        return -1;
    s->pk = NULL;
    const size_t expected = level == 44 ? 1312 : level == 65 ? 1952 : level == 87 ? 2592 : 0;
    if (!pk || !expected || pklen != expected || (!ctx && ctxlen) || ctxlen > 255)
        return -1;

    tiny_init(s->lanes);
    s->position = 0;
    tiny_absorb(s->lanes, &s->position, 136, pk, pklen);
    tiny_final(s->lanes, s->position, 136);
    /* Start the next hash with tr, the first eight complete output lanes. */
    for (unsigned j = 8; j < 25; ++j)
        s->lanes[j] = 0;
    s->position = 64;
    const uint8_t prefix[2] = {0, (uint8_t)ctxlen};
    tiny_absorb(s->lanes, &s->position, 136, prefix, 2);
    tiny_absorb(s->lanes, &s->position, 136, ctx, ctxlen);
    s->pk = pk;
    s->pklen = pklen;
    s->level = level;
    return 0;
}

int lat_stream_update(lat_stream *s, const uint8_t *chunk, size_t length)
{
    if (!s || !s->pk)
        return -1;
    if ((!chunk && length) || s->position >= 136) {
        s->pk = NULL;
        return -1;
    }
    tiny_absorb(s->lanes, &s->position, 136, chunk, length);
    return 0;
}
