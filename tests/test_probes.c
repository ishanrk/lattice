/* Example consumer. Replace the body of count() to test another sampler. */
#include "lattice/matrix.h"
#include "../vectors/transpose.h"
#include <stdio.h>
#include <stdlib.h>

static uint32_t count(const lat_probe *p, unsigned transpose, unsigned policy)
{
    uint16_t out[16 * 256];
    lat_work w;
    if (lat_matrix(out, p->rho, p->k, transpose, policy, &w))
        exit(EXIT_FAILURE);
    return w.vector_calls;
}

int main(void)
{
    unsigned different[2][5] = {{0}};
    for (size_t i = 0; i < LAT_PROBE_COUNT; ++i) {
        const lat_probe *p = &lat_probes[i];
        if (p->k != 3 && p->k != 4)
            return EXIT_FAILURE;
        for (unsigned tiled = 0; tiled < 2; ++tiled) {
            unsigned policy = tiled ? LAT_TILED : LAT_LOCKSTEP;
            uint32_t a = count(p, 0, policy), at = count(p, 1, policy);
            if (!tiled && (a != p->row_a || at != p->row_at)) {
                fprintf(stderr, "Unexpected row-major counts at probe %zu\n", i);
                return EXIT_FAILURE;
            }
            different[tiled][p->k] += a != at;
        }
    }
    printf("%zu public inputs (%zu bytes), row-major mismatches %u and %u, "
           "tiled mismatches %u and %u\n", LAT_PROBE_COUNT, sizeof lat_probes,
           different[0][3], different[0][4], different[1][3], different[1][4]);
    return LAT_PROBE_COUNT != 27 || different[0][3] != 1 || different[0][4] != 10 ||
           different[1][3] || different[1][4];
}
