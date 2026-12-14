/* Linux benchmark driver. bench/run.py supplies three private shared objects
 * and independent public input/output pairs before this process starts timing.
 */
#define _POSIX_C_SOURCE 200809L
#include "lattice/matrix.h"

#include <dlfcn.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { SAMPLES = 256, SETS = 8, MAX_COEFFS = 16 * 256, WARMUP = 3 };

typedef int (*matrix_fn)(uint16_t *, const uint8_t *, unsigned, unsigned,
                         unsigned, lat_work *);
typedef const char *(*backend_fn)(void);

typedef struct {
    matrix_fn expand;
    backend_fn shake, filter;
} implementation;

typedef struct {
    unsigned lib, policy;
    const char *name;
} variant;

static const variant variants[] = {
    {0, LAT_SCALAR, "portable"},
    {1, LAT_LOCKSTEP, "lockstep_c_filter"},
    {2, LAT_SCALAR, "scalar"},
    {2, LAT_LOCKSTEP, "lockstep"},
    {2, LAT_PACKED, "packed"},
    {2, LAT_TILED, "tiled"},
};
enum { NVAR = sizeof variants / sizeof variants[0] };

typedef struct {
    unsigned k, transpose, count;
    uint8_t rho[SAMPLES][32];
    uint16_t reference[SAMPLES][MAX_COEFFS];
    unsigned scalar[NVAR], vector[NVAR];
} dataset;

static implementation impl[3];
static dataset inputs[SETS];
static _Alignas(64) uint16_t out[MAX_COEFFS];
static uint32_t order_state = UINT32_C(0x7693f42d);

static void fail(const char *msg)
{
    fprintf(stderr, "%s\n", msg);
    exit(EXIT_FAILURE);
}

static void bind_symbol(void *obj, const char *name, void *dest, size_t bytes)
{
    void *value = dlsym(obj, name);
    if (!value || bytes != sizeof value)
        fail(name);
    memcpy(dest, &value, bytes);
}

static void load_library(implementation *lib, const char *path)
{
    void *obj = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!obj) fail(dlerror());
    bind_symbol(obj, "lat_matrix", &lib->expand, sizeof lib->expand);
    bind_symbol(obj, "lat_shake4_backend", &lib->shake, sizeof lib->shake);
    bind_symbol(obj, "lat_reject12_backend", &lib->filter, sizeof lib->filter);
}

static uint64_t now_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t)) fail("Cannot read CPU clock");
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static void shuffle(unsigned *items, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) items[i] = i;
    for (unsigned i = n; i > 1; --i) {
        order_state ^= order_state << 13;
        order_state ^= order_state >> 17;
        order_state ^= order_state << 5;
        const unsigned j = order_state % i;
        unsigned x = items[i-1];
        items[i-1] = items[j];
        items[j] = x;
    }
}

static void read_exact(void *dst, size_t n)
{
    if (fread(dst, 1, n, stdin) != n) fail("Short reference corpus");
}

static void validate(dataset *data, unsigned set)
{
    data->k = set < 6 ? 2 + set / 2 : 4;
    data->transpose = set % 2;
    data->count = set < 6 ? SAMPLES : 1;
    const size_t bytes = data->k * data->k * 256 * sizeof(uint16_t);
    for (unsigned i = 0; i < data->count; ++i) {
        read_exact(data->rho[i], 32);
        read_exact(data->reference[i], bytes);
        for (unsigned j = 0; j < NVAR; ++j) {
            const variant v = variants[j];
            lat_work w = {0};
            memset(out, 0xff, bytes);
            if (impl[v.lib].expand(out, data->rho[i], data->k, data->transpose,
                                   v.policy, &w) || memcmp(out, data->reference[i], bytes))
                fail("Preflight matrix mismatch");
            data->scalar[j] += w.scalar_calls;
            data->vector[j] += w.vector_calls;
        }
    }
}

static void batch(const dataset *data, unsigned j, const unsigned *sequence, unsigned round)
{
    const variant v = variants[j];
    const implementation *lib = &impl[v.lib];
    const matrix_fn expand = lib->expand;
    int status = 0;
    const uint64_t start = now_ns();
    for (unsigned i = 0; i < SAMPLES; ++i)
        status |= expand(out, data->rho[sequence[i]], data->k, data->transpose, v.policy, NULL);
    const uint64_t stop = now_ns();
    const unsigned last = sequence[SAMPLES-1];
    if (status || stop <= start ||
        memcmp(out, data->reference[last], data->k * data->k * 256 * sizeof(uint16_t)))
        fail("Timed batch failed");
    if (round >= WARMUP)
        printf("%u,%s,%u,%u,%s,%s,%s,%u,%u,%u,%u,%" PRIu64 "\n",
               round-WARMUP, data->count == 1 ? "tier1" : "corpus",
               data->k * 256, data->transpose, v.name, lib->shake(), lib->filter(),
               data->vector[j], data->scalar[j], data->count, SAMPLES, stop-start);
}

int main(int argc, char **argv)
{
    if (argc != 5) fail("Use bench/run.py");
    const unsigned rounds = (unsigned)strtoul(argv[1], NULL, 10);
    if (rounds < 5 || rounds > 1001) fail("Use 5 to 1001 rounds");
    for (unsigned i = 0; i < 3; ++i) load_library(&impl[i], argv[i+2]);
    for (unsigned s = 0; s < SETS; ++s) validate(&inputs[s], s);
    if (fgetc(stdin) != EOF || ferror(stdin)) fail("Unexpected corpus length");

    puts("round,set,level,transpose,variant,shake4,filter,vector_total,scalar_total,keys,batch,cpu_ns");
    for (unsigned r = 0; r < rounds + WARMUP; ++r) {
        unsigned sets[SETS];
        shuffle(sets, SETS);
        for (unsigned t = 0; t < SETS; ++t) {
            const dataset *data = &inputs[sets[t]];
            unsigned order[NVAR], sequence[SAMPLES] = {0};
            shuffle(order, NVAR);
            shuffle(sequence, data->count);
            for (unsigned i = 0; i < NVAR; ++i)
                batch(data, order[i], sequence, r);
        }
    }
    return fflush(stdout) != 0;
}
