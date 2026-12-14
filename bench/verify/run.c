/* Compare full pure ML-DSA verification with the same inputs and clock. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "lattice/tiny.h"
#include "sign.h"
#include "cases.h"

enum { VARIANTS = 4, STACK = 256 * 1024, GUARD = 16 };
static const char *const names[] = {"reference", "compact", "minimal", "fast"};
struct call {
    const struct fixture *input;
    unsigned variant;
    uint8_t *workspace;
    size_t len;
};

extern int lat_on_stack(void *, int (*)(void *), void *);
extern int lat_stack_probe(void *);

static void require(int pass, const char *why)
{
    if (!pass) {
        fprintf(stderr, "ML-DSA-%u %s\n", LEVEL, why);
        exit(EXIT_FAILURE);
    }
}

/* Include the adapter and outgoing call arguments in each watermark. */
__attribute__((noinline))
static int verify(void *arg)
{
    const struct call *c = arg;
    const struct fixture *f = c->input;
    static const uint8_t empty[] = {0};
    if (!c->variant)
        return crypto_sign_verify(f->sig, sizeof(f->sig), f->msg, sizeof(f->msg),
                                  empty, 0, f->pk) == 0;
    return lat_tiny_verify(LEVEL, f->pk, sizeof(f->pk), f->sig, sizeof(f->sig),
                           f->msg, sizeof(f->msg), empty, 0, c->workspace, c->len,
                           c->variant - 1);
}

static uint64_t ns(void)
{
    struct timespec t;
    require(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t), "thread CPU clock failed");
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static size_t watermark(uint8_t *base, int (*fn)(void *), void *arg, uint8_t paint)
{
    memset(base, paint, STACK);
    require(lat_on_stack(base + STACK, fn, arg) == 1, "stack callback failed");
    size_t i = 0;
    while (i < STACK && base[i] == paint) ++i;
    require(i && i < STACK, "invalid stack watermark");
    return STACK - i;
}

static void check_guards(const struct call *c)
{
    if (c->variant) {
        for (size_t i = 0; i < GUARD; ++i)
            require((c->workspace - GUARD)[i] == 0xc3 &&
                    c->workspace[c->len + i] == 0xc3, "workspace guard changed");
    }
}

static void shuffle(unsigned *order, unsigned n)
{
    static uint32_t x = UINT32_C(0x28aabef1);
    for (unsigned i = n - 1; i > 0; --i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        unsigned j = x % (i + 1), t = order[j];
        order[j] = order[i];
        order[i] = t;
    }
}

int main(int argc, char **argv)
{
    const unsigned rounds = argc == 2 ? (unsigned)strtoul(argv[1], NULL, 10) : 0;
    require(rounds && !(rounds % VARIANTS), "expected a positive multiple of 4 rounds");
    struct fixture inputs[FIXTURES];
    require(fread(inputs, sizeof(inputs), 1, stdin) == 1 && fgetc(stdin) == EOF &&
            !ferror(stdin), "bad fixture file");

    const long page = sysconf(_SC_PAGESIZE);
    require(page > 0 && STACK % page == 0, "unsupported page size");
    const size_t extent = STACK + 2 * (size_t)page;
    uint8_t *area = mmap(NULL, extent, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(area != MAP_FAILED, "stack allocation failed");
    uint8_t *stack = area + page;
    require(!mprotect(stack, STACK, PROT_READ | PROT_WRITE), "stack permissions failed");
    require(watermark(stack, lat_stack_probe, NULL, 0xa5) == 4096, "bad probe depth");

    struct call calls[VARIANTS] = {0};
    size_t peak[VARIANTS] = {0};
    unsigned variants[VARIANTS], order[FIXTURES];
    for (unsigned i = 0; i < FIXTURES; ++i) order[i] = i;

    for (unsigned v = 0; v < VARIANTS; ++v) {
        variants[v] = v;
        struct call *c = &calls[v];
        c->variant = v;
        if (v) {
            /* Supply the caller-owned buffer up front. Never allocate in verify. */
            c->len = lat_tiny_workspace(v - 1);
            require(c->len && c->len <= SIZE_MAX - 2 * GUARD, "bad workspace size");
            uint8_t *buf = malloc(c->len + 2 * GUARD);
            require(buf && (uintptr_t)buf % 8 == 0, "workspace allocation failed");
            memset(buf, 0xc3, c->len + 2 * GUARD);
            c->workspace = buf + GUARD;
        }

        c->input = &inputs[0];
        inputs[0].msg[0] ^= 1;
        require(verify(c) == 0, "changed message accepted or API error");
        inputs[0].msg[0] ^= 1;
        check_guards(c);
        for (unsigned i = 0; i < FIXTURES; ++i) {
            c->input = &inputs[i];
            require(verify(c) == 1, "valid signature rejected");
            for (unsigned pass = 0; pass < 2; ++pass) {
                if (v) memset(c->workspace, pass ? 0x96 : 0x69, c->len);
                size_t used = watermark(stack, verify, c, pass ? 0xa5 : 0x5a);
                if (used > peak[v]) peak[v] = used;
                check_guards(c);
            }
        }
    }
    require(!munmap(area, extent), "stack cleanup failed");

    for (unsigned r = 0; r < rounds; ++r) {
        /* Four rotations balance the position of each method in every block. */
        if (r % VARIANTS == 0) shuffle(variants, VARIANTS);
        shuffle(order, FIXTURES);
        for (unsigned j = 0; j < VARIANTS; ++j) {
            unsigned v = variants[(j + r) % VARIANTS];
            struct call *c = &calls[v];
            int passed = 0;
            uint64_t start = ns();
            for (unsigned i = 0; i < FIXTURES; ++i) {
                c->input = &inputs[order[i]];
                passed += verify(c);
            }
            uint64_t stop = ns();
            require(passed == FIXTURES && stop > start, "invalid timing batch");
            check_guards(c);
            printf("%u,%s,%u,%u,%u,%" PRIu64 ",%zu,%zu\n", LEVEL, names[v], r, j,
                   FIXTURES, stop - start, peak[v], c->len);
        }
    }
    for (unsigned v = 1; v < VARIANTS; ++v) free(calls[v].workspace - GUARD);
    return fflush(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
