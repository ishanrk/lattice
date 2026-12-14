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
#include "lattice/fixed.h"
#include "sign.h"
#include "cases.h"

enum {
    FIXED_KEY = 4, VARIANTS, STACK = 256 * 1024, GUARD = 16,
    IMAGE_BYTES = LEVEL == 44 ? LAT_FIXED_44_KEY_BYTES :
                  LEVEL == 65 ? LAT_FIXED_65_KEY_BYTES : LAT_FIXED_87_KEY_BYTES
};
static const char *const names[] = {"reference", "compact", "minimal", "fast", "fixed"};
struct specimen {
    const struct fixture *record;
    const uint8_t *image;
};
struct call {
    const struct specimen *input;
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

/* Keep the request local to the fixed-key path, so its stack footprint
 * cannot inflate the other measurements. Include all outgoing arguments. */
__attribute__((noinline))
static int verify_fixed(void *arg)
{
    const struct call *c = arg;
    const struct fixture *f = c->input->record;
    static const uint8_t empty[] = {0};
    const lat_fixed_request req = {
        .key = c->input->image, .keylen = IMAGE_BYTES,
        .sig = f->sig, .siglen = sizeof(f->sig),
        .msg = f->msg, .msglen = sizeof(f->msg),
        .ctx = empty, .ctxlen = 0
    };
    return lat_fixed_verify(&req, c->workspace, c->len);
}

__attribute__((noinline))
static int verify(void *arg)
{
    const struct call *c = arg;
    const struct fixture *f = c->input->record;
    if (c->variant == FIXED_KEY) return verify_fixed(arg);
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
    require(rounds && !(rounds % VARIANTS), "expected a positive multiple of 5 rounds");
    /* One read-only mapping for the public records followed by their images. */
    const size_t bytes = FIXTURES * (sizeof(struct fixture) + IMAGE_BYTES);
    uint8_t *data = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(data != MAP_FAILED, "input mapping failed");
    require(fread(data, bytes, 1, stdin) == 1 && fgetc(stdin) == EOF &&
            !ferror(stdin), "bad fixture file");
    require(!mprotect(data, bytes, PROT_READ), "cannot protect fixture mapping");
    struct specimen inputs[FIXTURES];
    for (unsigned i = 0; i < FIXTURES; ++i) {
        inputs[i].record = (const struct fixture *)(data + i * sizeof(struct fixture));
        inputs[i].image = data + FIXTURES * sizeof(struct fixture) + i * IMAGE_BYTES;
        require(!memcmp(inputs[i].record->pk, inputs[i].image + 8, CRYPTO_PUBLICKEYBYTES),
                "key image does not match public key");
    }
    struct fixture altered = *inputs[0].record;
    altered.msg[0] ^= 1;
    const struct specimen wrong = {&altered, inputs[0].image};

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
            c->len = v == FIXED_KEY ? LAT_FIXED_BYTES : lat_tiny_workspace(v - 1);
            require(c->len && c->len <= SIZE_MAX - 2 * GUARD, "bad workspace size");
            uint8_t *buf = malloc(c->len + 2 * GUARD);
            require(buf && (uintptr_t)buf % 8 == 0, "workspace allocation failed");
            memset(buf, 0xc3, c->len + 2 * GUARD);
            c->workspace = buf + GUARD;
        }

        c->input = &wrong;
        require(verify(c) == 0, "changed message accepted or API error");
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
        /* Five rotations balance the position of each method in every block. */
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
            printf("%u,%s,%u,%u,%u,%" PRIu64 ",%zu,%zu,%u\n", LEVEL, names[v], r, j,
                   FIXTURES, stop - start, peak[v], c->len,
                   (unsigned)(v == FIXED_KEY ? IMAGE_BYTES : CRYPTO_PUBLICKEYBYTES));
        }
    }
    for (unsigned v = 1; v < VARIANTS; ++v) free(calls[v].workspace - GUARD);
    require(!munmap(data, bytes), "input cleanup failed");
    return fflush(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
