#ifdef FIXED_KEY_BYTES
#include "lattice/fixed.h"
_Static_assert(FIXED_KEY_BYTES == LAT_FIXED_87_KEY_BYTES, "bad compiled key size");
#define WORK_BYTES LAT_FIXED_BYTES
#define CHECK lat_fixed_verify
#else
#include "lattice/tiny.h"
#define WORK_BYTES LAT_TINY_MINIMAL_BYTES
#define CHECK lat_tiny_check
#endif

extern const uint8_t signature[4627];
extern const uint8_t payload[128 * 1024];

static const uint8_t context[] = "lattice-firmware-v1";
#ifdef FIXED_KEY_BYTES
extern const uint8_t public_key[FIXED_KEY_BYTES];
static const lat_fixed_request request = {
    .key = public_key, .keylen = sizeof public_key,
#else
extern const uint8_t public_key[2592];
static const lat_tiny_request request = {
    .level = 87,
    .pk = public_key, .pklen = sizeof public_key,
    .mode = LAT_TINY_MINIMAL,
#endif
    .sig = signature, .siglen = sizeof signature,
    .msg = payload, .msglen = sizeof payload,
    .ctx = context, .ctxlen = sizeof context - 1,
};

_Static_assert(WORK_BYTES % sizeof(uint64_t) == 0, "need whole workspace words");

/* No startup copy or zeroing is needed. The verifier initializes its scratch. */
__attribute__((section(".workspace")))
static uint64_t workspace[WORK_BYTES / sizeof(uint64_t)];

int verify_image(void)
{
    return CHECK(&request, workspace, sizeof workspace);
}
