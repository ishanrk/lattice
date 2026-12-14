#include "lattice/tiny.h"

extern const uint8_t public_key[2592];
extern const uint8_t signature[4627];
extern const uint8_t payload[128 * 1024];

static const uint8_t context[] = "lattice-firmware-v1";
static const lat_tiny_request request = {
    .level = 87,
    .pk = public_key, .pklen = sizeof public_key,
    .sig = signature, .siglen = sizeof signature,
    .msg = payload, .msglen = sizeof payload,
    .ctx = context, .ctxlen = sizeof context - 1,
    .mode = LAT_TINY_MINIMAL
};

/* No startup copy or zeroing is needed. The verifier initializes its scratch. */
__attribute__((section(".workspace")))
static uint64_t workspace[LAT_TINY_MINIMAL_BYTES / sizeof(uint64_t)];

int verify_image(void)
{
    return lat_tiny_check(&request, workspace, sizeof workspace);
}
