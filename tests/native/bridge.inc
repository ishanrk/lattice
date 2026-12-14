/* Test-only adapter inside the temporary indcpa.c translation unit.
 * Keep the new matrix in the actual KEM path, and compare the independent
 * upstream matrix separately. Never substitute a reference value on failure.
 */
#include <stdio.h>
#include <stdlib.h>
#include "lattice/matrix.h"

unsigned replay_policy;
unsigned replay_calls[2];
uint8_t replay_trace[4][2];
static unsigned reference_permutations[2];

#if defined(REPLAY_AVX2) && !defined(MLK_FIPS202_X86_64_NEED_X4_AVX2)
#error "The AVX2 Keccak backend was not selected"
#endif
#if defined(REPLAY_AVX512) && !defined(MLK_FIPS202_X86_64_NEED_X4_AVX512)
#error "The AVX-512 Keccak backend was not selected"
#endif
#if (defined(REPLAY_AVX2) || defined(REPLAY_AVX512)) && !defined(MLK_USE_NATIVE_NTT_CUSTOM_ORDER)
#error "The native NTT ordering was not selected"
#endif

static void replay_fail(const char *why)
{
    fprintf(stderr, "ML-KEM-%d policy %u, %s\n",
            MLK_CONFIG_PARAMETER_SET, replay_policy, why);
    exit(EXIT_FAILURE);
}

MLK_INTERNAL_API
void mlk_gen_matrix(mlk_polymat *a, const uint8_t seed[MLKEM_SYMBYTES],
                    int transposed)
{
    uint16_t raw[MLKEM_K * MLKEM_K * MLKEM_N];
    mlk_polymat expected;

    if (transposed != 0 && transposed != 1)
        replay_fail("unexpected matrix orientation");
    unsigned call = replay_calls[0] + replay_calls[1];
    if (call >= 4)
        replay_fail("extra matrix call");
    ++replay_calls[transposed];
    if (lat_matrix(raw, seed, MLKEM_K, (unsigned)transposed, replay_policy, NULL))
        replay_fail("lat_matrix returned an error");

    /* The public matrix is already in NTT representation. Copy explicitly
     * so this test does not assume any struct padding or type aliasing.
     */
    for (unsigned row = 0; row < MLKEM_K; ++row)
        for (unsigned col = 0; col < MLKEM_K; ++col)
            for (unsigned n = 0; n < MLKEM_N; ++n) {
                uint16_t x = raw[(row * MLKEM_K + col) * MLKEM_N + n];
                if (x >= MLKEM_Q)
                    replay_fail("matrix coefficient out of range");
                a->vec[row].vec[col].coeffs[n] = (int16_t)x;
            }
    mlk_polymat_permute_bitrev_to_custom(a);

    /* Snapshot only calls inside the independent upstream expansion. */
    reference_permutations[0] = reference_permutations[1] = 0;
    replay_reference_matrix(&expected, seed, transposed);
    for (unsigned i = 0; i < 2; ++i) {
        if (reference_permutations[i] > UINT8_MAX)
            replay_fail("unexpected reference count on public corpus");
        replay_trace[call][i] = (uint8_t)reference_permutations[i];
    }
    for (unsigned row = 0; row < MLKEM_K; ++row)
        for (unsigned col = 0; col < MLKEM_K; ++col)
            for (unsigned n = 0; n < MLKEM_N; ++n)
                if (a->vec[row].vec[col].coeffs[n] != expected.vec[row].vec[col].coeffs[n])
                    replay_fail("coefficient mismatch with mlkem-native");
}

/* A probe supplies only rho. Compare the tiled output to the upstream
 * generator in each orientation without constructing a full key pair. */
void replay_matrix_pair(const uint8_t rho[MLKEM_SYMBYTES])
{
    mlk_polymat a;
    replay_policy = LAT_TILED;
    mlk_gen_matrix(&a, rho, 0);
    mlk_gen_matrix(&a, rho, 1);
}
