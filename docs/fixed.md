# Provisioning a fixed verification key

Use this mode when the verifier can read a permanent public key from trusted flash. The host computes the matrix once. The device then needs a single 200-byte SHAKE state and 68 bytes of challenge data, rounded up to **272 bytes** of workspace. It stores no polynomial in SRAM. The [reset demo](../examples/firmware/README.md) measured another 200 bytes of stack on the emulated Cortex-M4.

## Produce and check the image

Start with a trusted raw ML-DSA public key. These commands use Python 3.10 or later and its standard library.

```sh
python3 scripts/compile_key.py 87 public.bin fixed.bin
python3 scripts/check_key.py 87 public.bin fixed.bin
```

Provision **the entire checked image** with the same integrity protection as the original key. Keep the original raw key as the independent input to the checker. An image received alongside a signature from an untrusted source cannot establish trust. When the key changes, regenerate and revalidate the image.

| Level | Raw key | Matrix entries | Compiled image |
| --- | ---: | ---: | ---: |
| 44 | 1,312 B | 16 | 17,704 B |
| 65 | 1,952 B | 30 | 32,680 B |
| 87 | 2,592 B | 56 | 59,944 B |

The eight-byte header is ASCII `LFK1`, the numerical level in one byte and three zero bytes. The exact original key follows. The matrix follows in row-major order. Each entry contains 256 little-endian 32-bit canonical residues in order of increasing degree. There is no Montgomery scaling.

## Device API

```c
#include "lattice/fixed.h"

int verify_release(const lat_fixed_request *image)
{
    _Alignas(8) uint64_t workspace[LAT_FIXED_BYTES / sizeof(uint64_t)];
    return lat_fixed_verify(image, workspace, sizeof workspace) == 1;
}
```

The [reset example](../examples/firmware/verify.c) uses a separate linker section for the workspace and a read-only request. The example above uses automatic storage, so the workspace is part of the caller's stack. The size of that stack depends on the build. Keep all inputs unchanged throughout the call. Only a return value of 1 from the library accepts a signature. The device checks the format and length of the image. Its contents are trusted after provisioning.

## Why checking the image suffices

The [compiler](../scripts/compile_key.py) expands the public matrix with SHAKE128, then computes inverse transforms. The [independent checker](../scripts/check_key.py) uses a separate rejection sampler and Horner evaluation. It never calls the compiler's inverse transform.

Let $q=8380417$ and $x_j=1753^{2\,\mathrm{rev}_8(j)+1}$ in $\mathbb F_q$. The 256 points are distinct roots of $X^{256}+1$. For each image polynomial $a$, the checker requires $a(x_j)=\widehat A_j$ at every index, where the right side is sampled from the original key. The difference between two polynomials that satisfy these checks has degree below 256 and 256 distinct roots. It must vanish. Canonical encoding and byte comparison of the raw key therefore determine the entire image uniquely.

The [last-evaluation test](../tests/test_check_key.py) adds $\sum_{i=0}^{255}(1753X)^i$ to the last matrix entry. At every evaluation point except $1753^{-1}$ this is a vanishing geometric series. At $1753^{-1}$ it is 256. For ML-DSA-87 the first 14,335 evaluations still match. The very last comparison must fail.

## Computing without an accumulator array

For each output position $i$, [fixed_product](../src/fixed.c) computes a scalar negacyclic dot product. If $a_c$ denotes the current row's column $c$, the coefficient of $X^i$ in the product sum is

$$\sum_c\sum_{j=0}^{255}(-1)^{[j>i]}a_{c,(i-j)\bmod 256}\,z_{c,j}\pmod q.$$

The sign accounts for $X^{256}=-1$. Evaluation at the checked roots turns the product into the pointwise matrix product from FIPS 204. The formula thus gives the same coefficients as inverse transforming the spectral result. It rereads the response from the signature, trades work for RAM and lets the verifier hash the high parts immediately in order.

There are at most $7\cdot256$ terms, each below $2^{24}\cdot2^{19}$ in magnitude, so the signed sum has magnitude below $2^{54}$. Adding $q2^{32}$ produces a positive value below $2^{56}$. The code uses unsigned arithmetic for this addition. It reduces one further byte at a time. Since $256q<2^{31}$, every intermediate remainder step fits a 32-bit word.

SampleInBall finishes before the transcript begins. The same Keccak state then serves for hashing the public key, the message representative and the high parts. The first 64 bytes of each of the first two digests are exactly the prefix of the next hash. Clearing lanes 8 through 24 and continuing at byte 64 avoids an extra digest buffer.

## Tests

Run `make fixed` for the offline compiler, checker and verifier tests. After obtaining the [pinned external vectors](tiny-tests.md), run

```sh
python3 tests/replay_fixed.py --vectors build/acvp --repo ../wycheproof --openssl
```

All 45 applicable NIST cases and 631 Wycheproof cases matched. Twelve malformed raw keys failed at compilation. The C verifier handled the other 664 cases. The optional OpenSSL check covered all 649 cases with accepted key lengths and contexts at most 255 bytes.
