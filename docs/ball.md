# Sampling a sparse ML-DSA challenge

[Algorithm 29 of FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) selects a signed challenge polynomial of degree below 256. This implementation runs the shuffle directly on two 256-bit planes. A set bit in `support` marks a nonzero coefficient. A set bit in `negative` changes its value from +1 to −1. The representation occupies 64 bytes for every parameter set. This is the size of the polynomial alone. The SHAKE state, a small feed buffer and the shuffle counters are separate.

| Parameter set | Challenge seed bytes | Nonzero coefficients |
| --- | ---: | ---: |
| ML-DSA-44 | 32 | 39 |
| ML-DSA-65 | 48 | 49 |
| ML-DSA-87 | 64 | 60 |

## Using the sampler

```c
#include "lattice/ball.h"

int example(const uint8_t seed[48], const int16_t a[256], int32_t out[256])
{
    lat_ball c;
    size_t bytes;
    if (lat_sample_in_ball(&c, seed, 48, &bytes) != 0)
        return -1;
    return lat_ball_mul(out, &c, a);
}
```

The optional byte count includes the first eight bytes of signs and all rejected position draws. The wrapper squeezes in eight-byte chunks. Because eight divides SHAKE256's 136-byte rate, read-ahead never causes a superfluous permutation. No code truncates the tail at the first rate block.

For testing arbitrary streams, initialize a `lat_ball_stream` with `lat_ball_init`, then pass successive SHAKE output chunks to `lat_ball_feed`. Zero means more input is needed, one means that `value` is complete, and −1 indicates invalid arguments. The `used` argument reports how much of each chunk was consumed. A partial state includes every consumed sign bit and every accepted placement. An empty feed preserves it. A completed state consumes no further input. No fixed rejection cap is imposed.

## Correctness

Interpret position $j$ as $c_j=S_j-2N_j$, where $S$ is the support plane, $N$ is the negative plane and $N_j\le S_j$. Initially both planes vanish. At the start of iteration $i$, positions $i$ and above are zero. A rejected byte changes neither plane nor the sign cursor. For an accepted $j\le i$, the implementation first copies the old pair of bits at $j$ to the empty position $i$. It then stores a support bit and the next sign bit at $j$.

When $j=i$ the copied pair is zero and the final write inserts exactly one coefficient. When $j<i$, a previous nonzero at $j$ moves to $i$ if present. In either case the support grows by exactly one, both assignments agree with the dense shuffle, and $N_j\le S_j$ continues to hold everywhere. Induction proves equality for every terminating stream, independently of any random-oracle assumption.

For the distributional statement, assume independent uniform XOF bytes. Rejection makes each accepted $j$ uniform on $0,\ldots,i$. Imagine labeling the inserted coefficients by insertion order. There are $256!/(256-\tau)!$ possible placement histories, all equiprobable. Each labeled output determines one history. Undo a step by finding the position of the most recent label, restoring its old value from position $i$ when distinct, and clearing position $i$. Removing labels leaves $\tau!$ histories per support, so the support is uniform. Independent sign bits give each signed polynomial probability $1/(2^\tau\binom{256}{\tau})$.

## A product without a dense challenge

For a coefficient $sX^j$ with $s$ equal to +1 or −1, multiplying by $a$ is a signed rotation. Contributions wrapping through degree 256 change sign because $X^{256}=-1$. Two contiguous loops implement the two ranges. The multiply accepts any signed 16-bit input and produces integer coefficients before modular reduction. Each output receives at most 60 summands of magnitude at most 32,768. Every partial sum is therefore bounded in magnitude by 1,966,080 and fits in signed 32 bits. Validation rejects sign bits outside the support and weights outside the table before writing any output.

The sampler and product use data-dependent indices and iteration counts. They are intended for experiments on public challenges. The code makes no claim about leakage resistance or suitability for signing with private inputs.

## Checks

Run `python3 tests/test_ball.py build/liblattice.so`. Tests include 609 challenges compared with a dense Python implementation using hashlib, all 256 next-byte choices at each of the 60 insertion positions on a collision-heavy prefix, every two-way split of streams with more than two blocks of rejections, and independent polynomial convolution. The signed minimum input case reaches the exact magnitude bound above.
