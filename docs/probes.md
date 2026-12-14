# Testing a four-way sampler with 27 public inputs

The question is whether a fixed batching rule uses the same number of four-way Keccak calls on a matrix and its transpose, **for every possible sequence of rejection depths**. A direct test seems to require unbounded inputs. Two fourth-block requests at a time suffice.

| ML-KEM | Fixed layouts | Invariant layouts | Compact probes | Full probes | Fewest full-suite mismatches for any asymmetric layout |
| --- | ---: | ---: | ---: | ---: | ---: |
| 768 | 35 | 3 | 3 | 12 | 6 |
| 1024 | 2,627,625 | 1,125 | 24 | 54 | 6 |

The [CSV](../vectors/transpose.csv) contains all 66 inputs. Filter on `compact=1` for the 27-input test. Each input is a real SHAKE instance. Each test requires two expansions of the **same** public seed, one in each orientation. The result is one bit indicating unequal four-way call counts. A single mismatch demonstrates asymmetry. Zero mismatches certify invariance under the assumptions below.

## Try a layout

Use a character for each group and a string for each row. Equal characters identify entries executed together. The last entry of the 3 by 3 matrix gets its own character.

```sh
python3 scripts/layout.py AAAA BBBB CCCC DDDD
python3 scripts/layout.py AABB AABB CCDD CCDD
python3 scripts/layout.py AAA ABB BBC
python3 scripts/layout.py AAB AAB BBC
```

The first layout puts each row in one batch. Its first compact witness is counter 1091. Entries (0,0) and (0,3) need a fourth block. They share the first row but occupy different columns. The result is 13 calls for the matrix and 14 for its transpose. The second layout uses square tiles and has equal costs on every input. This demo uses only Python and checks the witness with hashlib.

## Model and proof

Assume one fixed partition of the output positions into disjoint sets of four, each executing through its slowest stream. For ML-KEM-768 position 8 is processed separately. Use the same partition in both orientations. Count logical four-way permutation calls for matrix expansion alone. Each complete batch costs the maximum of its member depths. The scalar singleton maps to itself.

With all depths three except positions $a,b$ of depth four, the cost is three times the batch count, plus one if the pair shares a batch or two otherwise. Let $T$ be transpose and $E(a,b)$ indicate membership in a common batch. A probe reports

$$E(a,b) \oplus E(Ta,Tb).$$

The full collection of zero outcomes means transpose preserves the equivalence relation, hence permutes whole groups. Reindexing the sum of maxima proves equality for arbitrary depths. Conversely, any pair for which the relation changes is a witness. This is the [batching criterion](geometry.md).

The pair and its transpose give the same test bit. Fixed pairs always give zero. For dimension four there are 120 unordered pairs. Six pairs of diagonals and six pairs exchanged internally by transpose are fixed, leaving 54 orbits of size two. In dimension three the eight batched positions give 28 pairs with four fixed, leaving 12 orbits. Dimension two needs no probes because there is only one batch.

The compact tests retain only a subset of these orbits. [The C census](../scripts/census.c) visits every unlabeled partition exactly once by placing the smallest free position in the next batch and choosing its three partners in increasing order. It compares the compact and full decisions against an independent comparison of transposed sets of positions. Both agree on every partition. [The minimum-size calculation](minimum.md) addresses the converse question of how many pair probes are necessary.

## Why the full suite tolerates two wrong answers

Compare the original partition with its transposed image. If they differ, at least two original groups split across new groups. Otherwise all unchanged groups force the last group. Each split group loses at least three of its six internal pairs, with equality for a split into three and one. At least six pairs are lost. There are equally many gained pairs because the partitions have the same group sizes. Transpose exchanges one lost pair with one gained pair, so at least six distinct tests report a difference. The census attains six in both dimensions.

With all full-suite outcomes available, classify the layout as asymmetric when at least three observations differ. This tolerates any two incorrect binary outcomes. With accurate observations, any five probes can be omitted. These statements concern the binary decision only. In particular, they do not guarantee recovery of the partition or correction of raw timings.

## Independent counts of invariant partitions

Transpose on 16 entries fixes four points and exchanges six pairs. A fixed batch consists of four fixed points, two fixed points and a pair, or two pairs. Two batches exchanged with each other use four pairs, with one member of each pair in each batch.

* If all batches are fixed, grouping the four fixed points together leaves 15 matchings of the six pairs. Splitting those points two and two gives three ways to split, 30 ways to assign a pair to each half, and three matchings for the remaining four pairs. This gives 285 layouts.
* If two batches are exchanged, choose four of the six pairs and orient them in eight ways up to swapping the batches. The remaining four fixed points and two pairs form two fixed batches in seven ways. This gives 840 layouts. A second exchange would require eight pairs.

The sum is 1,125. For the eight batched positions of dimension three the two fixed points must stay together. One of the three exchanged pairs joins them, giving three layouts.

## Reproduce and adapt

```sh
make probes
python3 scripts/probes.py --generate --csv build/regenerated.csv
cmp vectors/transpose.csv build/regenerated.csv
```

For each dimension, encode successive counters from zero into 32 little-endian bytes as a synthetic key generation input d. Append one byte k and take the first 32 bytes of SHA3-512 as rho. The generator keeps the first occurrence of each target pair in lexicographic orbit order. It needs counters through 39,477 and 89,076 respectively. These are public test inputs and must never be used as private keys.

The CSV gives the dimension, two zero-based row-major positions, counter, seed in hex, compact membership, row-major counts in both orders and a tiled count common to both. The positions always refer to the original matrix. The Python checker independently derives all coefficients, depths and expected schedules. Both the portable and dispatched C builds must agree. The optional [mlkem-native test](../tests/native/README.md) additionally instruments the upstream generator.

A library can use these seeds directly at its public matrix interface. Instrument four-way permutation calls around that operation alone. The result does not apply to adaptive packing, input caching, different partitions depending on orientation, speculative extra work, or elapsed time. Changing the cost under transpose is compatible with correct FIPS 203 output.

## Use the compact inputs in another C project

Copy [transpose.h](../vectors/transpose.h) alone. It depends only on `stdint.h`. The 27 records occupy 999 bytes on the tested host. Each record contains k, the two slow entry indices, the two expected row-major counts, and 32 bytes of rho. The [example consumer](../tests/test_probes.c) demonstrates the comparison.

```c
#include "transpose.h"

/* Supply this function from the implementation being tested. */
extern uint32_t count_x4(unsigned k, const uint8_t rho[32], unsigned transposed);

unsigned count_differences(unsigned k)
{
    unsigned mismatches = 0;
    for (unsigned i = 0; i < LAT_PROBE_COUNT; ++i) {
        const lat_probe *p = &lat_probes[i];
        if (p->k == k) {
            uint32_t a = count_x4(k, p->rho, 0);
            uint32_t at = count_x4(k, p->rho, 1);
            mismatches += a != at;
        }
    }
    return mismatches;
}
```

Call this only for k equal to three or four. Failed expansions must abort the experiment. For contiguous batches expect one mismatch at k equal to three and ten at k equal to four. The two tile schedules give zero. Run `make probe-header` to regenerate the header in the build directory, compare it byte for byte and replay the C example.
