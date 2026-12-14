# ML-KEM matrix checks on published keys

**One key changes the cost of four-way sampling when the output order changes.** For ML-KEM-1024, test case 2 at index 477098591 needs 54 useful SHAKE128 blocks in either order. A row-major pass issues 16 four-way permutations. A row-major pass over the transpose issues 15. Both process the same 2,580 three-byte groups.

## What changes on that key

The table gives the number of blocks each polynomial needs. A four-way batch keeps going until its last stream finishes.

| Row | Column 0 | Column 1 | Column 2 | Column 3 | Row maximum |
|---|---:|---:|---:|---:|---:|
| 0 | 4 | 4 | 4 | 3 | 4 |
| 1 | 4 | 3 | 3 | 3 | 4 |
| 2 | 4 | 3 | 3 | 3 | 4 |
| 3 | 3 | 3 | 4 | 3 | 4 |
| **Column maximum** | **4** | **4** | **4** | **3** | |

All four rows need a fourth block. Only three columns do. The unused capacity is 10 lane blocks in the first order and 6 in the second. A 2 by 2 tile schedule needs 16 four-way calls in either order. Packing the six unfinished streams after the third block needs one additional four-way call and two scalar calls, for 13 four-way and two scalar calls overall.

## Comparison across the three published sets

Each cell for a batched policy lists **four-way calls + scalar calls**. The useful block count equals the scalar policy's call count. A and AT refer to row-major expansions of the matrix and its transpose. The tier 1 case is the second test case in each set.

| Parameter set and order | Useful blocks | Lockstep | Packed | Tiled |
|---|---:|---:|---:|---:|
| ML-KEM-512, both | 16 | 4 + 0 | 4 + 0 | 4 + 0 |
| ML-KEM-768, both | 32 | 8 + 4 | 7 + 4 | 8 + 4 |
| ML-KEM-1024, A | 54 | 16 + 0 | 13 + 2 | 16 + 0 |
| ML-KEM-1024, AT | 54 | 15 + 0 | 13 + 2 | 16 + 0 |

The following totals cover just the published average subsets. Both orders give the same counts for every key in these subsets.

| Parameter set | Keys | Useful blocks | Lockstep | Packed | Tiled |
|---|---:|---:|---:|---:|---:|
| ML-KEM-512 | 30 | 361 | 91 + 0 | 90 + 1 | 91 + 0 |
| ML-KEM-768 | 40 | 1,083 | 243 + 120 | 240 + 123 | 243 + 120 |
| ML-KEM-1024 | 15 | 722 | 182 + 0 | 180 + 2 | 182 + 0 |

The corpus deliberately selects best, average and rare cases. The one observed difference among 91 keys cannot estimate the probability for a random key. A useful-block budget alone cannot predict the number of vector calls. Call counts also omit packing, memory traffic, and the relative costs of scalar and vector permutations. Measuring cycles requires a separate timing experiment.

## A separate ML-KEM-768 example

None of the 42 published ML-KEM-768 keys changes the lockstep count under transpose. A separate test uses the integer 2340 as a 32-byte little-endian key generation input `d`. In row order, the iteration counts are `163 154 159 160 159 160 169 170 161`. Entries 6 and 7 need a fourth block. They share a batch in A and belong to different batches in AT. Lockstep therefore uses seven and eight four-way calls respectively, plus three scalar calls in both orders. Tiling uses seven four-way and three scalar calls in both orders.

**Probability of this kind of difference.** Index the nine entries from 0 in row order. Entry 8 always runs alone. Under transpose the other two batches exchange positions 2 and 6, leaving the triples $\{0,1,3\}$ and $\{4,5,7\}$ in their original batches. Call an entry slow if it needs a fourth block. The number of batches needing a refill changes exactly when both conditions hold.

1. Exactly one of positions 2 and 6 is slow.
2. Exactly one of the two triples contains any slow entry.

In this case the exchange moves a slow stream between a batch that already needs a refill and one that would otherwise finish. In every other case the number of batches needing a refill stays fixed.

Under the [independent stream assumption](geometry.md), let $p=p_3$ be the probability an entry needs more than three blocks. The two conditions involve disjoint sets of streams. Multiplying their probabilities gives

$$2p(1-p)\cdot 2(1-p)^3[1-(1-p)^3] = 4p(1-p)^4[1-(1-p)^3].$$

This is about **0.000798144741**, or one in 1,253 fresh matrices. A later refill can affect the comparison only if one of the eight grouped entries needs a fifth block. The resulting absolute error for the full count is at most $8p_4 < 1.78\cdot 10^{-31}$. Enumeration of the 256 first-refill patterns gives 12, 12 and 4 mismatches with two, three and four slow entries respectively, and none at any other weight.

## Reproduce

Use the three `published/*-keyGen.json` files at [BTVG-MLKEM revision 0cfbfff](https://github.com/sebastien-riou/BTVG-MLKEM/tree/0cfbfffaf230fd088ed67ff3b536bd97ebae8c40/published). The script verifies SHA-256 over each entire file before parsing it. Only those files are read from the checkout. No generator, network connection or third-party Python package is required. From this project's root, set `BTVG` to the checkout path and `LIB` to the shared library exporting `lat_matrix`.

```sh
python3 scripts/check_corpus.py --repo "$BTVG" --lib "$LIB" --csv corpus.csv
python3 tests/test_corpus.py --lib "$LIB"
```

For a check of the published annotations alone, replace `--lib "$LIB"` with `--reference-only`. The CSV is optional. Its 182 rows include the per-entry block counts, maxima for each vector group and all four schedules' work counters. A refill is one scalar or four-way call after the initial three calls for a stream or group. For ML-KEM-768, entry 8 is handled separately as a scalar stream.

The script derives the test seeds from each index according to the [corpus specification](https://github.com/sebastien-riou/BTVG-MLKEM/blob/0cfbfffaf230fd088ed67ff3b536bd97ebae8c40/SPEC.md). It then uses Python's `hashlib` to perform the matrix steps of [FIPS 203, Algorithms 13 and 7](https://doi.org/10.6028/NIST.FIPS.203).

1. Compute the first 32 bytes of SHA3-512 over `d` followed by the dimension as one byte. Check this seed against the end of the published encapsulation key.
2. Expand each entry in both orders with SHAKE128, accepting 12-bit values below 3329 until 256 coefficients are present. Compare the number of three-byte groups against each entry's annotation and check the published totals. A 168-byte SHAKE128 block contains 56 groups.
3. In library mode, compare all 1,556 reference polynomials in both orders combined against all four policies. This checks 728 C calls, 1,593,344 coefficient values and the work counters.

The second command includes eight C calls on the separate ML-KEM-768 example, the 256-pattern enumeration and a synthetic fifth-block test of the Python reference. This verifies matrix generation only. No entry in the published sets needs a fifth block, so these vectors alone do not exercise deeper refills in the library.
