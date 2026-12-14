# Lattice sampling

**Can transposing an ML-KEM matrix change the number of four-way Keccak calls?** For ML-KEM-1024, 24 public inputs settle that question for every fixed four-way layout, even when rejection sampling can run arbitrarily long.

A matrix entry normally takes three SHAKE128 blocks. If exactly two entries need a fourth block, they cost one extra call when batched together and two when batched separately. The example below comes from [counter 1091](vectors/transpose.csv). Transposing the matrix separates the entries that need a refill.

![Counter 1091. Row batches take 13 four-way calls for A and 14 for its transpose. Two by two tiles take 14 in either order.](docs/layout.svg)

## Try your own layout

Give each batch a letter and each row a string. These commands need only Python 3.10 or later.

```sh
python3 scripts/layout.py AAAA BBBB CCCC DDDD
python3 scripts/layout.py AABB AABB CCDD CCDD
```

The first command returns a public matrix seed and the two call counts. The second verifies that transposing the matrix permutes whole batches. This condition is necessary and sufficient for equal counts at every depth.

## The smallest complete test sets

Assume a fixed partition of the output into four-way groups. Each group runs until its last stream finishes. Observe one bit per test, whether the counts differ between orientations. With exactly two fourth-block requests and all other entries finishing in three blocks, the following sizes are optimal.

| Parameter set | Layouts checked | Invariant layouts | Minimum tests | Tests with redundancy |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 | 35 | 3 | **3** | 12 |
| ML-KEM-1024 | 2,627,625 | 1,125 | **24** | 54 |

ML-KEM-768 keeps the last entry scalar. ML-KEM-512 has only one group. The [proof of minimality](docs/minimum.md) reduces the lower bound to a hitting set problem. Two independent C enumerations verify the upper bound. The larger sets tolerate any five missing observations per parameter set.

* **Use the vectors** with the [standalone C header](vectors/transpose.h) or [complete CSV](vectors/transpose.csv). The compact records occupy 999 bytes on the tested host. [Integration example](docs/probes.md#use-the-compact-inputs-in-another-c-project).
* **Reproduce the result** with `make probes`. It checks every layout, replays the public inputs, and runs the lower-bound search. [Definitions and assumptions](docs/probes.md).
* **Check a real implementation** with the [mlkem-native adapter](tests/native/README.md). Upstream v2.1.0 used unequal counts on 11 of the 27 compact examples. The tiled sampler gave identical coefficients to upstream and equal counts on every example. Different counts are compatible with correct output.

## Sampling and hashing

The C11 library implements streaming SHAKE128 and SHAKE256, four-way AVX2 Keccak, runtime selection of an AVX-512 VBMI2 rejection filter, and portable C fallbacks. It has no external cryptographic dependency.

| Component | What to inspect |
| --- | --- |
| [ML-KEM matrix expansion](include/lattice/matrix.h) | Scalar, row-major, tiled and packed schedules. The packed schedule resumes up to four unfinished SHAKE states together and finishes remaining streams individually. |
| [Keccak round equivalence](docs/keccak.md) | A symbolic check of all 1,600 Boolean output polynomials against FIPS 202. A second check executes the compiled scalar and AVX2 rounds on all inputs of weight at most two, including every pair across streams. |
| [ML-DSA challenge sampling](docs/ball.md) | SampleInBall shuffles two bit planes directly, producing a 64-byte signed polynomial. The library also computes its exact negacyclic product with a signed 16-bit polynomial. |
| [Exact sampler tails](docs/probabilities.md) | An integer recurrence computes byte budgets and SHAKE block distributions for SampleNTT, SampleInBall, RejNTTPoly and RejBoundedPoly. |

## Why measure the grouping?

[Sébastien Riou's BTVG-MLKEM](https://github.com/sebastien-riou/BTVG-MLKEM) records the work of each matrix entry and explains why four-way implementations can assign different costs to equal block totals. The experiments here use the [mlkem-native version benchmarked by PQShield in December 2026](https://pqshield.github.io/nist-sigs-zoo/schemes/ml-kem/).

One [published ML-KEM-1024 matrix](docs/corpus.md) needs 54 useful blocks in either orientation. Its six refills touch four rows and three columns.

| Schedule | Matrix | Transpose |
| --- | --- | --- |
| Row-major | 16 four-way calls | 15 four-way calls |
| Tiled | 16 four-way calls | 16 four-way calls |
| Packed | 13 four-way and 2 scalar | 13 four-way and 2 scalar |

The [distribution calculation](docs/geometry.md) puts a first-refill difference at about one in 319 fresh ML-KEM-1024 matrices under an ideal independent-stream model. On the published matrix above, packing reduced median paired CPU time by 13.5% and 10.2% in two runs on one Xeon host. Ordinary inputs showed no consistent packing benefit. The [measurements and raw data](docs/performance.md) compare matrix expansion policies within this library.

## Build and test

Use a C11 compiler, GNU Make and Python 3.10 or later on Linux. The default suite runs offline with the Python standard library.

```sh
make -j2 test
make sanitize
make bench
```

Run `make prove` for the Keccak checks alone or `python3 scripts/tails.py --matrices` for the sampler distributions. The tests also cover all 16,777,216 three-byte decoder inputs, all 65,536 first-refill patterns at dimension four and synthetic streams up to 18 blocks deep.

If LeakSanitizer cannot run under a debugger, use `ASAN_OPTIONS=detect_leaks=0 make sanitize` to retain the address and undefined behavior checks.

Optional replays use separate pinned checkouts.

* [ML-KEM](tests/native/README.md) with `make corpus` and `make native` checks 91 published cases. Use `BACKEND=avx2` or `BACKEND=avx512` on supported hosts.
* [ML-DSA](docs/ball-replay.md) with `make dsa` checks 225 final accepted challenges using OpenSSL 3.5.

This is experimental code for public inputs. The fixed-layout theorem excludes adaptive scheduling and wall time. The Keccak argument covers a single round under the documented assumptions. No production security or standards certification is claimed.
