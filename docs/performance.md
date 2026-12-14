# Measuring public matrix expansion

On one Intel Xeon host, the largest repeatable improvement came from vectorizing both SHAKE128 and the filter that keeps coefficients below 3329. Packing unfinished streams helped on one deliberately expensive public matrix. The ordinary corpus showed no consistent advantage for packing or tiling over lockstep.

These timings cover `lat_matrix` only. All baselines come from this repository. They measure neither a full ML-KEM operation nor a comparison with another implementation.

## Ordinary inputs

Each cell gives the median CPU time in microseconds per matrix across 51 batches. Each batch uses the same 256 deterministic public seeds in a shuffled order. Lower is faster.

| ML-KEM | Matrix | Portable scalar | Scalar with vector filter | Lockstep with C filter | Lockstep | Packed | Tiled |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | A | 8.405 | 5.221 | 5.285 | 2.059 | 2.140 | 2.051 |
| 512 | Aᵀ | 8.341 | 5.116 | 5.220 | 2.079 | 2.033 | 2.115 |
| 768 | A | 18.383 | 11.695 | 12.412 | 5.604 | 5.560 | 5.531 |
| 768 | Aᵀ | 18.846 | 11.650 | 12.508 | 5.552 | 5.481 | 5.483 |
| 1024 | A | 34.791 | 21.103 | 20.762 | 8.557 | 8.823 | 8.716 |
| 1024 | Aᵀ | 34.310 | 20.640 | 20.551 | 8.842 | 8.870 | 8.961 |

The three rightmost columns use AVX2 for four streams and AVX-512 VBMI2 for the coefficient filter. The scalar schedule always uses single-stream SHAKE. To isolate the filter's contribution, compare the two lockstep columns. They use the same SHAKE implementation. For ML-KEM-1024 in orientation A, the median paired time ratio of the C filter build to the vector filter build was 2.45 in the first run and 2.51 in the repeat.

The differences between scheduling policies were much smaller. For that same workload the median paired ratio of packed time to lockstep time changed from 1.020 to 0.984 between runs. Tiling guarantees [equal permutation counts under transpose](geometry.md), which does not guarantee equal cycle counts.

## A key with six fourth-block requests

The [BTVG-MLKEM tier 1 case](https://github.com/sebastien-riou/BTVG-MLKEM/blob/0cfbfffaf230fd088ed67ff3b536bd97ebae8c40/published/mlkem1024-n17-hFD044788-keyGen.json) has search index 477098591. Its six unfinished entries touch four rows and three columns. A row-major implementation therefore issues one fewer four-way permutation after transposition. Packing combines four unfinished entries and finishes two individually.

| Matrix | Schedule | Four-way calls | Scalar calls | Q1 (µs) | Median (µs) | Q3 (µs) | Repeat median (µs) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | Lockstep | 16 | 0 | 11.072 | 11.579 | 12.215 | 10.859 |
| A | Packed | 13 | 2 | 9.736 | 9.950 | 10.385 | 10.075 |
| A | Tiled | 16 | 0 | 11.091 | 11.493 | 12.002 | 10.804 |
| Aᵀ | Lockstep | 15 | 0 | 10.234 | 10.543 | 11.463 | 10.143 |
| Aᵀ | Packed | 13 | 2 | 9.777 | 10.137 | 10.553 | 9.970 |
| Aᵀ | Tiled | 16 | 0 | 10.837 | 11.346 | 11.854 | 10.850 |

On A the packed schedule took less CPU time in 47 of 51 paired batches and 43 of 51 on repeat. The median paired reductions were 13.5% and 10.2%. On Aᵀ the reductions were 3.2% and 2.2%, with only 29 of 51 repeat batches favoring packing. The second result is small relative to run-to-run variation.

Every batch for this case repeats the same key 256 times. Caches and branch predictors can adapt to it. The case measures a specific pattern and gives no estimate of worst-case time or the prevalence of slow keys.

## Reproduce

The driver requires little-endian Linux, Python 3.10 or later and a C11 compiler. It generates its inputs locally and builds three shared objects in a temporary directory. From the project root run

```sh
LAT_BENCH_CPU=6 python3 bench/run.py --rounds 51 --csv build/bench.csv
python3 bench/run.py --summarize bench/results/xeon-run1.csv
python3 bench/run.py --summarize bench/results/xeon-run2.csv
```

Omit `LAT_BENCH_CPU` to use the first CPU allowed by the process. Set `CC` to a compiler executable if needed. The script prints the actual backends. On systems without the relevant vector extensions several variants may use the same code.

* The host reported Intel Xeon Platinum 8573C, Linux 6.18.64 on x86-64 and Debian GCC 14.2.0. The process was pinned to logical CPU 6. This was a shared virtual machine without fixed clock frequencies or exclusive core access.
* The compiler flags were `-std=c11 -O3 -Wall -Wextra -Wpedantic -Werror` with `-fPIC -shared` for the libraries. The portable build defines `LAT_SHAKE4_FORCE_PORTABLE` and `LAT_NO_SIMD_FILTER`. The C filter comparison defines only `LAT_NO_SIMD_FILTER`.
* The ordinary seeds are successive 32-byte chunks of SHAKE256 applied to the ASCII string `lattice-matrix-benchmark-v1`. The tier 1 seed is the last 32 bytes of the published encapsulation key. The Python reference implements [FIPS 203, Algorithm 7](https://doi.org/10.6028/NIST.FIPS.203) with `hashlib`. It checks a pinned SHA-256 digest of the ordered inputs and reference outputs. Before timing, the C driver checks every coefficient of every variant against that reference.
* Three warmup rounds precede 51 measured rounds. Each round shuffles the eight workloads and independently shuffles the six variants within each workload. All six see the same seed order within a round. Both runs use the same reproducible shuffle. A batch measures 256 calls into one reusable output buffer using `CLOCK_THREAD_CPUTIME_ID`. It includes function dispatch and loop overhead. Checks of all return codes and the last output occur after the timer stops. No outliers were removed.
* Each observation is the batch CPU time divided by 256. Quartiles use inclusive linear interpolation. Relative changes use the median of within-round ratios. Dividing the separate medians can give a different answer. The CSV columns `vector_total` and `scalar_total` sum logical calls across the indicated number of distinct input seeds during validation.

The [first run](../bench/results/xeon-run1.csv) and [repeat](../bench/results/xeon-run2.csv) contain 2,448 raw batch measurements each. The input and reference digest was `1e0f1105bb496b625d0f3e00574676d7c3e6d973538843a269d8eb16b58169a9`. The measured source digest, computed in the order specified by [the driver](../bench/run.py), was `b674de4fe9069156537b29fddc8539f2b6137b84633a60eda9ed11fc9739ffdf`.
