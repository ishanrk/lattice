# End-to-end ML-KEM checks

This optional Linux test runs the public matrix sampler inside [mlkem-native v2.1.0](https://github.com/pq-code-package/mlkem-native/tree/4d69d6b0358e678e3a694ea1bb8404a41770f68e). It uses 91 public test cases from [BTVG-MLKEM v0.0.6](https://github.com/sebastien-riou/BTVG-MLKEM/tree/0cfbfffaf230fd088ed67ff3b536bd97ebae8c40/published). Those JSON records carry generator version 0.0.2. The corpus contains 32 cases for ML-KEM-512, 42 for ML-KEM-768 and 17 for ML-KEM-1024.

## Run

Start at this project's root with Git, Python 3.10 or later, Make and a C11 compiler. The commands put both external checkouts next to this repository. If you already have them, pass the existing paths instead. The script reads pinned Git objects and leaves the checkouts untouched.

```sh
git clone --branch v2.1.0 --depth 1 https://github.com/pq-code-package/mlkem-native.git ../mlkem-native
git clone --branch v0.0.6 --depth 1 https://github.com/sebastien-riou/BTVG-MLKEM.git ../btvg
make build/liblattice.so
python3 tests/native/run.py --mlkem-native ../mlkem-native --btvg ../btvg
```

By default the upstream code uses its portable C backend. On a compatible x86-64 host, repeat the last command with `--backend avx2` or `--backend avx512`. The latter needs AVX2 and AVX-512F, VL and DQ. Both modes check that the upstream native NTT order was selected at compile time. These flags affect mlkem-native only. To test the sampler with vector acceleration disabled, build `make build/portable.so` and add `--library build/portable.so` to the Python command.

## What is checked

1. The script exports the upstream C sources to a temporary directory, renames the original matrix generator for comparison, then inserts a test adapter under its old name. The caller gets the matrix from `lat_matrix` in the requested orientation. The adapter checks each coefficient is below 3329, copies it into the upstream signed polynomial layout and applies the upstream NTT order conversion. It compares every coefficient to an independent expansion by the original function.
2. Every case exercises the scalar, lockstep, packed and tiled policies. For each policy, the test requires exactly one ordinary expansion for key generation, one transposed expansion for encapsulation and one transposed expansion per decapsulation. It checks both serialized keys, the ciphertext and all shared secrets against the published bytes. Each case includes valid decapsulation and implicit rejection of the corpus's modified ciphertext.
3. For the upstream expansion, the script counts logical four-way and scalar Keccak permutations at the FIPS 202 call sites. It compares these counts against a prediction from the published three-byte iteration counts for each matrix entry. The reference groups four consecutive entries at a time. ML-KEM-768 has one remaining scalar entry. For the ML-KEM-1024 tier 1 case, the expected four-way call counts are 16 for the matrix and 15 for its transpose. These numbers count permutation calls, independent of how the processor executes them.

Each backend checks 364 complete case and policy combinations, covering 1,456 matrix calls. The separate probe check below adds 132 matrix calls. A failure stops the run. The intermediate files disappear when the script exits. No test results depend on a network connection after the checkouts are available.

## Transpose probes

The same command reads [66 public matrix seeds](../../vectors/transpose.csv) and regenerates each seed from its counter. These probes exercise matrix generation only. Each probe compares the tiled sampler against the original upstream generator in both orientations, coefficient by coefficient. The recorded upstream four-way call counts must match `row_A` and `row_AT`. The scalar count must be three per orientation at dimension three and zero at dimension four.

| Parameter set | Probes | Different upstream counts | Compact subset | Different counts in subset |
|---|---:|---:|---:|---:|
| ML-KEM-768 | 12 | 6 | 3 | 1 |
| ML-KEM-1024 | 54 | 24 | 24 | 10 |
| **Total** | **66** | **30** | **27** | **11** |

The compact subset is included in the 66 probes. These inputs were chosen to exercise different placements of two refills. The frequencies above do not estimate how often a random key changes the call count.

This adapter is only for the public test vectors. It uses deterministic interfaces, global test counters and a second matrix for comparison. The extra work makes it unsuitable for timing measurements. Passing this test does not establish production security, formal verification or standards certification.
