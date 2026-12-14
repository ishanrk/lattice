# ML-DSA verification in 1 KiB of SRAM

A freestanding C11 verifier checks a **128 KiB image signed with ML-DSA-87** on an emulated Cortex-M4. Starting at the reset vector with exactly 1,024 writable bytes, it accepts the original image and rejects separate one-bit changes to the payload and signature. The key, signature, request and image stay in flash.

![SRAM layout at peak stack depth. Two SHAKE states, the accumulator and a transform tile occupy 688 bytes. A 48-byte gap separates them from the 288-byte stack.](docs/memory.svg)

The [firmware demo](examples/firmware/README.md) records the stack pointer at every instruction. An independent [analysis of the linked Thumb code](docs/stack.md#firmware-reset-image) bounds the stack from reset at the same 288 bytes. The result is specific to this build and excludes interrupts.

## Run the demo

On Linux x86-64 with Python 3.12, Make and a C compiler, run the following from the repository root. The pinned packages supply the ARM compiler, emulator and disassembler.

```sh
python3 -m venv .venv-m4
.venv-m4/bin/python -m pip install --only-binary=:all: -r tests/arm/requirements.txt
make firmware
```

The command builds the image, runs three fresh CPUs, checks the stack bound and tests five deliberately altered copies of the executable. Run `make arm` to exercise all three memory modes at all three ML-DSA levels.

## Why four passes?

A single polynomial of 256 coefficients stored in 32-bit words would fill the entire SRAM page. The [verifier](src/tiny.c) instead folds the packed response into 32-point transforms. Each pass recovers **64 consecutive coefficients**, applies the hints and feeds the high parts directly to SHAKE256. The matrix sampler restarts on each pass. The message is hashed once.

* [Derivation of the projection](docs/window.md). Bit reversal groups consecutive matrix samples into factors of the polynomial ring. Two adjacent blocks can be recovered together from each group. The same 96 bytes hold the transform tile and later the sparse challenge.
* [A lower bound on the number of passes](docs/sweeps.md). With 192 bytes of state between independent columns, four sweeps are necessary and sufficient for all three levels, even when only the rounded output is required. The result assumes arbitrary sampled columns and a write-only output. It places no general bound on verifiers that can exploit the common seed.

## What another 672 bytes buys

Going from minimal to compact eliminates three of the four passes. For ML-DSA-87 that reduces the instruction count by 74% on the [short test input](tests/arm/README.md). These counts come from the emulator and describe a different message from the 128 KiB demo.

| Mode | Workspace | Peak stack | Total SRAM used | ML-DSA-87 instructions |
| --- | ---: | ---: | ---: | ---: |
| Minimal | 688 B | 288 B | **976 B** | 71,702,659 |
| Compact | 1,360 B | 288 B | 1,648 B | 18,409,121 |
| Fast | 1,936 B | 288 B | 2,224 B | 17,833,841 |

The [x86-64 benchmark](docs/verification.md) measures the cost against the pq-crystals C reference. For ML-DSA-87 the median CPU times were 8.47 ms in minimal mode, 1.80 ms in compact mode and 0.275 ms for the reference. The [raw host timings](docs/verification.csv) and [ARM observations](tests/arm/observed.csv) include the other levels.

## Check the implementation

| Command | What it checks |
| --- | --- |
| `make -j3 test` | Offline C and Python tests, including malformed signatures, SHAKE, the sampler suites and the rounding argument. Requires Python 3.10 or later. |
| `make algebra` | Every pair of a response monomial and a spectral unit vector, with 50,331,648 reconstructed coefficients checked across the three modes. |
| `make tiny-openssl` | Regenerates the signed fixtures and checks 207 decisions against OpenSSL 3.5 or later with ML-DSA support. |

The [external vector tests](docs/tiny-tests.md) cover 45 applicable NIST ACVP cases and 631 Wycheproof cases in every mode. The [comparison with the May 17 ML-DSA-44 verifier](tests/legacy/README.md) checks the entire 832-byte input to the final hash. All 18 comparisons matched, including five changed inputs per mode.

The [C API](include/lattice/tiny.h) implements pure ML-DSA verification for public inputs. It uses variable time and needs immutable inputs during verification. This is an experimental implementation. The demo uses public test keys and has no boot policy or rollback handling. Physical board timings and production validation remain open.

## Other sampler and hash experiments

* [Four-way ML-KEM matrix sampling](docs/matrix.md) includes a minimal suite of 24 public inputs for testing transpose invariance across 2,627,625 fixed ML-KEM-1024 layouts, with a replay against mlkem-native.
* [Keccak round equivalence](docs/keccak.md) checks the 1,600 output polynomials and exercises compiled scalar and AVX2 code on the quadratic basis.
* [SampleInBall](docs/ball.md) uses two bit planes to store a signed challenge in 64 bytes. [Exact sampler tails](docs/probabilities.md) compute SHAKE consumption with integer arithmetic.
