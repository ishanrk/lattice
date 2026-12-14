# Lattice

A C11 library and command-line tool for verifying detached ML-DSA-44, 65 and 87 signatures. The verifier can read a message once from a pipe, read an image directly from flash or work with a public key expanded during provisioning. The C code needs no external cryptography library.

## Run it

```sh
make demo
```

This builds the CLI and verifies the same signed 128 KiB image from a file and a pipe. A third run changes one bit and must fail verification. The command works offline with Make, a C11 compiler and Python 3.10 or later. It leaves the key, signature and image in `build/demo`.

To verify your own message with a trusted public key and an empty context, choose the signer's level and run

```sh
make cli
build/lattice-verify 65 public.pem message.sig message.bin
cat message.bin | build/lattice-verify 65 public.pem message.sig -
```

The [CLI](docs/cli.md) supports PEM, DER and raw public keys, binary contexts and raw signatures. Exit status 0 means valid, 1 means invalid and 2 indicates an input or system error. The [pipe test](tests/cli_memory.py) verifies a signed 32 MiB message under a 16 MiB process address space limit.

## Embed it

Copy [lattice_verify.h](dist/lattice_verify.h) into an application. Compile the following two lines in exactly one C11 source file.

```c
#define LAT_VERIFY_IMPLEMENTATION
#include "lattice_verify.h"
```

Include the header normally elsewhere, including in C++. The [CMake package](docs/package.md) exports `lattice::verify`. The C API returns **1** for a valid signature, **0** for an invalid signature and **−1** on an API error.

| Application | Entry point | Caller workspace |
| --- | --- | ---: |
| Data already in memory | [lat_tiny_verify](include/lattice/tiny.h) | 688, 1,360 or 1,936 B |
| Data arriving in chunks | [lat_stream_init, update and final](include/lattice/stream.h) | Same workspace at finalization, plus the stream state |
| Permanent verification key in trusted flash | [lat_fixed_verify](include/lattice/fixed.h) | 272 B |

Workspace sizes exclude stack and input storage. Inputs read more than once must remain immutable. The verifier implements pure ML-DSA on public data and uses variable time. It is experimental and has no production certification.

## A signed image in 512 bytes of SRAM

Two [Cortex-M4 programs](examples/firmware/README.md) verify the same 128 KiB image with ML-DSA-87. Both start at the reset vector. The emulator maps one writable page and keeps all inputs in flash. Each program accepts the original image and rejects separate one-bit changes to the image and signature.

| Build | Read-only key | Writable page | Workspace | Stack from reset | Total used | Instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Fixed key](docs/fixed.md) | 59,944 B | 512 B | 272 B | 200 B | **472 B** | 131,100,738 |
| [Ordinary key](docs/window.md) | 2,592 B | 1,024 B | 688 B | 288 B | **976 B** | 100,310,331 |

The fixed build spends 57,352 more bytes of key storage and about 31% more instructions to save 504 bytes of RAM. Its [key checker](scripts/check_key.py) independently evaluates every compiled polynomial at every FIPS 204 root. Protect the entire checked image as trusted key material.

The ordinary build reconstructs 64 consecutive coefficients from 32-point transforms and hashes them immediately. A [counting argument](docs/sweeps.md) establishes that four passes are optimal at 192 bytes of state between independent columns. The lower bound applies to that streaming model. It does not constrain every algorithm that can use the shared matrix seed.

These are emulator instruction counts. The [static stack analysis](docs/stack.md) also accounts for the reset handler and the complete call chain in these binaries. Interrupts, other firmware, physical board timing and deployment policy are outside the measurement.

## Checking the machine code

The [Keccak checker](docs/thumb-keccak.md) symbolically executes the 177 Thumb instructions of the permutation in each linked firmware image. For each of 24 rounds it compares all 1,600 output bits with independent Boolean polynomials derived from FIPS 202. The proof covers every input to the permutation under the documented instruction semantics. The rest of the verifier has separate tests.

```sh
python3 -m venv .venv-m4
.venv-m4/bin/python -m pip install --only-binary=:all: -r tests/arm/requirements.txt
make -j2 prove-arm
```

## Reproduction

| Command | Coverage |
| --- | --- |
| `make -j3 test` | Offline verification, stream boundaries, key compilation, malformed signatures, sampler tests and header regeneration |
| `make algebra` | All 65,536 monomial and spectral basis pairs across three schedules |
| `make tiny-openssl cli-test` | OpenSSL 3.5 interoperability, CLI parsing and the Linux pipe memory test |
| `make package-test` | Independent C11 and C++17 clients using the installed library, nested build and standalone header |
| `make arm` | [All nine combinations](tests/arm/README.md) of ordinary-key memory modes and parameter sets, with valid and altered inputs |

The [external vector tests](docs/tiny-tests.md) cover 45 applicable NIST ACVP and 631 Wycheproof cases. The [host benchmark](docs/verification.md) records 3,000 timed verifications against a pinned C reference and separates read-only key storage from working memory.

## Samplers and hashing

The [four-way ML-KEM sampler](docs/matrix.md) includes an optimal suite of 24 two-refill probes for 2,627,625 fixed ML-KEM-1024 layouts. See also [scalar and AVX2 Keccak](docs/keccak.md), [a 64-byte SampleInBall representation](docs/ball.md) and [exact SHAKE consumption distributions](docs/probabilities.md).
