# Verify a 128 KiB image with 512 bytes or 1 KiB of SRAM

Two freestanding Cortex-M4 programs verify the same ML-DSA-87 signature over 131,072 bytes. The fixed-key version stores an expanded public key in flash. It used **472 bytes** of SRAM from reset through verification. The ordinary public key version used **976 bytes**.

| Linked program | Public key in flash | SRAM mapped | Workspace | Peak stack | Spare SRAM |
|---|---:|---:|---:|---:|---:|
| Fixed key | 59,944 B | 512 B | 272 B | 200 B | 40 B |
| Ordinary key | 2,592 B | 1,024 B | 688 B | 288 B | 48 B |

The fixed key costs 57,352 extra bytes of read-only storage for the key and saves 504 bytes of working RAM. The program also changes in size. The linked `.text` and `.rodata` sections together occupy 2,446 bytes in the fixed build and 5,284 bytes in the ordinary build. These counts exclude the test inputs, vector table, alignment padding and unwind metadata.

## Run

From the repository root on Linux x86-64 with Python 3.12 and a host C compiler, set up the [ARM test environment](../../tests/arm/README.md) once.

```sh
python3 -m venv .venv-m4
.venv-m4/bin/python -m pip install --only-binary=:all: -r tests/arm/requirements.txt
```

For the 512-byte version, build and run the demo, check the linked program and test five altered copies.

```sh
make firmware-fixed
```

For the 1 KiB version, run `make firmware`. Its linked program is `build/firmware/demo.elf`.

Each build starts three fresh emulators. The host flips one bit in a copy of flash before each negative test. Both builds must give the same return values.

| Flash contents | Result in r0 | Fixed-key instructions | Ordinary-key instructions |
|---|---:|---:|---:|
| Original | 1 | 131,100,738 | 100,310,331 |
| Last payload byte changed | 0 | 131,100,738 | 100,310,331 |
| First signature byte changed | 0 | 131,101,839 | 100,311,091 |

## What runs on the target

The [linker script](demo.ld) places the first two vector words at address zero. The host reads the initial stack pointer and Thumb reset vector from those words. The [reset handler](reset.S) invokes [verify_image](verify.c), which passes an immutable request to `lat_fixed_verify` or `lat_tiny_check`. The host stops at `demo_stop` and checks the return register and restored stack pointer. The image is data in a non-executable region. No code transfers control to it.

Flash holds the key, signature, context, request and image. Before linking the fixed version, the host [expands the public key](../../scripts/compile_key.py) and [independently checks](../../scripts/check_key.py) all 56 polynomials against the original key. The entire expanded image must remain trusted and immutable during verification. A replacement matrix supplied by an untrusted party could change the verification result.

The CPU has one writable page of exactly 512 or 1,024 bytes. Its workspace occupies the bottom of that page and the stack grows down from the top. The runner checks the actual memory mappings and monitors the stack pointer at every instruction, including the reset handler. It also checks a fill pattern for writes below the lowest observed stack pointer.

The [static stack checker](../../docs/stack.md#firmware-reset-image) independently bounds stack movement in each linked program. It checks the vector words, reset code and workspace, then follows the control flow of the Thumb instructions. Both measured peaks match the static bounds.

This is a functional emulator demonstration with public test keys. It has no interrupt handlers, production trust policy or device access. Instruction counts are emulator hook events. Other builds, interrupts and physical board timings need separate analysis.

## Reproduce the signature fixture

The payload is generated locally by `hashlib.shake_256(b"lattice-demo-firmware-v1").digest(131072)`. The context is the ASCII string `lattice-firmware-v1`. The [fixture](fixture.txt) contains only the level, public key, signature and context. The [OpenSSL test](../../tests/tiny_openssl.c) derives its test key from public data and signs deterministically. With an ML-DSA-capable OpenSSL development installation, check the fixture from the repository root.

```sh
make build/tiny_openssl
./build/tiny_openssl --firmware | cmp - examples/firmware/fixture.txt
```
