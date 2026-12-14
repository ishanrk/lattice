# Verify a 128 KiB image with 1 KiB of SRAM

A freestanding Cortex-M4 program verifies an ML-DSA-87 signature over 131,072 bytes. The emulated CPU has exactly one writable page of 1,024 bytes. The verifier, its caller and the reset handler share that page. All three test runs used **976 bytes**, leaving **48 bytes** free.

## Run

From the repository root on Linux x86-64 with Python 3.12 and a host C compiler, use the [ARM test environment](../../tests/arm/README.md). If it already exists, run only the last command.

```sh
python3 -m venv .venv-m4
.venv-m4/bin/python -m pip install --only-binary=:all: -r tests/arm/requirements.txt
make firmware
```

The demo builds `build/firmware/demo.elf`, then starts three fresh emulators. Each run uses the same linked program. The host flips one bit in a copy of flash before starting each negative test.

| Flash contents | Result in r0 | Workspace | Peak stack | Observed instructions |
|---|---:|---:|---:|---:|
| Original | 1 | 688 B | 288 B | 101,001,784 |
| Last payload byte changed | 0 | 688 B | 288 B | 101,001,784 |
| First signature byte changed | 0 | 688 B | 288 B | 101,002,544 |

## What runs on the target

The [linker script](demo.ld) places the first two vector words at address zero. The host reads the initial stack pointer and Thumb reset vector from those words. The [reset handler](reset.S) invokes [verify_image](verify.c), which passes an immutable request to `lat_tiny_check` in minimal mode. The host stops at `demo_stop` and checks the return register and restored stack pointer. The image is data in a non-executable region. No code transfers control to it.

Flash holds the public key, signature, context, request and image. The only writable section is the workspace at the bottom of SRAM. The stack grows down from 0x20000400. The runner checks the actual memory mappings and monitors the stack pointer at every instruction, including the reset handler. It also checks a fill pattern for writes below the lowest observed stack pointer.

After emulation the [static stack checker](../../docs/stack.md#firmware-reset-image) independently bounds stack movement from the reset vector in the same linked program. It checks both vector words, the reset code and the workspace, then follows the control flow of the Thumb instructions. The bound is 288 bytes. The build also checks that five altered copies fail the analysis.

This is a functional emulator demonstration with public test keys. It has no interrupt handlers, production trust policy or device access. The measured peak covers these paths and this compiler build. Instruction counts are emulator hook events. Other builds, interrupts and physical board timings need separate analysis.

## Reproduce the signature fixture

The payload is generated locally by `hashlib.shake_256(b"lattice-demo-firmware-v1").digest(131072)`. The context is the ASCII string `lattice-firmware-v1`. The [fixture](fixture.txt) contains only the level, public key, signature and context. The [OpenSSL test](../../tests/tiny_openssl.c) derives its test key from public data and signs deterministically. With an ML-DSA-capable OpenSSL development installation, check the fixture from the repository root.

```sh
make build/tiny_openssl
./build/tiny_openssl --firmware | cmp - examples/firmware/fixture.txt
```
