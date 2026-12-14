# Cortex-M4 verification and stack measurement

This test compiles a freestanding ARMv7E-M Thumb executable and runs the verifier in Unicorn. A C caller queries the workspace size and invokes `lat_tiny_check` with an immutable request in flash. The same executable supports all three ML-DSA levels and memory modes. Measurements apply to this entry point. The separate `lat_tiny_verify` convenience wrapper is outside the measured path.

## Observed results

The verifier accepted all nine valid inputs and rejected all nine single-bit changes. The enforced writable budgets were 1,024 bytes for minimal, 2,048 for compact and 2,560 for fast. Across these 18 calls the stack reached 288 bytes inside `tiny_perm`. The stack fill measurement agreed on every call. The following instruction counts are for the valid signatures. [The recorded CSV](observed.csv) includes the rejection cases.

| Mode | Workspace bytes | Stack bytes | Combined bytes | ML-DSA-44 instructions | ML-DSA-65 instructions | ML-DSA-87 instructions |
|---|---:|---:|---:|---:|---:|---:|
| Minimal | 688 | 288 | 976 | 21,185,917 | 39,164,728 | 71,702,659 |
| Compact | 1,360 | 288 | 1,648 | 5,908,980 | 10,554,895 | 18,409,121 |
| Fast | 1,936 | 288 | 2,224 | 5,744,784 | 10,247,347 | 17,833,841 |

For ML-DSA-87, moving from minimal to compact used 672 more bytes and reduced the observed instruction count by 74%. The next 576 bytes saved about 3%. Code and constants occupied 5,244 bytes, comprising 4,088 bytes of `.text` and 1,156 bytes of `.rodata`. The separate `.ARM.exidx` section occupied 16 bytes.

## Run

On Linux x86-64 with Python 3.12 and a host C compiler, start at the repository root.

```sh
python3 -m venv .venv-m4
.venv-m4/bin/python -m pip install --only-binary=:all: -r tests/arm/requirements.txt
.venv-m4/bin/python tests/arm/run.py --jobs 3
```

The isolated environment supplies Zig 0.13.0 with Clang 18.1.6, Unicorn 2.1.4 and pyelftools 0.32. The script uses the Unicorn Linux wheel's C headers, shared library and Python engine handle. For a short check add `--level 44 --mode fast`. The default is one emulated run at a time. The output directory defaults to `build/arm`. Use `--out` to retain separate builds.

The executable is `tiny.elf`. The file `metrics.csv` records one row per verification. Each valid signature must be accepted. Flipping bit zero of its first byte must yield rejection. Each call starts with a fresh CPU, the same read-only inputs apart from the changed byte, and a filled workspace. The [test inputs](../data/tiny.txt) are checked against their SHA-256 digest.

## Enforcing the RAM limits

Unicorn maps one writable page of 4,096 bytes ending at 0x20020000. The runner checks the list of mapped regions. All other mapped pages are read-only, including the program and the test inputs. For each budget the runner fills the unused prefix of the page with a guard pattern and installs read and write hooks that stop the CPU on access to that prefix. It checks the pattern again after the call. A separate instruction hook stops execution if SP moves into the workspace or above the top of RAM. The caller receives only the requested workspace length.

Before executing the verifier, the runner checks the hooks with three short Thumb programs for each limit. One reads the last forbidden byte, one writes it, and one moves SP below the permitted stack. Each check must stop with the expected fault type and address.

## What the measurements include

- **Stack.** A host hook reads SP at each instruction, starting before the first instruction of `arm_verify`. The largest drop includes the C caller, ABI argument area, workspace query and all nested calls. The `deepest` column identifies the first function observed at that depth. The `marked` column gives an independent byte-fill check. Untouched padding can make that number smaller than the SP measurement.
- **RAM.** The `total_ram` column adds the entire aligned workspace returned by `lat_tiny_workspace` to the maximum drop in SP. The workspace starts at the lower end of the budget. The stack grows down from the upper end. The loader rejects writable ELF sections. The key, signature, message, context and 44-byte caller descriptor (the 40-byte request plus a workspace pointer) are in read-only emulated flash. A system that copies them into RAM must account for those copies.
- **Flash.** The reported code footprint adds the linked `.text` and `.rodata` sections. It includes the test caller and any linked compiler support. The script lists other allocated sections separately. It excludes test data, a vector table, startup code and any firmware outside this call.
- **Execution.** The target uses `-Os`, soft-float calling conventions, no link-time optimization and no stack protector. The loader checks the ELF's Cortex-M4 attributes and reads back the emulator's Cortex-M4 selection. The instruction count records Unicorn hook events. It cannot be converted to board cycles from these data.

Peak stack here is an observation for the supplied paths and compiler build. It does not bound every input or cover interrupts, an operating system or unrelated application frames.
