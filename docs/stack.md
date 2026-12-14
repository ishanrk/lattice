# A static stack bound for the Cortex-M4 verifier

Run the checker against the exact unstripped ELF used for emulation. It only needs
Capstone 5.0.9 and pyelftools 0.32. Build the ARM test first and run these commands from the project root.

```sh
.venv-m4/bin/python tests/arm/test_stack.py
.venv-m4/bin/python tests/arm/stack.py build/arm/tiny.elf --max-stack 288 --json build/arm/stack.json
```

The report includes the ELF SHA-256, local frame sizes, call sites, live bytes at
each site and the path giving the largest bound. The optional budget makes the
command fail if the computed bound exceeds 288 bytes. The checker reads neither
the emulator observations nor compiler stack-usage files.

## Reading the bound

The measured build has a **288-byte maximum downward SP excursion** from
`arm_verify` under the assumptions below. The following frames contribute to that bound.

| Function | Live bytes at the next call or at peak |
| --- | ---: |
| `arm_verify` | 0 |
| `lat_tiny_check` | 208 |
| `tiny_absorb` | 24 |
| `tiny_perm` | 56 |

The wrapper temporarily saves eight bytes while querying the workspace size.
It restores both registers before branching to `lat_tiny_check`, so none of its
frame remains live on the deepest path. The emulator reaches the static bound.
Adding the workspace to this common bound gives the verifier's RAM budget
when the request and inputs live in flash. A different wrapper, linker, compiler,
optimization level or source revision needs its own analysis.

## Firmware reset image

Build the firmware demo and check its separate linked ELF from the project root.

```sh
.venv-m4/bin/python tests/arm/stack.py --firmware build/firmware/demo.elf --max-stack 288 --json build/firmware/stack.json
.venv-m4/bin/python tests/arm/test_firmware_stack.py build/firmware/demo.elf
```

The firmware profile checks both vector words, the single writable segment and
the exact eight bytes of the reset handler. The initial SP is `0x20000400`.
At address 8 a Thumb `BL` calls `verify_image` at address 16. On normal return,
execution stays in the branch at address 12. Neither instruction changes SP.
The same control-flow analysis starts at `verify_image`, whose tail branch to
`lat_tiny_check` also uses no stack. This gives a **288-byte bound from reset**
for the linked demo. With a 688-byte workspace, the bound places SP at or above
`0x200002e0`, 48 bytes above the workspace end at `0x200002b0`.

For the [fixed-key demo](../examples/firmware/README.md), use `--fixed` in place
of `--firmware` and pass `build/fixed/demo.elf`. The initial SP is `0x20000200`.
The same reset stub and caller contribute zero stack bytes at the deepest call.
The bound is **200 bytes from reset**, consisting of 120 bytes in
`lat_fixed_verify`, 24 in `tiny_absorb` and 56 in `tiny_perm`. The stack stays at
or above `0x20000138`, leaving 40 bytes above the end of the 272-byte workspace
at `0x20000110`. Use `--max-stack 200` to enforce that bound and pass `--fixed`
to the negative test as well.

For each profile the test changes the initial SP, reset vector, call target, stop loop and
workspace size in separate in-memory copies and requires each to be rejected.
The reset profile is specific to this demo. Other startup code and interrupt
handling need separate analysis.

## Method

1. Check the ARMv7E-M ELF attributes, entry point, sole executable segment,
   function ranges and Thumb mapping symbols. Require complete code coverage
   except for the linker's two-byte alignment fill between functions.
2. Decode each function in order and record instruction boundaries and Thumb
   IT blocks. Reject branches into an instruction or an IT block's interior.
   Enumerate both successors of conditional branches and conditional returns.
3. Propagate an exact SP depth and saved register list from each function entry.
   A join, including a loop back edge, must have identical incoming frames.
   Model pushes, matching restores and fixed immediate SP adjustments.
   A function may delay saving registers until after an early return branch.
   A push requires the entering SP and an empty saved register list.
   Every return restores the entering SP. Calls require eight-byte alignment.
4. For each function, take the maximum of its own peak and the sum of the live
   depth at each call plus the callee's bound. Tail branches to another function
   require an empty frame. Recursion, indirect calls, unresolved targets, unknown
   instructions and unsupported SP changes all stop analysis.

An instruction that leaves SP unchanged can affect which branch is taken.
Considering both outcomes includes every such path, even when some combinations
of branch conditions are impossible. On this acyclic call graph, computing the
maximum from leaves to entry therefore gives an upper bound. A static path alone
does not demonstrate that an input reaches it.

## Assumptions and limits

This is a narrow checker for this compiler's instruction subset. It relies on
correct ELF metadata and Capstone decoding, normal Thumb execution, a correctly
aligned entry SP and intact saved return addresses. It checks direct SP-relative
stores against the frame but does not track arbitrary pointer aliases or establish
memory safety. Interrupts, exception entry, operating system state, startup and
calls outside the measured wrapper need a separate allowance. The result bounds
SP movement only. It gives no cycle counts or timing guarantees.
