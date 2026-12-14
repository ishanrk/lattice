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
