# Checking Keccak-f[1600] in the linked Cortex-M4 binaries

The two firmware builds put the same permutation at different addresses. The [checker](../tests/arm/permutation.py) takes the final executable as its input. It reads the machine instructions for `tiny_perm` and the constant tables used by those instructions. A separate [coordinate specification](../scripts/prove_round.py) derives the expected output directly from [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202).

**Claim for the checked binaries.** Under the assumptions below, a normal call to the linked `tiny_perm` routine maps any 200-byte input to the little-endian encoding of Keccak-f[1600] of that input. Within this routine, the executed instruction addresses, shift counts and memory offsets are independent of the input bits.

## Reproduce

Set up the [ARM environment](../tests/arm/README.md#run), then run `make prove-arm` from the project root. It rebuilds both firmware images, runs the reset and stack checks and checks the permutations. For the polynomial comparison alone on an existing binary, run

```sh
.venv-m4/bin/python tests/arm/permutation.py --fixed build/fixed/demo.elf
.venv-m4/bin/python tests/arm/permutation.py build/firmware/demo.elf
```

| Quantity per image | Result |
| --- | ---: |
| Decoded Thumb instructions in the routine | 177 |
| Encoded bytes | 574 |
| Executed instruction addresses in one call | 29,073 |
| Output identities checked | 24 × 1,600 |
| Maximum stack depth inside this routine | 56 bytes |

## How the proof works

A direct expansion of 24 nonlinear rounds in the original input bits would quickly become impractical. Instead, split the computation at the round loop. Check one full transition at a time, including the machine state needed to begin the next round.

### Exact bit semantics

At entry, represent each of the 1,600 input bits by a separate indeterminate. A data bit lives in

$$\mathbb F_2[x_0,\ldots,x_{1599}] / (x_i^2+x_i : 0\le i<1600).$$

A monomial is the set of indeterminates occurring in it, stored as a bit mask. The empty mask represents 1. A polynomial is the set of monomials with odd multiplicity. XOR is symmetric difference. Multiplication takes all pairwise unions and cancels equal terms in pairs. This implements the relation $x_i^2=x_i$. The operations are exact even when two operands share variables.

For example, the Thumb instruction `bic d, a, b` assigns $a(1+b)$ bit by bit. An OR assigns $a+b+ab$. Rotations emerge from the program's actual 32-bit shifts and ORs. If a polynomial operation exceeds the checker's resource limit, checking stops. No term is dropped.

### Executing the program

The checker decodes the linked function, validates the table mapping, models the saved registers as opaque and distinguishes state and stack pointers. Each load and store must stay within its region. The routine uses a 36-byte save area and 20 bytes of private scratch. The scratch cannot overwrite saved registers. Arithmetic on addresses and loop counters must stay concrete. The model checks the conditions used by branches and Thumb IT predicates. It stops if a decision needs an unknown flag.

The reference separately computes the $\theta$, $\rho$, $\pi$ and $\chi$ coordinates. It derives each $\iota$ constant by a linear feedback shift register. The program obtains its constants from the ELF. Comparing all 1,600 polynomial sets after a round establishes equality for **every** assignment of the current round inputs.

### Why the rounds compose

On a loop back edge, some output words are already in CPU registers. Blindly clearing the registers or assuming they contain the correct next inputs would leave a gap.

After proving the current round, match symbolic register and scratch words to the 50 proved output words by exact equality. Substitute the corresponding fresh input word wherever equality holds. Keep the known concrete counters and pointers. Forget all other input-dependent words and flags. Any use of forgotten data before reassignment makes checking fail.

Every state reachable at the back edge satisfies this more general description. Hence a proof from arbitrary fresh words applies to the state actually produced by the preceding round. Induction covers the entire permutation. The checker requires precisely 24 rounds, a matching restore and return, and execution of every decoded instruction at least once.

## Independent checks and scope

[Unicorn](../tests/arm/test_permutation.py) runs the linked code on six concrete states. Its full output must match a separate integer implementation, and the ordered address trace must match the symbolic execution. A padded empty SHAKE256 message also checks the first 136 output bytes against Python's `hashlib`. The tests check the preserved registers, stack pointer and memory outside the scratch area. Three altered copies change a rotation, a destination or the last round constant. The first two must fail at round 0 and the last at round 23.

The trusted base includes Python, Capstone decoding, the ELF reader, this instruction interpreter and the specification. The model assumes normal little-endian Thumb execution, an aligned writable state disjoint from the stack and ROM, sufficient private stack space, a valid return address and no interrupts. The claim covers this permutation only. It leaves the sponge wrapper, signature encoding, polynomial arithmetic, caller behavior, physical leakage and device timing to separate checks. No proof assistant kernel or hardware validation is implied.

On a seventh state, the [register check](../tests/arm/test_registers.py) evaluates the symbolic polynomials at the concrete input before each instruction. For each image, it compares 433,977 register values and 35,194 known condition flags with the emulator. These comparisons test the instruction model itself.
