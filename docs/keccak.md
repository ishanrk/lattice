# An executable equivalence check for the Keccak round

[Run the checker](../scripts/prove_round.py) from the repository root with
Python 3.10 or later and a C11 compiler. The script uses the standard library
and the compiler selected by `CC`, defaulting to `cc`. It compiles and runs
code from the local header. Use a trusted checkout.

```sh
python3 scripts/prove_round.py
```

The checker compares all 1,600 output bits of the shared round in
[`src/keccak_round.h`](../src/keccak_round.h) with the coordinate definitions
in [FIPS 202, sections 3.2 through 3.4](https://doi.org/10.6028/NIST.FIPS.202).
It treats all 1,600 input bits and all 64 round constant bits as independent
Boolean variables. A separate check exercises the compiled AVX2 round with
four independent states and one shared round constant. The script also
checks the round schedule, runs negative controls and prints the digest
of the header it read.

## Independent construction of the expected result

Lane `x + 5*y` holds the 64 bits at coordinates `(x,y)`, least significant
bit first. The coordinate expression for each output bit uses these steps.

1. **Theta** adds the parities of the two neighboring columns. The column
   on the right contributes from bit `z - 1` modulo 64. The resulting bit is
   the sum of eleven distinct input variables.
2. **Rho** starts at `(1,0)`. On step `t`, the offset is
   `(t+1)(t+2)/2` modulo 64. The walk moves to `(y, 2*x + 3*y mod 5)`.
   The origin has offset zero. The checker generates these offsets afresh.
3. **Pi** moves each source lane forward to `(y, 2*x + 3*y mod 5)`.
   The production code uses fixed indices grouped by destination row.
4. **Chi** computes `u + w + v*w` for three consecutive row bits
   `u, v, w` over the field of two elements. A counter retains terms with
   odd multiplicity after expansion.
5. **Iota** adds the symbolic round word to the lane at the origin.

For the actual round schedule, the checker generates 24 words using the
eight-bit linear feedback shift register in FIPS 202 algorithms 5 and 6.
With the first bit at the low end of the register, the initial value is 1.
Each step emits the low bit, shifts left and XORs `0x71` if the high bit was
set. The mask encodes taps 0, 4, 5 and 6. Seven successive outputs fill
positions 0, 1, 3, 7, 15, 31 and 63 of each word. The script checks the
literal table against these words and checks the driver's two calls per
iteration against a fixed loop template. Equality of the one-round maps
then extends to the 24-round composition by induction.

## How the production expressions are checked

The checker verifies the primitive macro definitions against an explicit
template. It copies the production `lat_chi` and `lat_keccak_round` bodies
into a temporary file, changing the round constant parameter to a symbolic
lane. [A C tracer](../scripts/keccak_trace.c) compiles this code with four
symbolic primitives. XOR, complemented AND and fixed rotation emit graph
nodes. Constant broadcast supplies the symbolic round word. A rotation
outside 1 through 63 is rejected, and the unrotated lane uses no shift.

The evaluator represents a monomial by a bit mask of the variables it
contains. For example, multiplying a monomial by a variable already in its
mask leaves the monomial unchanged because `x*x = x` on Boolean inputs.
A polynomial is the set of its monomials. XOR is symmetric difference and
multiplication unions the variable masks, cancelling repeated terms in
pairs. The evaluator caches one output bit plane at a time.

Multilinear polynomials over the field of two elements have a unique
algebraic normal form on Boolean inputs. Comparing the coefficient sets
therefore establishes equality on every input for the traced expressions
under the stated primitive semantics.

## Separate checks of the compiled rounds

[The direct C check](../scripts/keccak_basis.c) includes an uninstrumented
copy of the header. It calls each enabled round on every input of Hamming
weight zero, one or two. The AVX2 executable checks CPU support before
entering the vector code. An unsupported build or processor reports a skip.

| Round | State bits | Shared iota bits | Evaluations | Bits checked per evaluation |
| --- | ---: | ---: | ---: | ---: |
| Scalar | 1,600 | 64 | 1,385,281 | 1,600 |
| AVX2 | 6,400 | 64 | 20,894,881 | 6,400 |

The first three steps are linear. Chi multiplies two linear forms once,
and iota is linear in the round word. Consequently a single round has
algebraic degree at most two. For a degree-two Boolean function, the
following values determine every coefficient, with addition taken modulo
two and `e_i` denoting a unit input.

| Coefficient | Value |
| --- | --- |
| Constant | `f(0)` |
| Linear term i | `f(e_i) + f(0)` |
| Pair i, j | `f(e_i + e_j) + f(e_i) + f(e_j) + f(0)` |

The checker generates expected coefficients directly from the coordinate
specification and holds one row of pair coefficients in memory at a time.
For each output stream it retains the input bits belonging to that stream
and any iota bits. Two state bits in one stream contribute their linear
terms and the corresponding pair coefficient. Two state bits in different
streams contribute only their own linear terms in their respective streams.
There are 15,360,000 such cross-stream pairs, including equal bit positions
in different streams. The executable checks all four outputs for each pair.

This coverage argument relies on the degree bound for a single round.
Repeated rounds increase algebraic degree.

## Negative controls

The script changes the rotation of source lane 6 from 44 to 45 in a
temporary copy. From the differing coefficient sets it chooses a monomial
of lowest degree and sets precisely those input bits. Every proper subset
has equal coefficients, so the selected term witnesses the disagreement.
The script compiles both scalar variants and checks that the predicted bit
flips.

For the current header, set global input bits 19 and 85 with all other
state and iota bits zero. This sets bit 19 of lane 0 and bit 21 of lane 1.
The low bit of output lane 0 is 1 in the original and 0 in the mutant.

On AVX2 hosts a second temporary mutation adds a bitwise product of each
stream's first input word with the first input word of its paired neighbor
to the first output word. This change vanishes whenever only one stream
has nonzero input. The script requires the compiled check to reject it
at bit 0 of streams 0 and 1.

## Scope and assumptions

The argument assumes the coordinate transcription, Boolean evaluator,
tracer, compiler and execution environment behave as described. It models
the shared round as a data-independent sequence of the declared lane
operations. The symbolic check models one stream. The compiled checks
exercise the actual lane layout and compare against independent streams.
Extending the finite checks to arbitrary inputs assumes the compiled
rounds preserve the structural degree bound. A defect that adds only a
cubic term could pass every weight-two test.

The checker does not verify machine instructions, memory safety, behavior
under every compiler, constant-time execution, secure erasure, physical
leakage resistance or the SHAKE sponge around the permutation. The
[SHAKE differential tests](../tests/test_shake.py) separately exercise
padding, streaming, four-way input and output layout, and state transfer.
A template mismatch requires review of the changed source and the
corresponding assumptions before the check can be used again.
