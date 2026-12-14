# How many times must a verifier read the matrix?

A row of the ML-DSA verification equation contains 256 coefficients modulo $q=8380417$. After rounding, the verifier feeds just four or six bits per coefficient into a hash. Could an implementation keep only a few bits per coefficient **while adding the columns**?

For a deterministic row algorithm that processes independent columns in order, even the rounded output requires **at least 736 bytes of state between columns for one sweep**. With a 192-byte accumulator the minimum is **exactly four sweeps**, for each of ML-DSA-44, 65 and 87. The [window algorithm](window.md) attains that pass count.

These numbers concern the information passed from one column to the next. The actual C implementation also needs its local scratch, stack and SHAKE states. The model treats the matrix entries after sampling as free inputs. A 32-byte seed does not have that freedom.

## The model

Fix a single row and write $n=256$. There are $L$ input columns. Each is an arbitrary vector in $\mathbb F_q^n$ in NTT order, unchanged on revisits. All other inputs, including the response, public polynomial and hints, are available throughout. The output is the complete sequence of high parts for the row, before hashing.

* Each of $p$ sweeps visits columns $1,\ldots,L$ in that order. A visit may use arbitrary local computation and read its own column. The visit number is public.
* At the end of a visit, the algorithm passes one of at most $2^s$ states to the next visit. This includes the transition between sweeps. All input-dependent information that can affect a later visit counts, including any persistent control state. No other local memory survives.
* Each output coordinate is written exactly once to a write-only destination. The algorithm cannot read the output, a hash of it, or a cursor supplied by the destination. It must be correct for every choice of columns.

The theorem applies to the row computation for all inputs by considering only the case of response polynomials equal to the constant 1, zero public polynomial and zero hints. These simplify the computation and leave the spectral inputs independent.

## A counting bound that survives rounding

**Proposition.** Every such algorithm satisfies

$$ (pL-1)s \;\ge\; n(L-1)\log_2 q. $$

**Proof.** Let $u_j$ be the inverse NTT of column $j$. The transform is bijective, so the $u_j$ can be chosen arbitrarily. The required output in the restricted case is the coordinatewise high part of $\sum_j u_j$.

Let $r$ be 44 for ML-DSA-44 and 16 otherwise. Put $\alpha=(q-1)/r$ and $a=\alpha/2+1$. For zero hints, the residues with high part 1 are precisely

$$ F=\{a,a+1,\ldots,a+\alpha-1\}. $$

The lower endpoint matters. For any nonzero $d$ modulo $q$, at least one of $a+d$ and $a-d$ lies outside $F$. Otherwise the least nonnegative representatives of $d$ and $-d$ would each be at most $\alpha-1$, yet their sum is $q>2(\alpha-1)$.

Consider every tuple of columns whose coefficient vectors sum to $(a,\ldots,a)$. There are $q^{n(L-1)}$ choices because the first $L-1$ vectors determine the last. Each such execution writes only ones.

Record the sequence of all $pL-1$ states passed between visits. Suppose two distinct tuples give exactly the same sequence. Pick a column on which they differ. Exchange that column between the tuples, using the exchanged column at every visit to it.

On each of the two resulting inputs, every visit sees the same local column and entering state as in one of the original executions. Induction over visits proves that every transmitted state stays unchanged and every output written is still 1. But in a coordinate where the exchanged column differed by $d\ne 0$, the two sums are now $a+d$ and $a-d$. At least one of them has high part different from 1. This contradicts correctness.

The state sequences must therefore be distinct. Counting them gives $2^{s(pL-1)}\ge q^{n(L-1)}$, as claimed. $\square$

## Applying the bound

The table gives lower bounds in whole bytes. The [calculator](../scripts/sweep_bound.py) compares exact integers, avoiding floating point rounding.

| Parameter set | Columns | 1 sweep | 2 sweeps | 3 sweeps | 4 sweeps |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 4 | 736 | 316 | 201 | 148 |
| ML-DSA-65 | 5 | 736 | 328 | 211 | 155 |
| ML-DSA-87 | 7 | 736 | 340 | 221 | 164 |

Every three-sweep bound exceeds 192 bytes. For the matching construction, fix each sweep's window of 64 positions in advance. Fold the response into 32-point transforms, multiply by the current column and project into that window. Pass only the 64 accumulated residues, three bytes each. Everything in the temporary tile can be discarded at the end of the visit. The last visit of a sweep can subtract the challenge term, apply hints and write all 64 high parts. Hint membership can be read directly from the immutable input. No sum needs to survive between sweeps.

This proves optimality of the **number of sweeps at 192 bytes**. Whether a smaller state can achieve four sweeps is a separate question. The bound gives no lower limit on RAM for a seeded implementation, on an algorithm that interleaves arbitrary column reads, or on computing only the final verification bit. In particular, the real verifier's SHAKE256 state is a destination for the row algorithm, never a source of information about previous columns.

## Reproduce the checks

Run `make tiny-basis` from the project root. The [C tests](../tests/test_tiny_math.c) check the rounding argument at every nonzero shift for both moduli. They also replace the matrix sampler with synthetic streams to exercise the actual four-sweep computation at all three levels.

The tests construct a row with constant coefficient sum $a$ by evaluating $a(1+X+\cdots+X^{255})$ as $2a/(1-x)$ at each NTT root $x$. Transferring $dX^i$ between two columns preserves the row sum. Making either change alone creates the two crossed inputs in the proof. The tests check the precise coefficient change, the rounding distinction, column visit order and sweep count at tile and window boundaries. These examples test the construction. The counting argument establishes the lower bound.
