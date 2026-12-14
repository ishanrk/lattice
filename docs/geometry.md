# When does transposing a matrix change the cost of SHAKE?

Consider a four-way implementation of FIPS 203 Algorithm 7. A batch of
four streams costs as many vector permutations as its slowest member. A
stream with block count $b$ is slow at depth $d$ if $b>d$. Each block
delivers 112 candidates, so the base depth is three. Costs below count
calls, without assigning a duration to a call.

## A necessary and sufficient condition

Partition the matrix positions into batches. For a partition $P$, define

$$C_P(b)=\sum_{S\in P}\max_{i\in S} b_i.$$

**Claim.** This cost is invariant under transpose for every positive
integer depth array if and only if transpose permutes the batches of $P$.

Sufficiency follows by reindexing the sum. For necessity, start all depths
at three and raise exactly two distinct positions to four. The additional
cost is one if they lie in the same batch and two otherwise. Thus an
invariant cost preserves the equivalence relation of sharing a batch.
The equivalence classes are precisely the batches. This argument also
works with one residual singleton. The resulting permutation preserves
batch sizes, so scalar and vector counts are separately invariant.

For dimension four, use the four two-by-two tiles. For dimension three,
use row-major positions {0,1,3,4}, {2,5,6,7}, {8}. These partitions meet
the criterion for *arbitrary* rejection depths. Row-major groups of four
fail it in both dimensions. For dimension two there is just one batch.

## Optimal locality for dimension four

Let a lane group touch $r$ different rows and $c$ different columns.
Since $rc\ge4$, it must touch at least four row and column indices in
total. Equality requires a full two-by-two rectangle. Thus four tiles
simultaneously minimize this sum over the four groups and satisfy the
transpose condition. This is a bound on the number of indices touched.
Cache traffic and execution time depend on the machine and data layout.

## An exact distribution for the first refill

Model distinct SHAKE128 inputs as independent uniform byte streams.
Let $p_d$ denote the probability one stream still needs work after $d$
blocks. Fewer than 256 of the first $112d$ candidates must be accepted.

$$p_d=4096^{-112d}\sum_{j=0}^{255}
\binom{112d}{j}3329^j767^{112d-j}.$$

For a $k$ by $k$ binary matrix of slow positions, the number of patterns
with $m$ slow entries, $r$ occupied rows and $c$ occupied columns is

$$N_k(m,r,c)=\binom{k}{r}\binom{k}{c}
\sum_{i=0}^r\sum_{j=0}^c(-1)^{r+c-i-j}
\binom ri\binom cj\binom{ij}m.$$

Choose the row and column supports, then exclude all empty rows and
columns by inclusion-exclusion. A binomial coefficient is zero if its
lower argument exceeds its upper argument.

For ML-KEM-1024, each row is one batch. The number of fourth-block calls
is $r$ for one orientation and $c$ for the other. Multiply each coefficient
by $p_3^m(1-p_3)^{16-m}$ and sum over $r\ne c$. This gives
**0.00313143486474** for a mismatch in the first refill wave. The
probability of a mismatch in total permutation counts differs from this
by at most $16p_4 < 3.56\cdot10^{-31}$, since the events agree whenever
every stream stops by four blocks. No implementation cutoff is needed.

Conditional on exactly six fourth-block requests, **4,512 of 8,008**
patterns have unequal row and column costs. This conditional statement
does not depend on the value of the acceptance probability. The probability
of *all four row batches* requesting a refill is
$[1-(1-p_3)^4]^4$, about 0.00000117118. That event is distinct from
having six slow entries anywhere in the matrix.

## Why changing the partition alone cannot save average work

For independent identically distributed streams, the expected number of
extra vector calls for a group of four is
$\sum_{d\ge3}[1-(1-p_d)^4]$. By linearity, *every fixed partition*
into equally sized groups has the same expectation. Tiling gives a
per-input symmetry guarantee. Reducing wasted work on average calls
for a policy that reacts to the unfinished streams. Neither result
asserts that one policy has lower wall time.

Run `python3 scripts/geometry.py` for the distribution and
`python3 tests/test_geometry.py` for an independent exhaustive enumeration
of up to 65,536 binary matrices. The ideal-stream calculation models a
fresh public seed. It does not assert independence for deliberately
selected inputs or a probability theorem about a fixed Keccak instance.

Sources include [FIPS 203, Algorithm 7 and Appendix B](https://doi.org/10.6028/NIST.FIPS.203)
and [Riou's matrix annotations](https://github.com/sebastien-riou/BTVG-MLKEM/tree/0cfbfffaf230fd088ed67ff3b536bd97ebae8c40).
