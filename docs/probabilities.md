# How often does a sampler need another SHAKE block?

The three ML-DSA challenge weights give very different results. One SHAKE256 output block covers 136 bytes. The probability that SampleInBall needs a second block is approximately $2^{-202.929}$ for weight 39, $2^{-140.252}$ for weight 49 and $2^{-87.685}$ for weight 60. These are predictions for an ideal source of random bytes. A timing test on a few thousand ordinary inputs cannot establish any of these probabilities.

For ML-KEM-1024, a more visible effect occurs in matrix expansion. With three SHAKE128 blocks available per polynomial, about **12.524% of full matrices** require at least one additional block under the independent-stream model. This is an event a benchmark can measure directly.

## Reproduce the numbers

Run from the project root with Python 3.8 or later. The script uses only the standard library.

~~~sh
python3 scripts/tails.py
python3 scripts/tails.py --matrices
python3 scripts/tails.py --sampler ball60 --blocks 1 --exact
python3 scripts/tails.py --sampler ntt --calls 56 --bits 128 256
python3 -m unittest discover -s tests -p test_tails.py
~~~

The exact option prints rational probabilities. Very large integers use hexadecimal notation to avoid interpreter limits on decimal strings. The byte or block count includes the final partially used draw or block. The tail is strictly greater than that count, so finishing on the final permitted byte fits.

## One invocation

Smallest output budgets in bytes for one call. Each target t means at most 2^(-t). Continue the same stream on overflow. FIPS limits are separate.

| Sampler | 64 | 128 | 192 | 256 | FIPS minimum |
| --- | ---: | ---: | ---: | ---: | ---: |
| SampleInBall (39) | 83 | 108 | 132 | 156 | 221 |
| SampleInBall (49) | 102 | 131 | 159 | 186 | 221 |
| SampleInBall (60) | 124 | 157 | 189 | 221 | 221 |
| SampleNTT | 618 | 702 | 771 | 837 | 840 |
| RejNTTPoly | 807 | 840 | 867 | 894 | 894 |
| RejBoundedPoly (2) | 163 | 179 | 193 | 206 | 481 |
| RejBoundedPoly (4) | 331 | 388 | 437 | 481 | 481 |

At each whole block boundary, k certifies p <= 2^(-k). The last column is rounded for display.

| Sampler | Blocks | Bytes | k | Approx. -log2(p) |
| --- | ---: | ---: | ---: | ---: |
| SampleInBall (39) | 1 | 136 | 202 | 202.929 |
| SampleInBall (39) | 2 | 272 | 575 | 575.318 |
| SampleInBall (49) | 1 | 136 | 140 | 140.252 |
| SampleInBall (49) | 2 | 272 | 463 | 463.580 |
| SampleInBall (60) | 1 | 136 | 87 | 87.685 |
| SampleInBall (60) | 2 | 272 | 364 | 364.640 |
| SampleNTT | 3 | 504 | 6 | 6.908 |
| SampleNTT | 4 | 672 | 105 | 105.150 |
| SampleNTT | 5 | 840 | 261 | 261.240 |
| RejNTTPoly | 5 | 840 | 132 | 132.392 |
| RejNTTPoly | 6 | 1008 | 546 | 546.937 |
| RejBoundedPoly (2) | 1 | 136 | 0 | 0.901 |
| RejBoundedPoly (2) | 2 | 272 | 642 | 642.057 |
| RejBoundedPoly (2) | 3 | 408 | 1541 | 1541.585 |
| RejBoundedPoly (2) | 4 | 544 | 2506 | 2506.154 |
| RejBoundedPoly (4) | 1 | 136 | 0 | <0.001 |
| RejBoundedPoly (4) | 2 | 272 | 17 | 17.127 |
| RejBoundedPoly (4) | 3 | 408 | 154 | 154.003 |
| RejBoundedPoly (4) | 4 | 544 | 355 | 355.193 |

Here $p$ is the probability that the sampler needs more bytes than the listed budget. An integer exponent $k=0$ only certifies $p \le 1$. With $\eta=4$, one block is almost certain to be insufficient. The reported blocks start at the first count for which completion is possible. No finite count gives probability zero under this model.

## One matrix expansion

Each polynomial gets its own stream and byte budget. A matrix overrun means at least one stream needs continuation. The target columns give bytes **per polynomial** sufficient for the whole matrix by the union bound.

| Matrix | Calls | Blocks each | Any overrun (ideal, approx.) | Union k | Bytes for t=128 | Bytes for t=256 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 4 | 3 | 3.290% | 4 | 702 | 837 |
| ML-KEM-768 | 9 | 3 | 7.250% | 3 | 705 | 840 |
| ML-KEM-1024 | 16 | 3 | 12.524% | 2 | 705 | 840 |
| ML-DSA-44 | 16 | 5 | 2^(-128.392) | 128 | 840 | 897 |
| ML-DSA-65 | 30 | 5 | 2^(-127.485) | 127 | 843 | 897 |
| ML-DSA-87 | 56 | 5 | 2^(-126.585) | 126 | 843 | 897 |

For example, 840 bytes per RejNTTPoly call meet a $2^{-128}$ target for a single polynomial. In a full ML-DSA-87 matrix the probability exceeds that target, even using the exact independent-input calculation. Extending the fast path by one three-byte draw gives 843 bytes, enough for the union bound. On a block-oriented implementation this extra draw needs a sixth SHAKE128 block if reached.

## What the model counts

Assume the queried SHAKE input is fixed independently of its output and the ideal XOF supplies fresh independent uniform bytes at successive positions. Conditioning on an observed prefix leaves the unused suffix uniform. A repeated query to the same input gives the same stream. A deliberately selected seed or an input chosen after observing its output need not obey these unconditional probabilities.

| Procedure | Uniform symbols in a trial | Acceptance rule | Bytes per draw | Trials per draw | SHAKE rate |
| --- | ---: | --- | ---: | ---: | ---: |
| SampleInBall | 256 | Byte at most the current index | 1 | 1 | 136 |
| SampleNTT | 4096 | Value below 3329 | 3 | 2 | 168 |
| RejNTTPoly | 8388608 | Value below 8380417 | 3 | 1 | 168 |
| RejBoundedPoly, $\eta=2$ | 16 | Nibble below 15 | 1 | 2 | 136 |
| RejBoundedPoly, $\eta=4$ | 16 | Nibble below 9 | 1 | 2 | 136 |

SampleInBall consumes eight sign bytes, then chooses $\tau$ positions. The successive rejection counts are $\tau-1,\tau-2,\ldots,0$. The other samplers require 256 acceptances each. The two candidates in a SampleNTT draw use disjoint 12-bit slices. RejNTTPoly discards one bit of its 24-bit draw. RejBoundedPoly uses disjoint nibbles. These facts justify independent trials within each draw. Unused bits at the end do not reduce the number of bytes squeezed.

Let $N$ be the trial index of the final acceptance, $s$ the sign prefix, $w$ the bytes per draw, $g$ the trials per draw and $R$ the SHAKE rate. The exact logical byte count $B$ and minimum output block count $K$ satisfy

$$
B = s + w\left\lceil N/g\right\rceil,
\qquad K = \left\lceil B/R\right\rceil .
$$

All the standard inputs for these calls, including the SHAKE domain suffix and padding, fit into one rate block. With ordinary incremental SHAKE, the permutation that finalizes absorption provides the first output block. Each further output block costs one additional Keccak-f[1600] permutation. Thus $K$ counts permutations from initialization through the last needed byte for these calls. A library may squeeze extra blocks, batch lanes or precompute part of the state. Those implementation choices can change the observed work.

## Integer recurrence

Let $m$ be the required number of acceptances. At stage $j$ out of $m$, exactly $f_j$ of the $D$ candidate values cause rejection. Writing $r_j$ for the number of rejections before success at that stage, the joint probability of one vector of run lengths is

$$
\Pr[(r_1,\ldots,r_m)] =
\frac{\prod_{j=1}^m (D-f_j) f_j^{r_j}}{D^{m+\sum_j r_j}} .
$$

This follows by multiplying the conditional probabilities of successive independent candidates. Set $A=\prod_j(D-f_j)$ and

$$
h_j(r)=[z^r]\prod_{i=1}^{j}(1-f_i z)^{-1}.
$$

Summing over all vectors with total $r$ gives $\Pr[N=m+r]=A h_m(r)/D^{m+r}$. Multiplying the generating function by its final linear factor gives

$$
h_j(r) = h_{j-1}(r)+f_j h_j(r-1),\qquad
h_j(0)=1,\qquad h_0(r)=0\text{ for }r>0.
$$

The script keeps one array for these coefficients. At each new rejection count it updates the array from left to right. Initialize $U_m=D^m-A$. At $n=m+r$ for $r>0$, compute

$$
U_n=D U_{n-1}-A h_m(r),\qquad \Pr[N>n]=U_n/D^n.
$$

For a byte budget $b\ge s$, set $n=g\lfloor (b-s)/w\rfloor$. For $n<m$ or $b<s$, the probability of overrun is one. Otherwise use the tail above. For constant $f_j=f$, this equals the probability of fewer than $m$ successes in $n$ Bernoulli trials with success probability $(D-f)/D$.

The distribution of $B$ follows by subtracting adjacent tails. For $K$, subtract tails at consecutive multiples of $R$. The Python methods `tail`, `pmf` and `block_pmf` return exact fractions. For one stream, the minimum budget is the first feasible draw boundary satisfying $2^t U_n \le D^n$ for a requested exponent $t$. The tests also check the immediately preceding byte.

For $c$ calls with per-call tail $p$, the probability of any overrun is bounded above by $\min(1,cp)$ without assuming independence, provided the individual probability bounds hold. Multiply the left side of the integer comparison by $c$ for this guarantee. For distinct inputs to the ideal XOF the exact probability is $1-(1-p)^c$. The matrix calculations use $k^2$ indexed inputs for ML-KEM and $k\ell$ for ML-DSA. These numbers apply to a single expansion, without assuming independent repeated expansions of the same matrix. They do not describe the outer rejection loop in ML-DSA signing.

## Conformance and scope

The statistical targets describe where a fast path can request more output. On overrun, preserve the state, continue the same stream and process candidates in order. Avoid discarding required bytes at a block boundary. A shorter quantile gives no authority to stop or to substitute a new input. Neither the probability calculation nor an ordinary benchmark establishes constant-time behavior or certification.

- [FIPS 203](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.203.pdf), Algorithm 7 and Appendix B, recommends leaving SampleNTT unbounded. If imposing a limit, the minimum is 280 three-byte draws, or 840 bytes.
- [FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf), Algorithms 29 to 31 and Appendix C, gives 221 bytes for SampleInBall, 894 bytes for RejNTTPoly and 481 bytes for RejBoundedPoly. The separate 121-iteration SampleInBall rule concerns an individual inner loop. The calculations here model the unrestricted sampler and its total output length. For a bounded implementation, follow the standard's failure and intermediate-state handling requirements.
- [FIPS 202](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.202.pdf), Sections 4 and 6, defines the sponge construction and SHAKE rates.

The tests compare the results with exhaustive small alphabets, the separate SampleInBall recurrence in Appendix C and direct binomial sums. They also verify that all three generated tables agree with current program output.
