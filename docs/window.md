# Recovering ML-DSA verification coefficients in 688 bytes

The usual verification equation asks for a row of the polynomial vector

$$w = \operatorname{NTT}^{-1}(\widehat A \operatorname{NTT}(z)) - 2^{13} c\,t_1
\quad\text{in}\quad \mathbb F_q[X]/(X^{256}+1).$$

The public key contains a seed for $\widehat A$ and packed $t_1$. The signature contains the challenge seed, packed $z$ and the hint positions. The final hash needs only the packed high parts of $w$ in order. Can the implementation hash them **without ever allocating a complete polynomial**?

The minimal schedule in [tiny.c](../src/tiny.c) reconstructs 64 consecutive coefficients from 32-point transforms. It rereads the immutable key and signature, hashes the message once and never writes a temporary polynomial to flash. Its largest live field arrays have 64 and 32 entries.

![Memory map of the ordinary key mode with a 688-byte workspace and 288-byte stack](memory.svg)

## A contiguous frequency tile is a small quotient ring

Let $n=256$, $q=8380417$, and $\zeta=1753$ of order $512$ modulo $q$. Write $\mathrm{rev}_s$ for reversal of $s$ bits. At spectral index $j$, the evaluation point in the [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) ordering is

$$x_j = \zeta^{2\,\mathrm{rev}_8(j)+1}.$$

Take a power of two $m$ dividing $n$ and put $B=n/m$. For $j=gm+v$ with $0\le v<m$, reversing the two bit fields gives

$$\mathrm{rev}_8(j)= B\,\mathrm{rev}_{\log_2 m}(v)+\mathrm{rev}_{\log_2 B}(g).$$

Consequently $x_{gm+v}^m = r_g$ is independent of $v$, where

$$r_g = \zeta^{m(2\,\mathrm{rev}_{\log_2 B}(g)+1)}.$$

The $B$ values $r_g$ are the distinct roots of $Y^B+1$, in bit-reversed order. Each tile contains every root of $X^m-r_g$ once. This gives a factorization

$$X^n+1 = \prod_{g=0}^{B-1}(X^m-r_g).$$

The crucial implementation detail is contiguity. SHAKE128 emits the accepted entries of each public matrix polynomial in exactly the order needed by these tiles. A rejected draw leaves the tile index unchanged. A tile boundary leaves the SHAKE state and byte position unchanged.

## Fold a response directly from the signature

For $f(X)=\sum_i f_i X^i$, its residue modulo $X^m-r_g$ has coefficients

$$y_{g,i} = \sum_{u=0}^{B-1} f_{i+um} r_g^u,\qquad 0\le i<m.$$

The function `fold` evaluates each of these sums by Horner's rule while reading the packed signed coefficients of $z$ directly. It then applies only the butterfly stages inside the subtree rooted at this tile. An ordinary butterfly at half-length $h$ and local offset $a$ uses the twiddle at index $(n+gm+a)/(2h)$. Keeping the absolute tile offset is essential. Starting each tile at offset zero would evaluate the wrong roots.

Multiplication by the next $m$ accepted values of $\widehat A$ and inversion within that subtree give the residue of the product. Products for different columns can be added before or after this linear reconstruction. Full-row modes accumulate the pointwise products and perform one full inverse per row.

## Recover only the requested output window

Let $f$ now be a single column product. For any coefficient block $b$ the inverse formula is

$$f_{i+bm}=B^{-1}\sum_{g=0}^{B-1} y_{g,i}\,r_g^{-b}.$$

To prove it, substitute the expression for $y_{g,i}$. The multiplier of $f_{i+um}$ becomes $B^{-1}\sum_g r_g^{u-b}$. Each $r_g$ is the product of a fixed odd root and one of the $B$ roots of unity. For $u=b$ the sum is $B$. Otherwise the geometric sum vanishes, since $0<|u-b|<B$.

The minimal schedule chooses $m=32$, $B=8$. In one sweep it keeps two adjacent blocks $b$ and $b+1$. Multiplying the first weight by $r_g^{-1}$ produces the second. Complementing all bits of the tile index gives $r_g^{-1}=r_{B-1-g}$, so both weights use the ordinary twiddle table. Four sweeps at $b=0,2,4,6$ recover the row in order. Each sweep restarts a matrix stream at its **original** seed. No input-dependent cap is placed on the number of rejected draws.

The arithmetic uses Montgomery multiplication with $R=2^{32}$. Twiddle constants carry one factor $R$, whereas the pair of pointwise operands is unscaled. The product has factor $R^{-1}$. The unnormalized inverse contributes $m$ and the unnormalized projection contributes $B$. Thus both schedules arrive at scale $256/R$. The last multiplication by $R^2/256\bmod q=41978$ restores the ordinary representation. All stored residues lie in $[0,q)$ and fit into three bytes.

## From a window to the hash

After the row window is complete the transform scratch is free. Recompute SampleInBall there, storing eight sign bytes and up to 60 positions in insertion order. When a collision moves an existing term, its position changes and its sign label stays fixed. This requires 68 bytes of the released 96. One position scan per coefficient computes the signed negacyclic sum against the packed 10-bit $t_1$. A wrapped term changes sign. The magnitude before the shift is at most $60\cdot1023$, so subtraction of the scaled product fits a signed 32-bit word.

The verifier checks the strict response norm and canonical hint representation before the matrix loops. It consumes hints in coefficient order, applies UseHint and feeds each finished byte to SHAKE256. Both 4 and 6 bits per coefficient give whole bytes at every 64-coefficient boundary. It retains the running hash across all windows. The first 64 bytes of the coefficient area hold the public-key digest and message representative before any polynomial work starts.

| Resident storage | Minimal | Compact | Fast |
| --- | ---: | ---: | ---: |
| SHAKE256 transcript | 200 | 200 | 200 |
| SHAKE128 matrix or SHAKE256 challenge | 200 | 200 | 200 |
| Transform tile, later challenge | 96 | 192 | 768 |
| Output or spectral accumulator | 192 | 768 | 768 |
| **Total caller workspace** | **688** | **1,360** | **1,936** |
| Matrix sweeps per row | 4 | 1 | 1 |

For ML-DSA-87 the minimal mode opens $4\cdot 8\cdot 7=224$ matrix streams and regenerates 32 challenges. The compact mode opens 56 streams and regenerates eight challenges. The tradeoff is visible in [host timings](verification.md) and [Thumb instruction counts](../tests/arm/README.md). Workspace alone excludes stack. Inputs and descriptors are assumed readable in place and must remain immutable.

The [sweep lower bound](sweeps.md) shows why a 192-byte accumulator requires four sweeps in the independent-column model, even when only the rounded row is requested.

## Independent tests

Run `make tiny` for the short checks or `make algebra` for the full [C test](../tests/test_tiny_math.c).

* Evaluate all 256 monomials for both response encodings. Compare every folded transform output with direct modular exponentiation at the specified bit-reversed root.
* Check both hint values for both decomposition moduli at all 8,380,417 canonical residues.
* Replace only the SHAKE stream in the algebra test. For each of the 65,536 basis pairs $(z=X^i,\widehat A=e_j)$, the expected coefficient at position $r$ equals $x_j^{i-r}/256$. The test checks all 50,331,648 resulting coefficients across the three schedules. The synthetic stream starts with two completely rejected blocks and mixes rejected draws and high discarded bits thereafter.

Equality on the basis determines a bilinear map. This argument uses linearity of folding, the transforms and projection, and bilinearity of pointwise multiplication. The basis test alone cannot exclude arbitrary nonlinear implementation errors. Independent [real signature replays](tiny-tests.md) check the integrated hash, encoding and verification decisions.

## Related work

The starting points are the [FIPS 204 algorithms](https://doi.org/10.6028/NIST.FIPS.204) and prior low-memory implementations, including [Bos, Renes and Sprenkels](https://eprint.iacr.org/2022/323) and [the pqm4 benchmark collection](https://github.com/mupq/pqm4/tree/1e8dc49a41a51682a944db28d47ff71e6cc48696). The specific experiment here combines an ordered two-block projection, replay of the public streams, and a linked Thumb memory check. Its results concern this build and the stated memory accounting. No priority claim is made.
