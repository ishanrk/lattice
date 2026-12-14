# The smallest complete set of pair tests

**Three tests suffice at dimension three and 24 at dimension four. No smaller sets of pair tests work.** This is a statement about a specific batching model. The proof below consists of a reduction to a finite hitting-set problem and a reproducible exhaustive calculation.

## What a test observes

Index the entries of a square matrix in row-major order starting at zero. Let $T$ transpose the matrix. A layout partitions the positions into unordered groups of four. At dimension three, position 8 runs separately and the groups partition positions 0 through 7. The same layout is used for both orientations.

One test raises exactly two entries from depth three to depth four. It records whether transposition changes the sum of the maximum depths of the groups. Let $B(i,j)$ indicate that the two positions share a group. Raising both costs one extra call if they share a group and two otherwise. Thus test $\{i,j\}$ detects a layout precisely when

$$B(i,j)\ne B(Ti,Tj).$$

A layout passes all tests if and only if $T$ preserves this equivalence relation, or equivalently permutes the groups. A pair involving the fixed scalar contributes no information. A transpose-fixed unordered pair always passes. The two pairs in a nontrivial transpose orbit give identical pass or fail results. One representative per nontrivial orbit covers the entire set of possible pair observations.

The minimum here applies to exact classification using these pass or fail observations. More general depth patterns, separate traces of the groups, other scalar positions and schedules that change in response to the data fall outside the claim. A deterministic adaptive procedure using just the same observations has the same worst-case lower bound. Follow its path on which all answers are passes. The tests on that path must already exclude every asymmetric layout.

## A complete set attaining each bound

Each entry below is an unordered pair of positions.

| Dimension | Tests |
| --- | --- |
| 3 | (1, 4), (2, 4), (4, 5) |
| 4 | (0, 3), (0, 7), (0, 11), (1, 2), (1, 3), (1, 6) |
| 4 | (1, 7), (1, 10), (1, 15), (2, 5), (2, 6), (2, 12) |
| 4 | (2, 14), (2, 15), (3, 7), (3, 11), (3, 15), (5, 6) |
| 4 | (5, 11), (6, 10), (6, 11), (6, 13), (7, 10), (7, 14) |

At dimension three, give each position its group label $x_i$ in $\{0,1\}$. For each swapped pair, let $d_i=x_i\oplus x_{Ti}$. Both members give the same value, and a fixed point has $d_i=0$. The outcome for any pair is $d_i\oplus d_j$. Comparing each swapped pair against fixed point 4 therefore reads the three independent coordinates directly. All eight assignments to those three bits occur. If the number of split pairs is 0, 1, 2 or 3, assign one member of each split pair to group one and complete it respectively with two intact pairs, one intact pair and one fixed point, one intact pair, or one fixed point. This always gives four entries. Fewer than three linear observations have a nonzero kernel and would miss some layout.

## A finite proof for dimension four

For each layout, form the **set of all tests that detect it**. A complete suite must intersect every nonempty set. The empty sets are the symmetric layouts. The code in [minimum.c](../scripts/minimum.c) uses one bit per test. It assigns positions to groups in increasing order, either joining a nonfull group or creating the next new group. This fixes the group labels by order of first appearance, so every unordered partition occurs exactly once. Each same-group pair toggles its orbit bit. Both orientations together cancel, leaving exactly the tests that detect the layout.

The code checks the proposed compact set against *every* nonempty row. An independent [census](../scripts/census.c) compares both the full and compact suites with direct set transposition. These two checks establish sufficiency.

For necessity we can discard constraints. Retain just the distinct nonempty rows with at most nine set bits. There are 14,370 at dimension four. Proving that even these rows cannot all be hit by 23 tests excludes any complete set of size 23 or less. No assumption that the short rows capture every long row is needed.

### Removing equivalent choices

Transpose acts on the grouped positions as $f$ fixed points and $s$ swapped pairs. At dimension four, $(f,s)=(4,6)$. At dimension three, $(f,s)=(2,3)$ after omitting the scalar. The test universe has two parts.

1. A fixed point and a swapped pair define one test. These $fs$ tests can be arranged as an $f$ by $s$ binary matrix of selected tests.
2. Two distinct swapped pairs define two tests, one for each relative choice of endpoints. These account for $2\binom{s}{2}$ tests.

Any permutation of the fixed points and any permutation of the swapped pairs commute with transpose when the two members of each pair move together. Such relabelings map allowed partitions bijectively to allowed partitions. They permute the test columns of the incidence problem, preserving cardinalities and the family of retained rows. Even though the second part also moves, all choices for it remain available. Consequently one representative per row and column permutation class of the first part suffices.

The verifier enumerates nondecreasing lists of column masks to remove column order. It encodes each resulting multiset by its histogram, using three bits for each count since there are at most six columns. It keeps the least histogram code over every permutation of the fixed points. This leaves 3,250 classes at dimension four and 13 at dimension three.

### Searching the remaining tests

For each representative, subtract the number of selected tests from the budget of 23, or 2 at dimension three. Remove all rows hit already. Delete all first-part tests from the remaining rows. An empty row makes that choice impossible.

In the second part, select one shortest remaining row. Every valid completion must choose at least one of its tests. Branch on the first selected one, excluding earlier alternatives in later branches. In each branch, remove all rows it hits and reduce the budget by one. If a set of pairwise disjoint remaining rows outnumbers the available budget, prune the branch. Each of those rows requires a different test. The search fails for every representative. This establishes necessity without relying on a solver or an estimate of the number of unexplored cases.

## Reproducing the proof

From the project root, use a C11 compiler. The programs take no external data.

~~~sh
mkdir -p build
cc -O3 -std=c11 scripts/census.c -o build/census
cc -O3 -std=c11 scripts/minimum.c -o build/minimum
./build/census
./build/minimum
~~~

| Dimension | Layouts | Symmetric | Full tests | Reduced constraints | Matrix classes | Search nodes | Minimum |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 | 35 | 3 | 12 | 7 | 13 | 8 | 3 |
| 4 | 2,627,625 | 1,125 | 54 | 14,370 | 3,250 | 1,060,380 | 24 |

The compact suites minimize the number of tests for perfect observations. The full suites have a separate useful property. Each asymmetric layout has at least six detecting tests, which keeps classification possible even if any five results are missing.
