"""Exact joint occupancy of slow rows and columns for four-lane SampleNTT."""
from collections import Counter
from fractions import Fraction
from math import comb, log2


def fail(blocks):
    """Fewer than 256 successes in 112*blocks uniform 12-bit candidates."""
    n = 112 * blocks
    numerator = sum(comb(n, j)*3329**j*767**(n-j)
                    for j in range(min(256, n+1)))
    return Fraction(numerator, 4096**n)


def joint(k, m, rows, cols):
    """Binary k by k matrices with m ones, rows occupied rows, cols occupied columns."""
    if not (0 <= m <= k*k and 0 <= rows <= k and 0 <= cols <= k):
        return 0
    # Choose both supports, then exclude any empty row or column inside them.
    return comb(k, rows)*comb(k, cols)*sum(
        (-1)**(rows+cols-i-j)*comb(rows, i)*comb(cols, j)*comb(i*j, m)
        for i in range(rows+1) for j in range(cols+1))


def histogram(k):
    return Counter({(m,r,c): ways for m in range(k*k+1)
                    for r in range(k+1) for c in range(k+1)
                    if (ways := joint(k,m,r,c))})


def mismatch(k, p):
    """Exact event for one refill wave. p is a Fraction, never a rounded float."""
    by_weight = Counter()
    for (m, r, c), n in histogram(k).items():
        if r != c:
            by_weight[m] += n
    return sum(n*p**m*(1-p)**(k*k-m) for m,n in by_weight.items())


def schedules(k, tile):
    if k not in (2, 3, 4):
        raise ValueError("ML-KEM dimension must be 2, 3 or 4")
    if not tile:
        return [tuple(range(i, min(i+4, k*k))) for i in range(0, k*k, 4)]
    if k == 3:
        return [(0,1,3,4), (2,5,6,7), (8,)]
    return [(i*k+j, i*k+j+1, (i+1)*k+j, (i+1)*k+j+1)
            for i in range(0,k,2) for j in range(0,k,2)]


def transpose(k, i):
    return i % k * k + i // k


def certify(k, batches):
    """A partition is invariant for every depth iff transpose permutes its cells."""
    if sorted(i for batch in batches for i in batch) != list(range(k*k)):
        raise ValueError("not a partition")
    groups = {frozenset(b) for b in batches}
    return all(frozenset(transpose(k,i) for i in b) in groups for b in groups)


def main():
    k = 4
    p = fail(3)
    q = fail(4)
    h = histogram(k)
    prob = mismatch(k,p)
    print(f'Fourth block per entry           {float(p):.12g}')
    print(f'Row vs column refill mismatch    {float(prob):.12g}')
    print(f'Absolute bound for later waves   {float(k*k*q):.6g}')
    print(f'All four rows refill             {float((1-(1-p)**4)**4):.12g}')
    print(f'At least one fifth block, bound  2^({log2(float(k*k*q)):.5f})')
    print('Slow entries   patterns   different refill counts   conditional probability')
    for m in range(k*k+1):
        n = sum(v for (w,r,c),v in h.items() if w==m and r!=c)
        print(f'{m:12} {comb(16,m):10} {n:25} {str(Fraction(n,comb(16,m))):>20}')
    for k in (2,3,4):
        print('k =',k,'transpose invariant, row order / tiled',
              certify(k,schedules(k,False)),certify(k,schedules(k,True)))


if __name__ == '__main__':
    main()
