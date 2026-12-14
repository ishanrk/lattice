#!/usr/bin/env python3
"""Check an LFK1 image against a separately trusted raw ML-DSA public key.

This checker has no key compiler or NTT dependency. It evaluates every
stored polynomial at all 256 FIPS 204 roots using ordinary field arithmetic.
"""
import argparse
from hashlib import sha256, shake_128
from pathlib import Path
from struct import Struct
import sys

Q = 8380417
SHAPES = {44: (4, 4), 65: (6, 5), 87: (8, 7)}
POLY = Struct('<256I')


def root(j):
    # 2 BitRev8(j) + 1, with bit zero contributing 256.
    exponent = 1 + sum(256 >> i for i in range(8) if (j >> i) & 1)
    return pow(1753, exponent, Q)


ROOTS = tuple(map(root, range(256)))


def sample(rho, row, column):
    """FIPS 204 ExpandA and RejNTTPoly for a single matrix entry."""
    xof = shake_128(rho + bytes((column, row)))
    # hashlib.digest(n) always returns a prefix. Preserve the unread offset
    # if further candidates are needed. 168 is divisible by three.
    offset = 0
    count = 0
    while True:
        block = xof.digest(offset + 168)[offset:]
        offset += 168
        for i in range(0, 168, 3):
            candidate = block[i] + 256 * block[i+1] + 65536 * (block[i+2] & 127)
            if candidate < Q:
                yield candidate
                count += 1
                if count == 256:
                    return


def check_key(level, pk, image):
    """Return the number of verified polynomials or raise ValueError."""
    if level not in SHAPES:
        raise ValueError('unsupported ML-DSA level')
    k, ell = SHAPES[level]
    # pkEncode stores rho and k sequences of 256 ten-bit values. Every
    # ten-bit pattern is legal. Exact byte comparison binds all of t1.
    if len(pk) != 32 + k * 320:
        raise ValueError('wrong raw public key length')
    start = 8 + len(pk)
    if len(image) != start + k * ell * POLY.size:
        raise ValueError('wrong image length')
    if image[:8] != b'LFK1' + bytes((level, 0, 0, 0)):
        raise ValueError('wrong magic, level or reserved bytes')
    if image[8:start] != pk:
        raise ValueError('embedded public key differs from trusted key')

    for row in range(k):
        for col in range(ell):
            pos = start + (row * ell + col) * POLY.size
            coefficients = POLY.unpack_from(image, pos)
            for i, value in enumerate(coefficients):
                if value >= Q:
                    raise ValueError(f'noncanonical coefficient at A[{row},{col}] degree {i}')
            descending = coefficients[::-1]
            expected = sample(pk[:32], row, col)
            for j, root in enumerate(ROOTS):
                value = 0
                for coefficient in descending:
                    value = (value * root + coefficient) % Q
                if value != next(expected):
                    raise ValueError(f'A[{row},{col}] differs at spectral index {j}')
    return k * ell


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('level', type=int, choices=SHAPES)
    parser.add_argument('pk', type=Path, help='trusted raw public key')
    parser.add_argument('image', type=Path, help='compiled LFK1 key image')
    args = parser.parse_args()
    try:
        # Bound host reads even for a malformed file larger than any image.
        with args.pk.open('rb') as stream:
            pk = stream.read(2592 + 1)
        with args.image.open('rb') as stream:
            image = stream.read(8 + 2592 + 56 * POLY.size + 1)
        n = check_key(args.level, pk, image)
    except (OSError, ValueError) as e:
        print(f'FAIL {e}', file=sys.stderr)
        return 1
    print(f'PASS ML-DSA-{args.level}  {n} polynomials  {n * 256} evaluations  '
          f'image SHA-256 {sha256(image).hexdigest()}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
