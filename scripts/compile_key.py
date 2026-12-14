"""Compile a raw ML-DSA public key to an LFK1 coefficient image."""
import argparse
import os
from hashlib import shake_128
from pathlib import Path
import struct
import tempfile

Q = 8380417
N = 256
SHAPES = {44: (4, 4), 65: (6, 5), 87: (8, 7)}
ROOTS = [pow(1753, int(f"{i:08b}"[::-1], 2), Q) for i in range(N)]


def sample(seed, row, col):
    """FIPS 204 RejNTTPoly with unbounded rejection and a growing prefix."""
    xof = shake_128(seed + bytes([col, row]))
    values = []
    offset, size = 0, 840
    while len(values) < N:
        block = xof.digest(size)
        for j in range(offset, size, 3):
            x = int.from_bytes(block[j:j+3], "little") & 0x7fffff
            if x < Q:
                values.append(x)
                if len(values) == N:
                    return values
        offset, size = size, 2 * size


def coefficients(values):
    """Ordinary residues in increasing degree, without Montgomery scaling."""
    a = list(values)
    k, width = N, 1
    while width < N:
        for base in range(0, N, 2 * width):
            k -= 1
            for j in range(base, base + width):
                u, v = a[j], a[j + width]
                a[j] = (u + v) % Q
                a[j + width] = ((v - u) * ROOTS[k]) % Q
        width *= 2
    inv = pow(N, -1, Q)
    return [x * inv % Q for x in a]


def compile_key(level, pk):
    if level not in SHAPES:
        raise ValueError("expected level 44, 65 or 87")
    k, length = SHAPES[level]
    if len(pk) != 32 + 320 * k:
        raise ValueError("expected a raw public key of the selected length")
    out = bytearray(b"LFK1" + bytes([level, 0, 0, 0]) + pk)
    for row in range(k):
        for col in range(length):
            a = coefficients(sample(pk[:32], row, col))
            out.extend(struct.pack("<256I", *a))
    return bytes(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("level", type=int, choices=SHAPES)
    parser.add_argument("public_key", type=Path)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        if args.image.exists() and args.public_key.samefile(args.image):
            parser.error("input and output must be different files")
        with args.public_key.open("rb") as src:
            image = compile_key(args.level, src.read(2593))
        with tempfile.TemporaryDirectory(dir=args.image.parent) as tmp:
            staging = Path(tmp) / "image"
            staging.write_bytes(image)
            os.replace(staging, args.image)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"ML-DSA-{args.level} compiled to {len(image)} bytes")


if __name__ == "__main__":
    main()
