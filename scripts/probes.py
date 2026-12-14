"""Find and independently check ML-KEM inputs with two specified SHAKE refills."""

import argparse
import csv
import ctypes as ct
import hashlib
import itertools
from pathlib import Path

from check_corpus import (Work, check_c, check_equal, group_maxima, load_matrix,
                          sample_ntt, work_counts)


ROOT = Path(__file__).resolve().parents[1]
FIELDS = ["k", "a", "b", "counter", "rho", "compact", "row_A", "row_AT", "tile"]
COMPACT = {
    3: {(1, 4), (2, 4), (4, 5)},
    4: {(0, 3), (0, 7), (0, 11), (1, 2), (1, 3), (1, 6), (1, 7), (1, 10),
        (1, 15), (2, 5), (2, 6), (2, 12), (2, 14), (2, 15), (3, 7), (3, 11),
        (3, 15), (5, 6), (5, 11), (6, 10), (6, 11), (6, 13), (7, 10), (7, 14)},
}


def transpose(i, k):
    return (i % k) * k + i // k


def pairs(k):
    """One representative per nontrivial orbit."""
    for pair in itertools.combinations(range(8 if k == 3 else 16), 2):
        if pair < tuple(sorted(transpose(i, k) for i in pair)):
            yield pair


def seed(k, counter):
    # Synthetic d for reproducibility. Never use these inputs for actual keys.
    return hashlib.sha3_512(counter.to_bytes(32, "little") + bytes([k])).digest()[:32]


def find(k, matrix, budget):
    """Collect first hits in counter order with the compiled sampler."""
    wanted = {bytes(4 if i in pair else 3 for i in range(k*k)): pair
              for pair in pairs(k)}
    work = Work()
    output = (ct.c_uint16 * (256*k*k))()
    hits = {}
    for n in range(budget):
        rho = (ct.c_uint8 * 32).from_buffer_copy(seed(k, n))
        check_equal("search status", matrix(output, rho, k, 0, 1, ct.byref(work)), 0)
        if work.useful_blocks == 3*k*k + 2:
            pair = wanted.pop(bytes(work.blocks[:k*k]), None)
            if pair:
                hits[pair] = n
                if not wanted:
                    return hits
    raise ValueError(f"increase --budget, missing k={k} pairs {list(wanted.values())}")


def replay(k, pair, n, matrix):
    """Independently derive every coefficient and block count before calling C."""
    rho = seed(k, n)
    row_calls, tile_calls = [], []
    for t in (0, 1):
        label = f"k={k} pair={pair} counter={n} transpose={t}"
        expected, blocks = [], []
        for pos in range(k*k):
            src = transpose(pos, k) if t else pos
            i, j = divmod(src, k)
            poly, triples = sample_ntt(rho + bytes([j, i]))
            expected.extend(poly)
            blocks.append((triples + 55) // 56)
            check_equal(f"{label} depth[{pos}]", blocks[-1], 3 + (src in pair))
        row = group_maxima(blocks, k, False)
        tile = group_maxima(blocks, k, True)
        row_calls.append(sum(row))
        tile_calls.append(sum(tile))
        for policy, counts in enumerate(work_counts(blocks, row, tile)):
            check_c(matrix, rho, k, t, policy, label, expected, blocks, counts)
    check_equal("tiled symmetry", tile_calls[0], tile_calls[1])
    values = [k, *pair, n, rho.hex(), int(pair in COMPACT[k]), *row_calls, tile_calls[0]]
    return dict(zip(FIELDS, map(str, values)))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lib", type=Path, default=ROOT / "build/liblattice.so")
    p.add_argument("--csv", type=Path, default=ROOT / "vectors/transpose.csv")
    p.add_argument("--generate", action="store_true", help="search and write --csv")
    p.add_argument("--budget", type=int, default=1000000, help="search limit per k")
    args = p.parse_args()
    matrix = load_matrix(args.lib)
    result = []
    if not args.generate:
        with args.csv.open(newline="") as f:
            rows = list(csv.DictReader(f))
        check_equal("fixture count", len(rows), 66)
    for k in (3, 4):
        if args.generate:
            hits = find(k, matrix, args.budget)
        checks = []
        for pair in pairs(k):
            n = hits[pair] if args.generate else int(rows[len(result)]["counter"])
            entry = replay(k, pair, n, matrix)
            if not args.generate:
                check_equal(f"k={k} {pair}", entry, rows[len(result)])
            checks.append(entry)
            result.append(entry)
        mismatches = sum(r["row_A"] != r["row_AT"] for r in checks)
        size = sum(int(r["compact"]) for r in checks)
        check_equal("suite size", (len(checks), size), (12, 3) if k == 3 else (54, 24))
        mask = sum(int(row["compact"]) << i for i, row in enumerate(checks))
        check_equal("census mask", mask, 0x910 if k == 3 else 0x53ac9343426f4)
        print(f"k={k}  probes={len(checks)}  compact={size}  "
              f"row-major mismatches={mismatches}  tiled mismatches=0")
    if args.generate:
        with args.csv.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(result)


if __name__ == "__main__":
    main()
