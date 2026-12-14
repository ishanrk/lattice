"""Give a public ML-KEM test input for an asymmetric four-way batch layout."""

import argparse
from collections import Counter
import csv

from check_corpus import sample_ntt
from probes import COMPACT, ROOT, check_equal, seed, transpose


def parse(rows):
    """Equal characters share one batch. The last 3x3 entry runs alone."""
    k = len(rows)
    if k not in (3, 4) or any(len(row) != k for row in rows):
        raise ValueError("give three strings of length three or four of length four")
    layout = "".join(rows)
    if k == 3 and layout[-1] in layout[:-1]:
        raise ValueError("the bottom right entry must be a singleton for k=3")
    if sorted(Counter(layout).values()) != ([1, 4, 4] if k == 3 else [4] * 4):
        raise ValueError("each batch must contain four entries apart from the singleton")
    return k, layout


def preserves(k, layout):
    """Compare the whole sets of batch members independently of all probes."""
    groups = {frozenset(i for i, g in enumerate(layout) if g == label)
              for label in set(layout)}
    return all(frozenset(transpose(i, k) for i in group) in groups for group in groups)


def counts(k, layout, a, b):
    base = 3 * (k*k // 4)
    return (base + 1 + (layout[a] != layout[b]),
            base + 1 + (layout[transpose(a, k)] != layout[transpose(b, k)]))


def diagnose(rows, path=ROOT / "vectors/transpose.csv"):
    k, layout = parse(rows)
    with path.open(newline="") as f:
        records = [r for r in csv.DictReader(f) if int(r["k"]) == k and int(r["compact"])]
    keys = [(int(r["a"]), int(r["b"])) for r in records]
    check_equal("compact pairs", keys, sorted(COMPACT[k]))
    hits = []
    for (a, b), r in zip(keys, records):
        normal, transposed = counts(k, layout, a, b)
        if normal != transposed:
            hits.append((a, b, normal, transposed, r))
    check_equal("geometric criterion", not hits, preserves(k, layout))
    if not hits:
        return "Transpose preserves the batches. Equal x4 counts at every refill depth."
    a, b, normal, transposed, r = hits[0]
    rho = seed(k, int(r["counter"]))
    check_equal("seed", rho.hex(), r["rho"])
    # Recompute the witness with hashlib only, even before building the library.
    depths = [(sample_ntt(rho + bytes([i % k, i // k]))[1] + 55) // 56
              for i in range(k*k)]
    check_equal("refills", depths, [3 + (i in (a, b)) for i in range(k*k)])
    return (f"{len(hits)} of {len(records)} compact probes distinguish A from its transpose.\n"
            f"Counter {r['counter']} needs a fourth block at {divmod(a, k)} and {divmod(b, k)}.\n"
            f"Four-way calls for A = {normal}, for its transpose = {transposed}.\n"
            f"rho = {rho.hex()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Examples: AAAA BBBB CCCC DDDD or AAB AAB BBC")
    parser.add_argument("rows", nargs="+", help="one character per position, one string per row")
    args = parser.parse_args()
    try:
        print(diagnose(args.rows))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
