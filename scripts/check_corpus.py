#!/usr/bin/env python3
"""Compare lat_matrix to hashlib on the pinned BTVG-MLKEM key generation sets."""

import argparse
import csv
import ctypes as ct
import hashlib
import json
from pathlib import Path


# Byte hashes of the published JSON, including the per-entry iteration annotations.
REVISION = "0cfbfffaf230fd088ed67ff3b536bd97ebae8c40"
SETS = {
    2: ("mlkem512-n32-h2F3BDE49", "e9dd9baf14f4a49eda0713e761671ed958ab737dd486f06d5337ddda7a483276"),
    3: ("mlkem768-n42-h523BACDC", "0fa8a214f831b89e2233b7a6e36952758454b952d08d3acdc0a6f9f786b8cf2c"),
    4: ("mlkem1024-n17-hFD044788", "a7c348e0c589bbc84e8c69813f0fd740e2444fa0ab9ef411b4f0f8712a6903c6"),
}
POLICIES = ("scalar", "lockstep", "packed", "tiled")


class Work(ct.Structure):
    _fields_ = [
        ("scalar_calls", ct.c_uint32),
        ("vector_calls", ct.c_uint32),
        ("useful_blocks", ct.c_uint32),
        ("refills", ct.c_uint32),
        ("blocks", ct.c_uint32 * 16),
    ]


def load_matrix(path):
    matrix = ct.CDLL(str(path.resolve())).lat_matrix
    matrix.restype = ct.c_int
    matrix.argtypes = (
        ct.POINTER(ct.c_uint16), ct.POINTER(ct.c_uint8),
        ct.c_uint, ct.c_uint, ct.c_uint, ct.POINTER(Work),
    )
    return matrix


def check_equal(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label}: expected {expected}, got {actual}")


def read_set(repo, k):
    name, digest = SETS[k]
    path = repo / "published" / (name + "-keyGen.json")
    data = path.read_bytes()
    check_equal(f"{path} SHA-256 for {REVISION}", hashlib.sha256(data).hexdigest(), digest)
    document = json.loads(data)
    return bytes.fromhex(document["source"]["seed"]), document["testGroups"][0]["tests"]


def matrix_seed(seed, case, k, label):
    # Independently check BTVG's derivation before applying K-PKE.KeyGen.
    index = case["index"].to_bytes(8, "little")
    material = hashlib.shake_256(b"BTVG-MLKEM-v1" + seed + index).digest(64)
    check_equal(f"{label} d,z", material, bytes.fromhex(case["d"] + case["z"]))
    rho = hashlib.sha3_512(material[:32] + bytes([k])).digest()[:32]
    check_equal(f"{label} rho", rho, bytes.fromhex(case["ek"])[-32:])
    return rho


def sample_ntt(stream_seed):
    """FIPS 203 Algorithm 7. Count triples even if only the first value is used."""
    shake = hashlib.shake_128(stream_seed)
    poly = []
    start, end = 0, 3 * 168
    while True:
        # hashlib.digest returns a prefix each time. Consume only its new suffix.
        data = shake.digest(end)
        for i in range(start, end, 3):
            word = int.from_bytes(data[i:i + 3], "little")
            for value in (word & 4095, word >> 12):
                if value < 3329:
                    poly.append(value)
                    if len(poly) == 256:
                        return poly, i // 3 + 1
        start, end = end, end + 168


def reference(rho, k, transpose, case, label):
    coefficients, iterations = [], []
    for row in range(k):
        for col in range(k):
            i, j = (col, row) if transpose else (row, col)
            poly, count = sample_ntt(rho + bytes([j, i]))
            check_equal(f"{label} iterations at output ({row},{col})",
                        count, case["entryIterations"][i * k + j])
            coefficients.extend(poly)
            iterations.append(count)
    check_equal(f"{label} total iterations", sum(iterations), case["iterations"])
    blocks = [(count + 55) // 56 for count in iterations]
    check_equal(f"{label} extra blocks", sum(blocks) - 3 * k * k, case["extraBlocks"])
    return coefficients, blocks


def group_maxima(blocks, k, tiled):
    """One x4 call per block through the slowest stream in each group."""
    if not tiled:
        return [max(blocks[i:i + 4]) for i in range(0, len(blocks) - 3, 4)]
    # Index a tile by the two high bits of its coordinates on a 4x4.
    # For a 3x3, the remaining four off-corner entries are a single group.
    groups = {}
    for index, length in enumerate(blocks):
        i, j = divmod(index, k)
        if k == 3 and i == j == 2:
            continue
        tile = (max(i, j) == 2) if k == 3 else (i // 2, j // 2)
        groups[tile] = max(groups.get(tile, 0), length)
    return list(groups.values())


def work_counts(blocks, sequential, tiled):
    """For each policy return (scalar permutations, four-way permutations, refills)."""
    n = len(blocks)
    full = n - n % 4
    singleton = sum(blocks[full:])
    initial = 3 * (full // 4 + n - full)
    # Treat each unfinished stream as a job of length b - 3. The next job
    # starts on the first lane to become free. The minimum final load is
    # the last round with four busy lanes, even if their depths differ.
    loads = [0] * 4
    for length in blocks[:full]:
        loads[0] += length - 3
        loads.sort()
    packed_x4 = 3 * (full // 4) + loads[0]
    useful = sum(blocks)
    packed_scalar = useful - 4 * packed_x4
    return (
        (useful, 0, useful - 3 * n),
        (singleton, sum(sequential), singleton + sum(sequential) - initial),
        (packed_scalar, packed_x4, packed_scalar + packed_x4 - initial),
        (singleton, sum(tiled), singleton + sum(tiled) - initial),
    )


def check_c(matrix, rho, k, transpose, policy, label, coefficients, blocks, counts):
    label += " " + POLICIES[policy]
    state = Work()
    seed = (ct.c_uint8 * 32).from_buffer_copy(rho)
    output = (ct.c_uint16 * len(coefficients))()
    ct.memset(output, 0xff, ct.sizeof(output))
    status = matrix(output, seed, k, transpose, policy, ct.byref(state))
    check_equal(label + " status", status, 0)
    check_equal(label + " blocks", state.blocks[:k * k], blocks)
    check_equal(label + " useful blocks", state.useful_blocks, sum(blocks))
    check_equal(label + " (scalar, x4, refills)",
                (state.scalar_calls, state.vector_calls, state.refills), counts)
    if output[:] != coefficients:
        for position, value in enumerate(coefficients):
            entry, coeff = divmod(position, 256)
            check_equal(f"{label} output {divmod(entry, k)} coefficient {coeff}",
                        output[position], value)


def run(repo, matrix):
    rows = []
    for k, (name, _) in SETS.items():
        seed, tests = read_set(repo, k)
        for case in tests:
            tag = f"{name} tcId {case['tcId']}"
            rho = matrix_seed(seed, case, k, tag)
            for transpose, order in enumerate(("A", "AT")):
                label = f"{tag} {order}"
                coefficients, blocks = reference(rho, k, transpose, case, label)
                sequential = group_maxima(blocks, k, False)
                tiled = group_maxima(blocks, k, True)
                row = dict(
                    vector_set=name, tcId=case["tcId"], index=case["index"],
                    role=case["role"], tier=case["tier"], order=order,
                    k=k, iterations=case["iterations"], useful_blocks=sum(blocks),
                    entry_blocks=" ".join(map(str, blocks)),
                    lockstep_maxima=" ".join(map(str, sequential)),
                    tiled_maxima=" ".join(map(str, tiled)),
                )
                for policy, counts in enumerate(work_counts(blocks, sequential, tiled)):
                    if matrix is not None:
                        check_c(matrix, rho, k, transpose, policy, label, coefficients, blocks, counts)
                    s, v, r = counts
                    prefix = POLICIES[policy] + "_"
                    row[prefix + "scalar_calls"] = s
                    row[prefix + "vector_calls"] = v
                    row[prefix + "refills"] = r
                    row[prefix + "unused_lanes"] = s + 4 * v - sum(blocks)
                rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="local BTVG-MLKEM checkout")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--lib", type=Path, help="shared library exporting lat_matrix")
    mode.add_argument("--reference-only", action="store_true", help="check annotations without C")
    parser.add_argument("--csv", type=Path, help="write one row per key and matrix order")
    args = parser.parse_args()
    try:
        matrix = None if args.reference_only else load_matrix(args.lib)
        rows = run(args.repo, matrix)
        if args.csv:
            with args.csv.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
                writer.writeheader()
                writer.writerows(rows)
    except (AttributeError, OSError, ValueError) as exc:
        parser.error(str(exc))

    entries = sum(row["k"] ** 2 for row in rows)
    print(f"BTVG-MLKEM {REVISION}: {len(rows) // 2} keys, {len(rows)} matrices, "
          f"{entries} independently generated polynomials")
    if matrix is None:
        print("Reference only. No C library checked.")
    else:
        print(f"PASS: {len(rows) * len(POLICIES)} C calls, "
              f"{entries * len(POLICIES) * 256:,} coefficients and all work counters")
    for a, at in zip(rows[0::2], rows[1::2]):
        if a["lockstep_vector_calls"] != at["lockstep_vector_calls"]:
            print(f"{a['vector_set']} tcId {a['tcId']} lockstep x4 calls: "
                  f"A {a['lockstep_vector_calls']}, AT {at['lockstep_vector_calls']}")


if __name__ == "__main__":
    main()
