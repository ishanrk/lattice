#!/usr/bin/env python3
"""Compare lattice with mlkem-native and all published BTVG-MLKEM v1 cases."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
NATIVE = "4d69d6b0358e678e3a694ea1bb8404a41770f68e"  # v2.1.0
BTVG = "0cfbfffaf230fd088ed67ff3b536bd97ebae8c40"  # v0.0.6
SETS = {
    512: ("mlkem512-n32-h2F3BDE49", 32),
    768: ("mlkem768-n42-h523BACDC", 42),
    1024: ("mlkem1024-n17-hFD044788", 17),
}
POLICIES = (0, 1, 2, 3)
# All probes, asymmetric probes, compact subset, asymmetric compact probes.
PROBES = {768: (12, 6, 3, 1), 1024: (54, 24, 24, 10)}


def git(repo, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", repo, *args])


def require_revision(repo, pin):
    actual = git(repo, "rev-parse", "HEAD").decode().strip()
    if actual != pin:
        raise SystemExit(f"{repo} must be at {pin}, found {actual}")


def prepare_source(repo, target):
    # Use committed objects only. Never compile a dirty worktree or edit upstream.
    data = git(repo, "archive", "--format=tar", NATIVE, "mlkem")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            if member.isdir():
                continue
            path = target / member.name
            if not member.isfile() or not path.resolve().is_relative_to(target / "mlkem"):
                raise SystemExit(f"Unexpected source archive entry {member.name}")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(archive.extractfile(member).read())

    impl = target / "mlkem" / "src" / "indcpa.c"
    src = impl.read_text(encoding="utf-8")
    signature = "void mlk_gen_matrix("
    marker = "#undef mlk_pack_pk\n"
    if src.count(signature) != 1 or src.count(marker) != 1:
        raise SystemExit("Unexpected mlkem-native source layout")
    src = src.replace(signature, "void replay_reference_matrix(")
    src = src.replace(marker, '#include "bridge.inc"\n' + marker)
    impl.write_text(src, encoding="utf-8")

    # Instrument logical FIPS 202 calls above the portable or assembly backend.
    for slot, suffix, sites in [(0, "x4", 2), (1, "", 3)]:
        path = target / "mlkem" / "src" / "fips202" / f"fips202{suffix}.c"
        src = path.read_text(encoding="utf-8")
        call = f"mlk_keccakf1600{suffix}_permute(s);"
        if src.count(call) != sites:
            raise SystemExit(f"Unexpected permutation sites in {path.name}")
        src = src.replace(call, f"++reference_permutations[{slot}];\n    {call}")
        path.write_text(src, encoding="utf-8")


def expected_trace(level, pair):
    # Each 168-byte SHAKE128 block contains 56 three-byte iterations.
    k = level // 256
    depths = [(it + 55) // 56 for it in pair["entryIterations"]]
    transposed = [depths[c * k + r] for r in range(k) for c in range(k)]

    def counts(values):
        limit = len(values) // 4 * 4
        x4 = sum(max(values[i:i + 4]) for i in range(0, limit, 4))
        return bytes([x4, sum(values[limit:])])

    return counts(depths) + 3 * counts(transposed)


def cases(repo, level):
    stem, count = SETS[level]

    def groups(mode):
        path = f"published/{stem}-{mode}.json"
        data = json.loads(git(repo, "show", f"{BTVG}:{path}"))
        if data["source"]["set"] != stem or data["mode"] != mode:
            raise SystemExit(f"Unexpected corpus header in {path}")
        return data["testGroups"]

    (keys,) = groups("keyGen")
    enc, dec = groups("encapDecap")
    keys, enc, dec = keys["tests"], enc["tests"], dec["tests"]
    if (len(keys), len(enc), len(dec)) != (count, count, 2 * count):
        raise SystemExit(f"Unexpected case count in {stem}")
    for i in range(count):
        pair, encaps = keys[i], enc[i]
        good, bad = dec[2 * i:2 * i + 2]
        for row in (pair, encaps, good, bad):
            if row["case"] != i or row["ek"] != pair["ek"] or row["dk"] != pair["dk"]:
                raise SystemExit(f"Unmatched key in {stem} case {i}")
        if good["c"] != encaps["c"] or good["k"] != encaps["k"] or bad["c"] == good["c"]:
            raise SystemExit(f"Unmatched decapsulation in {stem} case {i}")
        inputs = bytes.fromhex(pair["d"] + pair["z"] + encaps["m"] + bad["c"])
        outputs = {
            "encapsulation key": pair["ek"], "decapsulation key": pair["dk"],
            "ciphertext": encaps["c"], "encapsulation": encaps["k"],
            "decapsulation": good["k"], "implicit rejection": bad["k"],
        }
        fields = {name: bytes.fromhex(s) for name, s in outputs.items()}
        fields["reference permutation counts"] = expected_trace(level, pair)
        yield inputs, fields


def run_probes(exe, level, rows):
    k = level // 256
    selected = [row for row in rows if int(row["k"]) == k]
    request = bytearray()
    for row in selected:
        d = int(row["counter"]).to_bytes(32, "little")
        rho = hashlib.sha3_512(d + bytes([k])).digest()[:32]
        if row["rho"] != rho.hex() or row["compact"] not in ("0", "1"):
            raise SystemExit(f"Invalid ML-KEM-{level} probe at counter {row['counter']}")
        request.append(0xff)
        request.extend(rho)
    trace = subprocess.check_output([exe], input=bytes(request))
    if len(trace) != 4 * len(selected):
        raise SystemExit(f"Unexpected ML-KEM-{level} probe trace length")
    scalar = 3 if k == 3 else 0
    different = compact = compact_different = 0
    for i, row in enumerate(selected):
        observed = tuple(trace[4*i:4*i+4])
        expected = (int(row["row_A"]), scalar, int(row["row_AT"]), scalar)
        if observed != expected:
            raise SystemExit(f"ML-KEM-{level} probe counter {row['counter']} "
                             f"expected {expected}, observed {observed}")
        changed = observed[0] != observed[2]
        different += changed
        if row["compact"] == "1":
            compact += 1
            compact_different += changed
    counts = (len(selected), different, compact, compact_different)
    if counts != PROBES[level]:
        raise SystemExit(f"ML-KEM-{level} probe totals {counts}, expected {PROBES[level]}")
    print(f"ML-KEM-{level} upstream x4 counts differ for {different} of {len(selected)} "
          f"probes, including {compact_different} of {compact} compact probes")
    return counts


def run_level(args, tmp, level, rows):
    exe = tmp / f"replay{level}"
    src = tmp / "mlkem"
    library = args.library
    flags = []
    if args.backend != "portable":
        flags = ["-mavx2", "-DMLK_CONFIG_USE_NATIVE_BACKEND_ARITH",
                 "-DMLK_CONFIG_USE_NATIVE_BACKEND_FIPS202", src / "mlkem_native_asm.S"]
        if args.backend == "avx512":
            flags += ["-mavx512f", "-mavx512vl", "-mavx512dq", "-DREPLAY_AVX512"]
        else:
            flags += ["-DREPLAY_AVX2"]
    subprocess.run([
        args.cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
        f"-DMLK_CONFIG_PARAMETER_SET={level}", "-DMLK_CONFIG_NO_RANDOMIZED_API",
        "-DMLK_CONFIG_NAMESPACE_PREFIX=mlkem",
        "-I", src, "-I", HERE, "-I", args.root / "include",
        *flags, src / "mlkem_native.c", HERE / "replay.c", library,
        "-Xlinker", "-rpath", "-Xlinker", library.parent, "-o", exe,
    ], check=True)
    records = list(cases(args.btvg, level))
    for policy in POLICIES:
        request = b"".join(bytes([policy]) + row[0] for row in records)
        result = subprocess.run([exe], input=request, stdout=subprocess.PIPE)
        if result.returncode:
            step = {2: "input", 3: "output", 4: "key generation",
                    5: "encapsulation", 6: "decapsulation", 7: "implicit rejection"}
            stage = step.get(result.returncode, f"exit {result.returncode}")
            raise SystemExit(f"ML-KEM-{level} policy {policy} failed at {stage}")
        stream = io.BytesIO(result.stdout)
        for i, (_, fields) in enumerate(records):
            for label, expected in fields.items():
                actual = stream.read(len(expected))
                if actual != expected:
                    raise SystemExit(f"ML-KEM-{level} policy {policy} case {i} failed {label}")
                if (policy == 0 and level == 1024 and i == 1 and
                        label == "reference permutation counts"):
                    print(f"ML-KEM-1024 tier 1 reference x4 calls, A {actual[0]}, "
                          f"transpose {actual[2]}")
        if stream.read(1):
            raise SystemExit("Unexpected trailing bytes")
    n = len(records) * len(POLICIES)
    print(f"ML-KEM-{level} passed {len(records)} cases x {len(POLICIES)} policies, "
          f"{4*n} checked matrix calls")
    return n, run_probes(exe, level, rows) if level in PROBES else (0, 0, 0, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mlkem-native", required=True, type=Path)
    parser.add_argument("--btvg", required=True, type=Path)
    parser.add_argument("--backend", choices=("portable", "avx2", "avx512"),
                        default="portable", help="mlkem-native reference backend")
    parser.add_argument("--root", type=Path, default=HERE.parents[1])
    parser.add_argument("--library", type=Path, help="override build/liblattice.so")
    parser.add_argument("--cc", default=os.getenv("CC", "cc"))
    args = parser.parse_args()
    args.root = args.root.resolve()
    args.library = (args.library or (args.root / "build/liblattice.so")).resolve()
    print(f"mlkem-native v2.1.0 backend {args.backend}, sampler {args.library.name}",
          flush=True)
    require_revision(args.mlkem_native, NATIVE)
    require_revision(args.btvg, BTVG)
    if not args.library.is_file():
        raise SystemExit(f"Missing sampler library {args.library}")
    with (args.root / "vectors" / "transpose.csv").open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 66 or len({row["rho"] for row in rows}) != 66:
        raise SystemExit("Expected 66 distinct transpose probes")
    with tempfile.TemporaryDirectory(prefix="lattice-native-") as tmp:
        target = Path(tmp).resolve()
        prepare_source(args.mlkem_native, target)
        runs = [run_level(args, target, level, rows) for level in SETS]
    n = sum(count for count, _ in runs)
    probes, different, compact, compact_different = map(sum, zip(*(p for _, p in runs)))
    print(f"PASS {2*probes} additional matrix comparisons, upstream x4 asymmetry "
          f"on {different} of {probes} probes and {compact_different} of {compact} compact probes")
    print(f"PASS {n} key generations, {n} encapsulations, "
          f"{n} valid and {n} implicit-rejection decapsulations")


if __name__ == "__main__":
    main()
