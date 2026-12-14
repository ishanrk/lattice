#!/usr/bin/env python3
"""Measure matrix generation in shuffled, paired batches on a single Linux CPU."""
import argparse
import collections
import csv
import hashlib
import io
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile

# Final 32 bytes of public ek for BTVG-MLKEM set mlkem1024-n17-hFD044788,
# tcId 2, index 477098591. No private test vector material is needed.
TIER1 = bytes.fromhex("3861c51d87e945f17cf5aa318a59c3f9b832d17b1b841e0122163c8610d540d8")
SAMPLES = 256
REFERENCE = "1e0f1105bb496b625d0f3e00574676d7c3e6d973538843a269d8eb16b58169a9"
FLAGS = ["-std=c11", "-O3", "-Wall", "-Wextra", "-Wpedantic", "-Werror"]
HERE = Path(__file__).resolve().parent
VARIANTS = ["portable", "lockstep_c_filter", "scalar", "lockstep", "packed", "tiled"]


def sample(data):
    """FIPS 203, Algorithm 7, using an independent SHAKE implementation."""
    xof = hashlib.shake_128(data)
    coefficients = []
    start = 0
    while len(coefficients) < 256:
        end = start + 168
        block = xof.digest(end)[start:]
        for a, b, c in struct.iter_unpack("BBB", block):
            for value in (a | ((b & 15) << 8), (b >> 4) | (c << 4)):
                if value < 3329:
                    coefficients.append(value)
        start = end
    return struct.pack("<256H", *coefficients[:256])


def corpus():
    raw = hashlib.shake_256(b"lattice-matrix-benchmark-v1").digest(32 * SAMPLES)
    seeds = [raw[i:i+32] for i in range(0, len(raw), 32)]
    data = bytearray()
    for k, values in [(2, seeds), (3, seeds), (4, seeds), (4, [TIER1])]:
        for transpose in (False, True):
            for rho in values:
                data.extend(rho)
                for i in range(k):
                    for j in range(k):
                        suffix = (i, j) if transpose else (j, i)
                        data.extend(sample(rho + bytes(suffix)))
    return data


def compile_all(cc, root, tmp):
    flags = [cc, *FLAGS, "-I", root / "include"]
    files = [root / "src" / s for s in ("matrix.c", "reject.c", "shake.c", "shake4.c")]
    headers = [root / "src/keccak_round.h", root / "include/lattice/matrix.h",
               root / "include/lattice/shake.h"]
    src_hash = hashlib.sha256()
    for path in files + headers:
        src_hash.update(path.read_bytes())
    print("Source SHA-256", src_hash.hexdigest(), flush=True)
    builds = {
        "portable": ["-DLAT_SHAKE4_FORCE_PORTABLE", "-DLAT_NO_SIMD_FILTER"],
        "no_filter": ["-DLAT_NO_SIMD_FILTER"],
        "default": [],
    }
    for name, options in builds.items():
        subprocess.run([*flags, *options, "-fPIC", "-shared", *files,
                        "-o", tmp / f"{name}.so"], check=True)
    exe = tmp / "matrix"
    subprocess.run([*flags, HERE / "matrix.c", "-ldl", "-o", exe], check=True)
    return exe, [tmp / f"{name}.so" for name in builds]


def summarize(raw, rounds):
    groups = collections.defaultdict(dict)
    for row in csv.DictReader(io.StringIO(raw)):
        key = row["set"], row["level"], row["transpose"], row["variant"]
        group = groups[key]
        index = int(row["round"])
        if index in group or int(row["batch"]) != SAMPLES:
            raise ValueError("Bad timing record")
        group[index] = int(row["cpu_ns"]) / (1000 * SAMPLES)
    if len(groups) != 8 * len(VARIANTS):
        raise ValueError("Incomplete run")
    print("Times in microseconds per matrix. Ratios compare paired batches.")
    print("set    level transpose variant              Q1    median      Q3    "
          "paired ratio Q1 median Q3   faster batches")
    for key in sorted(groups, key=lambda g: (g[0], int(g[1]), g[2], VARIANTS.index(g[3]))):
        timings = groups[key]
        if sorted(timings) != list(range(rounds)):
            raise ValueError("Missing rounds")
        ref = groups[(*key[:3], "lockstep")]
        ratios = [v / ref[r] for r, v in timings.items()]
        q1, med, q3 = statistics.quantiles(timings.values(), n=4, method="inclusive")
        low, ratio, high = statistics.quantiles(ratios, n=4, method="inclusive")
        faster = sum(r < 1.0 for r in ratios)
        print(f"{key[0]:<7} {key[1]:>4} {key[2]:>9} {key[3]:<18} "
              f"{q1:7.3f} {med:7.3f} {q3:7.3f}    "
              f"{low:7.4f} {ratio:7.4f} {high:7.4f}  {faster:3d} of {rounds}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parent)
    parser.add_argument("--cc", default=os.getenv("CC", "cc"))
    parser.add_argument("--cpu", type=int, default=os.getenv("LAT_BENCH_CPU"))
    parser.add_argument("--rounds", type=int, default=51)
    parser.add_argument("--summarize", type=Path, help="read a previous CSV without running")
    parser.add_argument("--csv", type=Path, default=Path("build/bench.csv"))
    args = parser.parse_args()
    if args.summarize:
        raw = args.summarize.read_text(encoding="ascii")
        rounds = 1 + max(int(r["round"]) for r in csv.DictReader(io.StringIO(raw)))
        summarize(raw, rounds)
        return
    if sys.platform != "linux" or sys.byteorder != "little":
        parser.error("The driver expects little-endian Linux")
    if not 5 <= args.rounds <= 1001:
        parser.error("Use 5 to 1001 rounds")
    allowed = os.sched_getaffinity(0)
    cpu = args.cpu if args.cpu is not None else min(allowed)
    if cpu not in allowed:
        parser.error(f"CPU {cpu} unavailable. Allowed CPUs are {sorted(allowed)}")
    metadata = Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines()
    model = next((s.split(":", 1)[1].strip() for s in metadata if s.startswith("model name")),
                 platform.machine())
    compiler = subprocess.check_output([args.cc, "--version"], text=True).splitlines()[0]
    print(platform.system(), platform.release(), platform.machine(), model, "CPU", cpu)
    print(compiler, *FLAGS, "-fPIC -shared")
    print(f"{args.rounds} measured rounds of {SAMPLES} matrices per cell")
    reference = corpus()
    if hashlib.sha256(reference).hexdigest() != REFERENCE:
        raise SystemExit("Reference corpus digest mismatch")
    print("Reference SHA-256", REFERENCE, flush=True)
    with tempfile.TemporaryDirectory(prefix="bench-lattice-") as folder:
        exe, libs = compile_all(args.cc, args.root.resolve(), Path(folder))
        os.sched_setaffinity(0, {cpu})
        try:
            raw = subprocess.check_output([exe, str(args.rounds), *libs], input=reference)
        finally:
            os.sched_setaffinity(0, allowed)
    raw = raw.decode("ascii")
    backends = {(r["variant"], r["shake4"], r["filter"])
                for r in csv.DictReader(io.StringIO(raw))}
    for variant, shake, filt in sorted(backends):
        print(f"{variant} library reports SHAKE4 {shake} and filter {filt}")
    summarize(raw, args.rounds)
    args.csv.parent.mkdir(exist_ok=True, parents=True)
    args.csv.write_text(raw, encoding="ascii")
    print("Raw batches", args.csv)


if __name__ == "__main__":
    main()
