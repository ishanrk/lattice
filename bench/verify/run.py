#!/usr/bin/env python3
"""Measure full pure ML-DSA verification on Linux x86-64 with GNU binutils."""
import argparse
import csv
import hashlib
import io
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
REV = "d35ba3fe5449bee3e6d43e1f296c3ca818bd36be"
# Reference mode and SHA-256 of the eight serialized public records per set.
SETS = {
    44: (2, "0163941b2ea7ee42c6fb642c7c18ce6175455558051eaacce77f18ce8315643a"),
    65: (3, "3046ee85fcaa048abc9a294530c2cd85d008a2c351373bf8ee4d651568e71a45"),
    87: (5, "df369a63fb148d0654aefd73c49b4a75adf73baa82d2d013e7df6940c5282bb3"),
}
REF = ("sign", "packing", "polyvec", "poly", "ntt", "reduce", "rounding",
       "fips202", "symmetric-shake")
FLAGS = ["-std=c11", "-O3", "-fomit-frame-pointer", "-ffunction-sections",
         "-fdata-sections", "-Wall", "-Wextra", "-Wpedantic"]
METHODS = ("reference", "compact", "minimal", "fast")
FIELDS = ("level", "method", "round", "position", "count", "batch_cpu_ns",
          "stack_B", "workspace_B", "heap_B", "data_B", "bss_B")


def output(*args, **kwargs):
    return subprocess.check_output(args, **kwargs)


def export_ref(repo, dest):
    """Read committed sources only. Ignore local edits and never change a checkout."""
    raw = output("git", "--no-replace-objects", "-C", repo, "archive", "--format=tar",
                 REV, "ref")
    dest.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for f in archive:
            path = Path(f.name)
            if f.isfile() and path.parent == Path("ref") and path.suffix in (".h", ".c"):
                (dest / path.name).write_bytes(archive.extractfile(f).read())


def verifier(cc, objdir, flags, sources, entrypoints):
    """Keep only code reachable from public verification API roots."""
    objdir.mkdir()
    output(cc, *flags, "-c", *sources, cwd=objdir)
    roots = [f"--undefined={symbol}" for symbol in entrypoints]
    linked = objdir / "verify-only.o"
    output("ld", "-r", "--gc-sections", *roots, *sorted(objdir.glob("*.o")), "-o", linked)
    # Remove stale undefined symbols from discarded sections before inspecting imports.
    output("objcopy", "--strip-unneeded", linked)
    imports = {line.split()[-1] for line in output("nm", "-u", linked).decode().splitlines()}
    unknown = imports - {"memcpy", "memset", "memcmp", "memmove", "bcmp", "__stack_chk_fail",
                         "__memcpy_chk", "__memmove_chk", "__memset_chk"}
    if unknown:
        sys.exit(f"Cannot account for external calls in {linked.name} {sorted(unknown)}")
    # Admit zero heap demand only when all reachable imports are on this allowlist.
    data = bss = 0
    lines = output("objdump", "-h", linked, env={**os.environ, "LC_ALL": "C"}).decode().splitlines()
    for i, line in enumerate(lines):
        parts = line.split()
        if not parts or not parts[0].isdigit():
            continue
        attrs = lines[i + 1].strip().split(", ")
        if "ALLOC" in attrs and "READONLY" not in attrs:
            if "CONTENTS" in attrs:
                data += int(parts[2], 16)
            else:
                bss += int(parts[2], 16)
    return linked, (0, data, bss)


def measure(args, tmp):
    ref = tmp / "ref"
    export_ref(args.dilithium, ref)
    cc = args.cc
    root = args.project.resolve()
    src = sorted(p for p in (root / "src").glob("tiny*") if p.suffix in (".c", ".h", ".inc"))
    header = root / "include/lattice/tiny.h"
    if not any(p.suffix == ".c" for p in src) or not header.is_file():
        sys.exit("Pass --project pointing to the root with src/tiny*.c and include/lattice/tiny.h")
    digest = hashlib.sha256()
    for path in [*src, header]:
        raw = path.read_bytes()
        dest = tmp / path.relative_to(root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        digest.update(raw)
    files = sorted((tmp / "src").glob("tiny*.c"))
    print("Project source SHA-256", digest.hexdigest(), flush=True)
    tiny_flags = [*FLAGS, "-I", tmp / "include"]
    tiny, tiny_ram = verifier(cc, tmp / "tiny", tiny_flags, files,
                              ("lat_tiny_verify", "lat_tiny_workspace"))
    rows = []
    for level, (mode, expected) in SETS.items():
        flags = [*tiny_flags, "-I", ref, f"-DDILITHIUM_MODE={mode}"]
        ref_files = [ref / f"{stem}.c" for stem in REF]
        reference, ref_ram = verifier(cc, tmp / str(level), flags, ref_files,
                                      [f"pqcrystals_dilithium{mode}_ref_verify"])
        gen = tmp / "fixtures"
        objects = [tmp / str(level) / f"{stem}.o" for stem in REF]
        output(cc, *flags, HERE / "fixtures.c", *objects, "-o", gen)
        public = output(gen)
        if hashlib.sha256(public).hexdigest() != expected:
            sys.exit(f"Unexpected fixture digest for ML-DSA-{level}")
        exe = tmp / "run"
        output(cc, *flags, HERE / "run.c", HERE / "stack.S", reference, tiny,
               "-Wl,-z,now", "-o", exe)
        samples = output(exe, str(args.rounds), input=public).decode()
        batch = list(csv.reader(io.StringIO(samples)))
        if len(batch) != len(METHODS) * args.rounds:
            sys.exit("Incomplete benchmark")
        for row in batch:
            ram = ref_ram if row[1] == "reference" else tiny_ram
            rows.append([int(row[0]), row[1], *map(int, row[2:]), *ram])
    return rows


def report(rows, rounds):
    print("set method     stack_B  work_B heap_B data_B bss_B observed_B   Q1_us median_us   Q3_us")
    for level in SETS:
        for method in METHODS:
            batches = [r for r in rows if r[0] == level and r[1] == method]
            if (sorted(r[2] for r in batches) != list(range(rounds)) or
                    sorted(r[3] for r in batches) != sorted(list(range(4)) * (rounds // 4))):
                sys.exit("Unbalanced measurement order")
            us = [r[5] / r[4] / 1000 for r in batches]
            q1, median, q3 = statistics.quantiles(us, n=4, method="inclusive")
            s, w, h, d, b = batches[0][6:]
            print(f"{level:3} {method:9} {s:8} {w:7} {h:6} {d:6} {b:5} {s+w+h+d+b:10}"
                  f" {q1:8.1f} {median:9.1f} {q3:8.1f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dilithium", type=Path, required=True, help="pq-crystals git clone")
    parser.add_argument("--project", type=Path, default=HERE.parents[1])
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--cpu", type=int, default=os.environ.get("LAT_BENCH_CPU"))
    parser.add_argument("--rounds", type=int, default=24)
    parser.add_argument("--csv", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64":
        parser.error("This stack probe requires Linux x86-64")
    if not 4 <= args.rounds <= 100000 or args.rounds % 4:
        parser.error("Choose a multiple of four rounds between 4 and 100000")
    allowed = os.sched_getaffinity(0)
    cpu = min(allowed) if args.cpu is None else args.cpu
    if cpu not in allowed:
        parser.error(f"Available logical CPUs are {sorted(allowed)}")
    os.sched_setaffinity(0, {cpu})
    cpuinfo = Path("/proc/cpuinfo").read_text().splitlines()
    name = next((s.split(":", 1)[1].strip() for s in cpuinfo if s.startswith("model name")), "?")
    print(platform.platform(), name, "logical CPU", cpu)
    print(output(args.cc, "--version").decode().splitlines()[0], *FLAGS)
    print(output("ld", "--version").decode().splitlines()[0], "reference", REV)
    print(args.rounds, "balanced rounds of eight valid verifications per method")
    with tempfile.TemporaryDirectory() as work:
        rows = measure(args, Path(work))
    report(rows, args.rounds)
    if args.csv:
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        with args.csv.open("w", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(FIELDS)
            writer.writerows(rows)


if __name__ == "__main__":
    main()
