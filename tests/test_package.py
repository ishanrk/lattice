#!/usr/bin/env python3
"""Exercise all distribution methods in an isolated C11 and C++17 project."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "scripts"))
from compile_key import compile_key
from replay_acvp import cases
from test_tiny import fixtures


def build(src, out, *options):
    subprocess.run(["cmake", "-S", src, "-B", out, "-DCMAKE_BUILD_TYPE=Release", *options],
                   check=True)
    subprocess.run(["cmake", "--build", out, "--config", "Release"], check=True)


def applications(tmp):
    prefix = tmp / "first prefix"
    moved = tmp / "relocated prefix"
    lib = tmp / "library build"
    build(ROOT, lib, "-DLATTICE_BUILD_CLI=ON", "-DCMAKE_INSTALL_LIBDIR=lib",
          "-DCMAKE_INSTALL_INCLUDEDIR=public headers", f"-DCMAKE_INSTALL_PREFIX={prefix}")
    subprocess.run(["cmake", "--install", lib, "--config", "Release"], check=True)
    prefix.rename(moved)
    cli = moved / "bin" / ("lattice-verify.exe" if os.name == "nt" else "lattice-verify")
    apps = []
    for name, options in [("installed", [f"-DLATTICE_PREFIX={moved}"]),
                          ("subdirectory", [f"-DLATTICE_SOURCE={ROOT}"]),
                          ("single header", [])]:
        src = shutil.copytree(HERE / "package", tmp / f"{name} client")
        if not options:
            cmd = [sys.executable, ROOT / "scripts/amalgamate.py"]
            header = subprocess.check_output(cmd, cwd=tmp)
            if header != subprocess.check_output(cmd, cwd=ROOT):
                raise RuntimeError("header generation depends on working directory")
            (src / "lattice_verify.h").write_bytes(header)
        out = tmp / f"{name} build"
        build(src, out, *options)
        apps.append(Path((out / "consumer-Release.txt").read_text(encoding="utf-8")))
    return apps, cli


def vectors(folder):
    if folder:
        yield from cases(folder)
    else:
        for level, pk, sig, msg, ctx in fixtures():
            yield "valid", level, (pk, sig, msg, ctx), 1
            yield "changed", level, (pk, sig, msg + b"\0", ctx), 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, help="optional pinned ACVP sigVer folder")
    args = parser.parse_args()
    count = 0
    with tempfile.TemporaryDirectory(prefix="lattice package ") as work:
        tmp = Path(work)
        apps, cli = applications(tmp)
        for case, level, (pk, sig, msg, ctx), expected in vectors(args.vectors):
            for name, data in dict(pk=pk, sig=sig, msg=msg, ctx=ctx, key=compile_key(level, pk)).items():
                (tmp / name).write_bytes(data)
            for app in apps:
                subprocess.run([app, str(level), str(expected)], cwd=tmp, check=True)
            result = subprocess.run([cli, "--raw", "--context-hex", ctx.hex(), str(level),
                                     "pk", "sig", "msg"], cwd=tmp, capture_output=True, text=True)
            if result.returncode != 1 - expected or result.stdout != ("valid\n" if expected else "invalid\n"):
                raise RuntimeError(f"unexpected CLI result for {level} {case}: {result}")
            count += 1
    if count != (45 if args.vectors else 6):
        raise RuntimeError(f"unexpected vector count {count}")
    print(f"{count} cases passed through 3 C11 and C++17 consumers and the installed CLI")


if __name__ == "__main__":
    main()
