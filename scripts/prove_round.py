#!/usr/bin/env python3
"""Compare the production Keccak round to FIPS 202 in the Boolean ring."""

import argparse
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
HEADER = HERE.parent / "src" / "keccak_round.h"

# Pin the primitives the tracer replaces. Stop if their C definitions change.
# The checker assumes the mathematical semantics of these four operations.
PRIMITIVES = r"""
#ifdef LAT_KECCAK_X4
#include <immintrin.h>
#define LAT_K_TARGET __attribute__((target("avx2")))
typedef __m256i lat_lane;
#define K_XOR(a, b) _mm256_xor_si256((a), (b))
#define K_ANDNOT(a, b) _mm256_andnot_si256((a), (b))
#define K_ROL(a, n) _mm256_or_si256(_mm256_slli_epi64((a), (n)), \
                                    _mm256_srli_epi64((a), 64 - (n)))
#define K_CONST(c) _mm256_set1_epi64x((long long)(c))
#else
#define LAT_K_TARGET
typedef uint64_t lat_lane;
#define K_XOR(a, b) ((a) ^ (b))
#define K_ANDNOT(a, b) ((~(a)) & (b))
#define K_ROL(a, n) (((a) << (n)) | ((a) >> (64 - (n))))
#define K_CONST(c) (c)
#endif
"""

# The loop is checked structurally. Its constants are derived separately.
DRIVER = """
static LAT_K_TARGET void lat_keccak_f1600(lat_lane state[25])
{
    static const uint64_t rc[24] = { CONSTANTS };
    lat_lane temp[25];
    for (unsigned i = 0; i < 24; i += 2) {
        lat_keccak_round(temp, state, rc[i]);
        lat_keccak_round(state, temp, rc[i + 1]);
    }
}
#undef K_XOR
#undef K_ANDNOT
#undef K_ROL
#undef K_CONST
#undef LAT_K_TARGET
#endif
"""


def require(test, message):
    if not test:
        raise ValueError(message)


def constants():
    """FIPS 202 algorithms 5 and 6. Register bit zero is the output."""
    register = 1
    for _ in range(24):
        value = 0
        for j in range(7):
            value |= (register & 1) << ((1 << j) - 1)
            feedback = 0x71 if register & 0x80 else 0
            register = ((register << 1) & 0xff) ^ feedback
        yield value


def symbolic_body(source):
    start = source.index("static inline LAT_K_TARGET void lat_chi(")
    end = source.index("static LAT_K_TARGET void lat_keccak_f1600(")
    prefix = re.sub(r"/\*.*?\*/", "", source[:start], flags=re.S)
    guard = """#ifndef LATTICE_KECCAK_ROUND_H
#define LATTICE_KECCAK_ROUND_H
#include <stdint.h>
#define LAT_SHAKE128_RATE 168u
#define LAT_SHAKE256_RATE 136u
"""
    require(prefix.split() == (guard + PRIMITIVES).split(),
            "primitive declarations changed, inspect the symbolic mapping")
    body = source[start:end]
    directives = re.findall(r"^\s*#\s*(\w+)", body, re.M)
    require(directives == ["define", "undef"], "unexpected preprocessor directives")
    require(body.count("uint64_t rc)") == 1, "unexpected round signature")
    require(body.count("K_CONST(rc)") == 1, "unexpected iota expression")
    require(".id" not in body and "->id" not in body, "trace internals in round")
    driver = source[end:]
    raw_constants = re.findall(r"UINT64_C\((0x[0-9a-fA-F]+)\)", driver)
    require(len(raw_constants) == 24, "expected 24 round constants")
    for i, (literal, expected) in enumerate(zip(raw_constants, constants())):
        require(int(literal, 16) == expected, f"wrong round constant at round {i}")
    expected_table = ", ".join(f"UINT64_C({v})" for v in raw_constants)
    require(driver.split() == DRIVER.replace("CONSTANTS", expected_table).split(),
            "round driver changed, inspect its composition")
    return body.replace("uint64_t rc)", "lat_lane rc)")


def compile_c(path, cc, file):
    executable = path / "check"
    subprocess.run([*cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                    "-I", str(path), str(file), "-o", str(executable)], check=True)
    return str(executable)


def compile_run(path, cc, file, *args):
    return subprocess.check_output([compile_c(path, cc, file), *args], text=True)


def trace(path, cc, source):
    (path / "round_symbolic.h").write_text(symbolic_body(source))
    # Keep quoted includes local to this temporary directory.
    file = path / "trace.c"
    file.write_bytes((HERE / "keccak_trace.c").read_bytes())
    nodes, outputs = {}, []
    for line in compile_run(path, cc, file).splitlines():
        number, op, left, right = line.split()
        i, a, b = int(number), int(left), int(right)
        limit = 27 + len(nodes)
        require(0 < a < limit, "bad node reference")
        if op == "O":
            require(i == len(outputs) and b == 0, "bad output index")
            outputs.append(a)
        else:
            require(op in ("X", "R", "N") and i == limit, "bad operation")
            require(0 < b < (64 if op == "R" else limit), "bad second operand")
            nodes[i] = op, a, b
    require(len(outputs) == 25, "expected 25 output lanes")
    return nodes, outputs


def rotations():
    """FIPS 202 algorithm 2. Walk the nonzero positions once."""
    offsets = {(0, 0): 0}
    x, y = 1, 0
    for t in range(24):
        offsets[x, y] = (t + 1) * (t + 2) // 2 % 64
        x, y = y, (2 * x + 3 * y) % 5
    require(len(offsets) == 25, "incomplete rho walk")
    return offsets


def spec_slice(z, offsets):
    """Independent coordinate construction for one output bit plane."""
    def var(x, y, bit):
        return 1 << (64 * (x + 5 * y) + bit)

    b = {}
    for (x, y), shift in offsets.items():
        k = (z - shift) % 64
        # Eleven distinct variables in one theta bit, followed by rho and pi.
        terms = [var(x, y, k)]
        terms.extend(var((x - 1) % 5, j, k) for j in range(5))
        terms.extend(var((x + 1) % 5, j, (k - 1) % 64) for j in range(5))
        b[y, (2 * x + 3 * y) % 5] = terms
    for y in range(5):
        for x in range(5):
            # chi(u,v,w) = u + w + v*w over the Boolean ring.
            v, w = b[(x + 1) % 5, y], b[(x + 2) % 5, y]
            counts = Counter(b[x, y] + w)
            counts.update(i | j for i in v for j in w)
            if x == y == 0:
                counts[1 << (1600 + z)] += 1
            yield {term for term, count in counts.items() if count % 2}


def cross_control(path, cc, file, coefficients, source):
    """Inject a product that is invisible on every single-stream input."""
    anchor = "dst[0] = K_XOR(dst[0], K_CONST(rc));"
    require(source.count(anchor) == 1, "update the AVX2 negative control")
    mutation = """
    lat_lane partner = _mm256_permute4x64_epi64(src[0], 0xb1);
    dst[0] = _mm256_xor_si256(dst[0], _mm256_and_si256(src[0], partner));
    """
    (path / "round.h").write_text(source.replace(anchor, anchor + mutation))
    exe = compile_c(path, [*cc, "-DCHECK_AVX2"], file)
    result = subprocess.run([exe, str(coefficients)], capture_output=True, text=True)
    require(result.returncode == 1 and
            "mismatch at (0,0) (0,1), stream 0 lane 0" in result.stderr,
            "unexpected result for the AVX2 cross-stream mutation")
    print("PASS   AVX2 cross-stream product rejected at bit 0 in streams 0 and 1")


def check_basis(path, cc, source):
    """Use the independent specification directly, bypassing the tracer."""
    offsets = rotations()
    tables = [bytearray() for _ in range(1665)]
    for z in range(64):
        for lane, poly in enumerate(spec_slice(z, offsets)):
            for term in poly:
                j = term.bit_length() - 1
                require(j >= 0, "specification has a nonzero constant term")
                lower = term ^ (1 << j)
                require(lower & (lower - 1) == 0, "degree exceeds two")
                # Row zero holds linear coefficients. Row i+1 stores x_i x_j.
                tables[lower.bit_length()] += struct.pack(">HH", j, lane * 64 + z)
    coefficients = path / "coefficients.bin"
    with coefficients.open("wb") as f:
        for table in tables:
            f.write(struct.pack(">H", len(table) // 4))
            f.write(table)
    (path / "round.h").write_text(source)
    file = path / "basis.c"
    file.write_bytes((HERE / "keccak_basis.c").read_bytes())
    for backend, flags, variables in (("scalar", [], 1664),
                                      ("AVX2", ["-DCHECK_AVX2"], 6464)):
        result = compile_run(path, [*cc, *flags], file, str(coefficients)).strip()
        if result == "SKIP" and backend == "AVX2":
            print("SKIP   AVX2 C basis check unavailable for this build or CPU")
            continue
        count = int(result)
        require(count == 1 + variables * (variables + 1) // 2,
                f"incomplete {backend} basis check")
        print(f"PASS   {count} {backend} C evaluations on all inputs of weight 0, 1 or 2")
        if backend == "AVX2":
            cross_control(path, cc, file, coefficients, source)


def compare(nodes, outputs):
    """Monomials are variable-support masks. Polynomials are sets of masks."""
    @lru_cache(maxsize=None)
    def bit(node, z):
        if node <= 26:
            return {1 << (64 * (node - 1) + z)}
        op, a, b = nodes[node]
        if op == "R":
            return bit(a, (z - b) % 64)
        left, right = bit(a, z), bit(b, z)
        if op == "X":
            return left ^ right
        # ANDNOT(a,b) = (1+a)*b. Multiplication reduces x*x to x.
        result = set()
        for u in left ^ {0}:
            for v in right:
                term = u | v
                if term in result:
                    result.remove(term)
                else:
                    result.add(term)
        return result

    offsets = rotations()
    total = 0
    for z in range(64):
        bit.cache_clear()
        for lane, expected in enumerate(spec_slice(z, offsets)):
            actual = bit(outputs[lane], z)
            diff = actual ^ expected
            if diff:
                # The support of a lowest-degree differing monomial witnesses
                # inequality. No proper subset can occur in the difference.
                witness = min(diff, key=lambda m: (m.bit_count(), m))
                return total, (lane, z, witness)
            total += 1
    bit.cache_clear()
    return total, None


def concrete_bit(path, cc, source, difference):
    """Replay an ANF counterexample with the ordinary scalar C macro layer."""
    lane, bit, witness = difference
    words = [(witness >> (64 * i)) & ((1 << 64) - 1) for i in range(26)]
    inits = ", ".join(f"UINT64_C({word})" for word in words[:25])
    (path / "round.h").write_text(source)
    file = path / "replay.c"
    file.write_text(f"""
#include <stdio.h>
#include "round.h"
int main(void)
{{
    uint64_t input[25] = {{{inits}}}, output[25];
    lat_keccak_round(output, input, UINT64_C({words[25]}));
    printf("%u\\n", (unsigned)((output[{lane}] >> {bit}) & 1u));
    (void)lat_keccak_f1600;
    return 0;
}}
""")
    return int(compile_run(path, cc, file))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("header", nargs="?", type=Path, default=HEADER)
    args = parser.parse_args()
    source = args.header.read_text(encoding="utf-8")
    cc = shlex.split(os.environ.get("CC", "cc"))
    print("Keccak header SHA-256", sha256(source.encode()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="keccak-anf-") as tmp:
        path = Path(tmp)
        total, difference = compare(*trace(path, cc, source))
        require(difference is None and total == 1600,
                f"ANF mismatch (lane, bit, witness mask) {difference}")
        print("PASS   1600 output ANFs agree for 1600 state bits and 64 iota bits")
        print("PASS   24 LFSR constants and paired-round driver")
        check_basis(path, cc, source)
        require(source.count("R(6, 44)") == 1, "update the negative control")
        altered = source.replace("R(6, 44)", "R(6, 45)")
        _, difference = compare(*trace(path, cc, altered))
        require(difference is not None, "rotation mutation went undetected")
        a = concrete_bit(path, cc, source, difference)
        b = concrete_bit(path, cc, altered, difference)
        require({a, b} == {0, 1}, "concrete mutation witness did not replay")
        lane, bit, mask = difference
        bits = [i for i in range(1664) if mask >> i & 1]
        print(f"PASS   rotation 44 to 45 rejected, set input bits {bits}, "
              f"output lane {lane} bit {bit} changed from {a} to {b}")


if __name__ == "__main__":
    main()
