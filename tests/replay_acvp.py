"""Replay the pure, external FIPS 204 signature verification examples from NIST.

Run with --urls to get the two pinned JSON locations. Save the files by their
original names and pass their directory to --vectors. This script never
downloads data. Example using both verifiers:

    python3 tests/replay_acvp.py --vectors data --lib build/liblattice.so --openssl

These public examples are regression tests. They do not confer validation.
"""

import argparse
import csv
import ctypes as C
from ctypes.util import find_library
from hashlib import sha256
import json
from pathlib import Path


COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = (f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/"
        "gen-val/json-files/ML-DSA-sigVer-FIPS204/")
PINS = {
    "prompt.json": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    "expectedResults.json": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
}
MODES = ("compact", "minimal", "fast")


def load(folder, name):
    raw = (folder / name).read_bytes()
    if sha256(raw).hexdigest() != PINS[name]:
        raise ValueError(f"{name} SHA-256 mismatch, expected the file at {BASE}{name}")
    return json.loads(raw)["testGroups"]


def cases(folder):
    answers = {(g["tgId"], t["tcId"]): t["testPassed"]
               for g in load(folder, "expectedResults.json") for t in g["tests"]}
    for group in load(folder, "prompt.json"):
        if group["signatureInterface"] != "external" or group["preHash"] != "pure":
            continue
        level = int(group["parameterSet"].split("-")[-1])
        for t in group["tests"]:
            key = group["tgId"], t["tcId"]
            values = tuple(bytes.fromhex(t[k]) for k in ("pk", "signature", "message", "context"))
            yield key, level, values, int(answers[key])


def bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn


def tiny_backends(path):
    lib = C.CDLL(str(path.resolve()))
    p, z, u = C.c_void_p, C.c_size_t, C.c_uint
    space = bind(lib, "lat_tiny_workspace", z, u)
    verify = bind(lib, "lat_tiny_verify", C.c_int, u, p, z, p, z, p, z, p, z, p, z, u)

    def backend(mode):
        n = space(mode)
        if not n or n % 8:
            raise ValueError(f"invalid workspace size {n}")
        buf = (C.c_uint64 * (n // 8))()
        if C.addressof(buf) % 8:
            raise RuntimeError("host did not supply 8-byte alignment")

        def run(level, pk, sig, msg, ctx):
            C.memset(buf, 0xa5, n)
            return verify(level, pk, len(pk), sig, len(sig), msg, len(msg),
                          ctx, len(ctx), buf, n, mode)
        return run

    return {name: backend(i) for i, name in enumerate(MODES)}


def openssl_backend():
    """Use OpenSSL 3.5+ EVP with the full binary context, including NUL bytes."""
    class Param(C.Structure):
        _fields_ = [("key", C.c_char_p), ("type", C.c_uint), ("data", C.c_void_p),
                    ("length", C.c_size_t), ("returned", C.c_size_t)]

    path = find_library("crypto")
    if not path:
        raise RuntimeError("OpenSSL libcrypto required for --openssl")
    lib = C.CDLL(path)
    p, z, i = C.c_void_p, C.c_size_t, C.c_int
    print(bind(lib, "OpenSSL_version", C.c_char_p, i)(0).decode())
    make_key = bind(lib, "EVP_PKEY_new_raw_public_key_ex", p, p, p, p, p, z)
    make_ctx = bind(lib, "EVP_MD_CTX_new", p)
    free_key = bind(lib, "EVP_PKEY_free", None, p)
    free_ctx = bind(lib, "EVP_MD_CTX_free", None, p)
    init = bind(lib, "EVP_DigestVerifyInit_ex", i, p, p, p, p, p, p, p)
    verify = bind(lib, "EVP_DigestVerify", i, p, p, z, p, z)
    octets = bind(lib, "OSSL_PARAM_construct_octet_string", Param, p, p, z)
    clear = bind(lib, "ERR_clear_error", None)

    def run(level, pk, sig, msg, ctx):
        clear()
        key = make_key(None, f"ML-DSA-{level}".encode(), None, pk, len(pk))
        md = make_ctx()
        try:
            params = (Param * 2)(octets(b"context-string", ctx, len(ctx)), Param())
            if not key or not md or init(md, None, None, None, None, key, params) != 1:
                raise RuntimeError(f"OpenSSL cannot initialize pure ML-DSA-{level}")
            return verify(md, sig, len(sig), msg, len(msg))
        finally:
            free_ctx(md)
            free_key(key)
    return run


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--urls", action="store_true", help="print input URLs and exit")
    parser.add_argument("--vectors", type=Path, help="directory with the pinned JSON pair")
    parser.add_argument("--lib", type=Path, help="test all three modes of this shared library")
    parser.add_argument("--openssl", action="store_true", help="also check with OpenSSL 3.5+")
    parser.add_argument("--csv", type=Path, help="save one verdict row per test case")
    args = parser.parse_args()
    if args.urls:
        for name in PINS:
            print(BASE + name)
        return
    if not args.vectors or not (args.lib or args.openssl):
        parser.error("provide --vectors and at least one of --lib or --openssl")
    fixtures = list(cases(args.vectors))
    if len(fixtures) != 45 or sum(case[-1] for case in fixtures) != 9:
        raise ValueError("unexpected external pure fixture coverage")
    backends = tiny_backends(args.lib) if args.lib else {}
    if args.openssl:
        backends["openssl"] = openssl_backend()
    rows, failures = [], []
    for (group, case), level, values, expected in fixtures:
        row = [group, case, level, len(values[2]), len(values[3]), expected]
        for name, run in backends.items():
            actual = run(level, *values)
            row.append(actual)
            if actual != expected:
                failures.append(f"{name} tgId={group} tcId={case} expected={expected} got={actual}")
        rows.append(row)
    if args.csv:
        with args.csv.open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["tgId", "tcId", "level", "message_bytes", "context_bytes",
                             "expected", *backends])
            writer.writerows(rows)
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"PASS   {len(rows)} pure external cases (9 valid, 36 invalid), "
          f"{len(rows) * len(backends)} verdicts across {', '.join(backends)}")


if __name__ == "__main__":
    main()
