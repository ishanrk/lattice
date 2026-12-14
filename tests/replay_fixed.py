"""Check fixed-key verification against pinned local ACVP and Wycheproof files.

Use --openssl for a second verdict on inputs supported by OpenSSL 3.5+.
The existing vector readers verify all source digests before parsing.
"""
import argparse
from functools import lru_cache
from pathlib import Path

from fixed_api import Fixed, Request, compile_key
from replay_acvp import cases, openssl_backend
from test_tiny import PROFILES
from wycheproof_tiny import read_cases


def acvp(folder):
    rows = list(cases(folder))
    for level in PROFILES:
        subset = [row for row in rows if row[1] == level]
        if len(subset) != 15 or sum(row[-1] for row in subset) != 3:
            raise ValueError(f'unexpected ACVP coverage at level {level}')
    for (group, tcid), level, values, expected in rows:
        yield f'tgId {group} tcId {tcid}', level, expected, *values


def wycheproof(folder):
    for level in PROFILES:
        for tcid, expected, *values in read_cases(folder, level):
            yield f'tcId {tcid}', level, expected, *values


def replay(source, rows, verifier, openssl):
    # Wycheproof groups many signatures under the same public key.
    compile_once = lru_cache(maxsize=1)(compile_key)
    calls = bad_keys = checked = 0
    for name, level, expected, pk, sig, msg, ctx in rows:
        label = f'{source} ML-DSA-{level} {name}'
        if len(pk) != PROFILES[level][0]:
            # An invalid raw key never becomes a trusted compiled key.
            try:
                compile_once(level, pk)
            except ValueError:
                if expected == 0:
                    bad_keys += 1
                    continue
            raise SystemExit(f'{label}: unexpected result for a wrong-length public key')

        key = compile_once(level, pk)
        result = verifier.run(Request.from_bytes(key, sig, msg, ctx))
        if result != expected:
            raise SystemExit(f'{label}: expected {expected}, got {result}')
        calls += 1
        if openssl and len(ctx) <= 255:
            oracle = openssl(level, pk, sig, msg, ctx)
            if oracle != result:
                raise SystemExit(f'{label}: OpenSSL returned {oracle}, got {result}')
            checked += 1

    print(f'{source} passed {calls + bad_keys} cases '
          f'({calls} verifier calls, {bad_keys} raw key rejections)'
          + (f', {checked} OpenSSL comparisons' if openssl else ''))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lib', type=Path, default=Path('build/liblattice.so'))
    parser.add_argument('--vectors', type=Path, help='ACVP directory with both JSON files')
    parser.add_argument('--repo', type=Path, help='local Wycheproof checkout')
    parser.add_argument('--openssl', action='store_true', help='also compare to OpenSSL 3.5+')
    args = parser.parse_args()
    if not (args.vectors or args.repo):
        parser.error('provide --vectors or --repo or both')
    verifier = Fixed(args.lib)
    openssl = openssl_backend() if args.openssl else None
    if args.vectors:
        replay('ACVP', acvp(args.vectors), verifier, openssl)
    if args.repo:
        replay('Wycheproof', wycheproof(args.repo), verifier, openssl)


if __name__ == '__main__':
    main()
