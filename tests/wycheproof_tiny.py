"""Replay pinned C2SP Wycheproof pure ML-DSA verification vectors."""
import argparse
import ctypes as ct
from hashlib import sha256
import json
from pathlib import Path

# C2SP/wycheproof at cb2308fa39a7451e03405ef4796d62dc9924d82d.
# level: (SHA-256 of testvectors_v1/mldsa_LEVEL_verify_test.json, valid, invalid)
VECTORS = {
    44: ('f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e', 77, 103),
    65: ('1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034', 79, 131),
    87: ('54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14', 71, 170),
}


def read_cases(repo, level):
    digest, valid, invalid = VECTORS[level]
    source = repo / 'testvectors_v1' / f'mldsa_{level}_verify_test.json'
    raw = source.read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError(f'Unexpected SHA-256 for {source}')
    data = json.loads(raw)
    cases = []
    for group in data['testGroups']:
        pk = bytes.fromhex(group['publicKey'])
        for case in group['tests']:
            sig = bytes.fromhex(case['sig'])
            msg = bytes.fromhex(case['msg'])
            ctx = bytes.fromhex(case.get('ctx', ''))
            expected = {'valid': 1, 'invalid': 0}[case['result']]
            # FIPS limits contexts to 255 bytes. The library reports an
            # overlong context as an API error instead of a signature error.
            if len(ctx) > 255:
                if expected:
                    raise ValueError('Unexpected valid overlong context')
                expected = -1
            cases.append((case['tcId'], expected, pk, sig, msg, ctx))
    if (data['algorithm'] != f'ML-DSA-{level}' or
            len(cases) != data['numberOfTests'] or len(cases) != valid + invalid or
            sum(item[1] == 1 for item in cases) != valid):
        raise ValueError(f'Unexpected vector counts or algorithm in {source}')
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True, help='local Wycheproof checkout')
    parser.add_argument('--lib', type=Path, default=Path('build/liblattice.so'))
    parser.add_argument('--mode', action='append', type=int, choices=range(3),
                        help='repeatable, defaults to all three modes')
    args = parser.parse_args()
    modes = sorted(set(args.mode)) if args.mode else [0, 1, 2]
    lib = ct.CDLL(str(args.lib.resolve()))
    lib.lat_tiny_workspace.argtypes = [ct.c_uint]
    lib.lat_tiny_workspace.restype = ct.c_size_t
    lib.lat_tiny_verify.argtypes = ([ct.c_uint] + [ct.c_char_p, ct.c_size_t] * 4
                                    + [ct.c_void_p, ct.c_size_t, ct.c_uint])
    lib.lat_tiny_verify.restype = ct.c_int

    total = 0
    for level, (_, valid, invalid) in VECTORS.items():
        cases = read_cases(args.repo, level)
        for mode in modes:
            size = lib.lat_tiny_workspace(mode)
            if size == 0 or size % 8:
                raise ValueError(f'Unexpected workspace size {size} for mode {mode}')
            workspace = (ct.c_uint64 * (size // 8))()
            for tcid, expected, pk, sig, msg, ctx in cases:
                got = lib.lat_tiny_verify(level, pk, len(pk), sig, len(sig),
                                          msg, len(msg), ctx, len(ctx),
                                          workspace, size, mode)
                if got != expected:
                    raise SystemExit(f'ML-DSA-{level} mode {mode} tcId {tcid}: '
                                     f'expected {expected}, got {got}')
                total += 1
        print(f'ML-DSA-{level} passed {valid} valid and {invalid} invalid cases in modes {modes}')
    print(f'Wycheproof passed {total} verifier calls')


if __name__ == '__main__':
    main()
