"""Optional OpenSSL replay of the public ML-DSA 69-byte benchmark vectors."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess as sp
import tempfile

from test_ball import Ball, Signed, Size, bind, dense_oracle, LIBRARY

# sebastien-riou/crypto-benchmark at 508c45e34ad3ce30145b7a1500b006bded28999f.
# Filenames, SHA-256, case count, size of c_tilde, size of signature, OID suffix.
VECTORS = [
    ('mldsa44-m69-hBFB024F2.c',
     '8121dd8695b28b05db2ae0910216cc0fdf184cb182c2e7ab104c00763158e9a1',
     75, 32, 2420, 17),
    ('mldsa65-m69-hE1970117.c',
     'a3df8ef32b9bb21753459a591c4e73427bd231780e0cdcd0a150f1e2054029d5',
     50, 48, 3309, 18),
    ('mldsa87-m69-hF0AA0CAA.c',
     '111a6af875d629943ac1c9b58e461ffb269599b4b895e15d6ab1699f7a773b19',
     100, 64, 4627, 19),
]


def field(text, name, size):
    # Parse only the required literal arrays. Never compile or execute fixtures.
    data = text.split('.' + name + ' =', 1)[1].split('\n.', 1)[0]
    values = bytes(int(x, 0) for x in re.findall(r'0x[0-9a-fA-F]+|[0-9]+', data))
    if len(values) != size:
        raise ValueError(f'Unexpected length for {name}')
    return values


def replay(lib, base, work, name, digest, count, seedlen, siglen, suffix):
    raw = (base / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f'Unexpected fixture SHA-256 for {name}')
    text = raw.decode('ascii')
    seed = field(text, 'mldsa_seed', 32)
    messages = field(text, 'sign_messages', count * 8)
    draws = field(text, 'sib_bytes', count)
    expected = field(text, 'sigs_sha256_digest', 32)

    # RFC 9881 seed form, public test data only.
    key = bytes.fromhex('3034020100300b06096086480165030403') + bytes([suffix])
    (work / 'test.der').write_bytes(key + bytes.fromhex('04228020') + seed)
    signatures = hashlib.sha256()
    for i, count_j in enumerate(draws):
        (work / 'message').write_bytes(messages[i*8:i*8+8] + bytes(61))
        sig = sp.check_output(['openssl', 'pkeyutl', '-sign', '-rawin',
                               '-inkey', 'test.der', '-keyform', 'DER',
                               '-pkeyopt', 'deterministic:1', '-in', 'message'],
                              cwd=work)
        if len(sig) != siglen:
            raise ValueError(f'Bad signature size in {name} case {i}')
        signatures.update(sig)

        challenge = sig[:seedlen]
        correct, consumed = dense_oracle(challenge)
        ball, used = Ball(), Size()
        out = (Signed * 256)()
        if (lib.lat_sample_in_ball(ball, challenge, seedlen, used)
                or lib.lat_ball_expand(out, ball) or list(out) != correct):
            raise ValueError(f'Challenge mismatch in {name} case {i}')
        if used.value != consumed or consumed != count_j + 8:
            raise ValueError(f'Byte count mismatch in {name} case {i}, '
                             f'C {used.value}, dense {consumed}, fixture {count_j + 8}')

    if signatures.digest() != expected:
        raise ValueError(f'Signature digest mismatch for {name}')
    print(f'{name}  {count} accepted challenges  {min(draws)}..{max(draws)} '
          f'position draws  SHA-256 {signatures.hexdigest()}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True, help='crypto-benchmark checkout')
    p.add_argument('--lib', type=Path, default=LIBRARY)
    args = p.parse_args()
    lib = bind(args.lib)
    print(sp.check_output(['openssl', 'version'], text=True).strip())
    base = args.repo / 'libmldsa-lbmk' / 'include'
    with tempfile.TemporaryDirectory() as tmp:
        for case in VECTORS:
            replay(lib, base, Path(tmp), *case)


if __name__ == '__main__':
    main()
