"""Offline verifier checks with public deterministic OpenSSL signatures."""
import ctypes as ct
from hashlib import sha256
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / 'build' / 'liblattice.so'
PROFILES = {
    # public key, signature, challenge, k, omega, beta, bits per z coefficient
    44: (1312, 2420, 32, 4, 80, 78, 18),
    65: (1952, 3309, 48, 6, 55, 196, 20),
    87: (2592, 4627, 64, 8, 75, 120, 20),
}


def fixtures():
    rows = (HERE / 'data' / 'tiny.txt').read_bytes().replace(b'\r\n', b'\n')
    if sha256(rows).hexdigest() != '27da7ef0e1af3327a524b4c644fb963d737e892574fa58928cc7a8620d88c3e3':
        raise ValueError('Unexpected fixture data')
    lines = rows.decode('ascii').splitlines()
    for start in range(0, len(lines), 5):
        raw = dict(s.split('=', 1) for s in lines[start:start+5])
        yield int(raw['level']), *(bytes.fromhex(raw[key]) for key in ('pk', 'sig', 'msg', 'ctx'))


def broken_encoding(level, sig):
    _, n, challenge, k, omega, beta, width = PROFILES[level]
    # The first z coefficient is encoded as gamma1-z. At the boundary
    # gamma1-beta the strict norm test must reject. Preserve adjacent bits.
    prefix = int.from_bytes(sig[challenge:challenge+3], 'little')
    keep = prefix & ~((1 << width) - 1)
    for z in (beta, (1 << width) - beta, 0):
        yield 'norm', sig[:challenge] + (keep | z).to_bytes(3, 'little') + sig[challenge+3:]

    body = sig[:n-k-omega]
    yield 'excess weight', body + bytes(omega) + bytes([omega+1]) * k
    yield 'decreasing counts', body + bytes(omega) + bytes([1]) + bytes(k-1)
    yield 'unused hint', body + bytes(omega-1) + b'\x01' + bytes(k)
    for name, pair in [('duplicate', [17, 17]), ('unsorted', [17, 16])]:
        yield name, body + bytes(pair) + bytes(omega-2) + bytes([2]) * k


class Tiny(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = ct.CDLL(str(Path(SHARED).resolve()))
        cls.lib.lat_tiny_workspace.argtypes = [ct.c_uint]
        cls.lib.lat_tiny_workspace.restype = ct.c_size_t
        cls.lib.lat_tiny_verify.argtypes = ([ct.c_uint] + [ct.c_char_p, ct.c_size_t] * 4
                                           + [ct.c_void_p, ct.c_size_t, ct.c_uint])
        cls.lib.lat_tiny_verify.restype = ct.c_int
        cls.cases = list(fixtures())

    def modes(self):
        for level, pk, sig, msg, ctx in self.cases:
            self.assertEqual((len(pk), len(sig)), PROFILES[level][:2])
            for mode in range(3):
                self.level = level
                self.mode = mode
                self.n = self.lib.lat_tiny_workspace(mode)
                self.assertGreater(self.n, 0)
                self.storage = ct.create_string_buffer(self.n + 48)
                self.offset = 16 + (-ct.addressof(self.storage)) % 8
                self.ws = ct.addressof(self.storage) + self.offset
                self.args = [level, pk, len(pk), sig, len(sig), msg, len(msg),
                             ctx, len(ctx), self.ws, self.n, mode]
                yield level, pk, sig

    def verify(self, reason, expected, *changes):
        args = self.args.copy()
        for pos, value in changes:
            args[pos] = value
        ct.memset(self.storage, 0xa5, len(self.storage))
        rc = self.lib.lat_tiny_verify(*args)
        raw = self.storage.raw
        end = self.offset + self.n
        self.assertEqual(raw[:self.offset], b'\xa5' * self.offset)
        self.assertEqual(raw[end:], b'\xa5' * (len(raw)-end))
        self.assertEqual(rc, expected, f'ML-DSA-{self.level} mode {self.mode}: {reason}')

    def test_valid_and_malformed(self):
        for level, pk, sig in self.modes():
            self.verify('valid', 1)
            self.verify('short pk', 0, (2, len(pk) - 1))
            self.verify('long pk', 0, (1, pk + b'X'), (2, len(pk) + 1))
            self.verify('short sig', 0, (4, len(sig) - 1))
            self.verify('long sig', 0, (3, sig + b'X'), (4, len(sig) + 1))
            self.verify('wrong seed', 0, (3, bytes([sig[0] ^ 1]) + sig[1:]))
            self.verify('wrong key', 0, (1, bytes([pk[0] ^ 1]) + pk[1:]))
            self.verify('empty context', 0, (7, None), (8, 0))
            self.verify('empty message', 0, (5, None), (6, 0))
            for label, malformed in broken_encoding(level, sig):
                self.assertEqual(len(malformed), len(sig))
                self.verify(label, 0, (3, malformed))

    def test_arguments(self):
        for _ in self.modes():
            self.verify('unsupported level', -1, (0, 45))
            self.verify('unsupported mode', -1, (11, 3))
            self.verify('long context', -1, (7, bytes(256)), (8, 256))
            self.verify('short workspace', -1, (10, self.n - 1))
            self.verify('misaligned workspace', -1, (9, self.ws + 1))
            for pos in (1, 3, 5, 7, 9):
                self.verify(f'null argument {pos}', -1, (pos, None))


if __name__ == '__main__':
    if len(sys.argv) > 1 and not sys.argv[1].startswith('-'):
        SHARED = sys.argv.pop(1)
    unittest.main()
