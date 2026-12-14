"""FIPS 204 Algorithm 29 differential tests and synthetic stream checks."""
import ctypes as ct
from hashlib import shake_256
from pathlib import Path
import random
import sys
import unittest

PARAMS = {32: 39, 48: 49, 64: 60}
Size = ct.c_size_t
Word = ct.c_uint64
Byte = ct.c_uint8
Signed = ct.c_int8
Coeff = ct.c_int16
Result = ct.c_int32
P = ct.POINTER


class Ball(ct.Structure):
    _fields_ = [('support', Word * 4), ('negative', Word * 4)]


class Stream(ct.Structure):
    _fields_ = [('value', Ball), ('signs', Word), ('sign_bytes', Byte),
                ('accepted', Byte), ('tau', Byte)]


def bind(so):
    lib = ct.CDLL(str(Path(so).resolve()))
    lib.lat_sample_in_ball.argtypes = [P(Ball), ct.c_char_p, Size, P(Size)]
    lib.lat_ball_init.argtypes = [P(Stream), ct.c_uint]
    lib.lat_ball_feed.argtypes = [P(Stream), ct.c_char_p, Size, P(Size)]
    lib.lat_ball_expand.argtypes = [P(Signed), P(Ball)]
    lib.lat_ball_indices.argtypes = [P(Byte), P(Ball)]
    lib.lat_ball_mul.argtypes = [P(Result), P(Ball), P(Coeff)]
    return lib


def reference(data, tau):
    # Dense coefficient assignments, independent of the C representation.
    c = [0] * 256
    pos = 8
    for t, i in enumerate(range(256 - tau, 256)):
        while data[pos] > i:
            pos += 1
        j = data[pos]
        pos += 1
        c[i] = c[j]
        c[j] = 1 - 2 * ((data[t // 8] >> (t % 8)) & 1)
    return c, pos


def dense_oracle(seed):
    length = 136
    while True:
        try:
            return reference(shake_256(seed).digest(length), PARAMS[len(seed)])
        except IndexError:
            length += 136


def convolution(c, a):
    # Form the unreduced product first, then substitute X^256 = -1.
    product = [0] * 512
    for j, sign in enumerate(c):
        if sign:
            for i, x in enumerate(a):
                product[i + j] += sign * x
    return [product[i] - product[i + 256] for i in range(256)]


class Challenges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global lib
        lib = bind(LIBRARY)

    def check_value(self, ball, expected):
        values = (Signed * 256)()
        self.assertEqual(lib.lat_ball_expand(values, ball), 0)
        self.assertEqual(list(values), expected)
        target = [i for i, z in enumerate(expected) if z]
        indices = (Byte * 62)(*([173] * 62))
        self.assertEqual(lib.lat_ball_indices(indices, ball), len(target))
        self.assertEqual(list(indices), target + [173] * (62 - len(target)))
        for i, z in enumerate(expected):
            self.assertEqual((ball.support[i//64] >> (i%64)) & 1, int(z != 0))
            self.assertEqual((ball.negative[i//64] >> (i%64)) & 1, int(z < 0))

    def sample(self, seed):
        want, n = dense_oracle(seed)
        ball = Ball()
        used = Size()
        self.assertEqual(lib.lat_sample_in_ball(ball, seed, len(seed), used), 0)
        self.assertEqual(used.value, n)
        self.check_value(ball, want)
        return ball, want

    def test_xof(self):
        self.assertEqual(ct.sizeof(Ball), 64)
        rng = random.Random(204)
        for size in PARAMS:
            self.sample(bytes(size))
            self.sample(bytes(range(size)))
            self.sample(bytes([255]) * size)
            for _ in range(200):
                self.sample(rng.randbytes(size))

    def test_splits(self):
        for tau in PARAMS.values():
            # Repeated collisions, j == i, and an arbitrary run of rejections
            # crossing multiple SHAKE rate blocks. The last candidate is 255.
            data = (bytes.fromhex('aabfcc990dff5219') + b'\xff' * 285
                    + b'\x3f' * (tau - 2) + b'\xfe\xff' + b'unused')
            expected, n = reference(data, tau)
            self.assertEqual(n, len(data) - 6)
            for split in range(len(data) + 1):
                s = Stream()
                used = Size()
                self.assertEqual(lib.lat_ball_init(s, tau), 0)
                rc = lib.lat_ball_feed(s, data, split, used)
                self.assertEqual(rc, int(split >= n))
                self.assertEqual(used.value, min(n, split))
                self.assertEqual(lib.lat_ball_feed(s, None, 0, used), rc)
                self.assertEqual(used.value, 0)
                more = data[split:]
                self.assertEqual(lib.lat_ball_feed(s, more, len(more), used), 1)
                self.assertEqual(used.value, max(0, n - split))
                self.assertEqual(lib.lat_ball_feed(s, b'X', 1, used), 1)
                self.assertEqual(used.value, 0)
                self.check_value(s.value, expected)

    def test_every_candidate_at_every_position(self):
        # tau=60 includes the other parameter sets' ranges. Repeated zeros
        # exercise replacement of a nonempty coefficient with alternating signs.
        lead = bytes([0x55] * 8)
        for t in range(60):
            prefix = lead + bytes(t)
            for j in range(256):
                s = Stream()
                used = Size()
                data = prefix + bytes([j]) + bytes(60-t)
                want, n = reference(data, 60)
                self.assertEqual(lib.lat_ball_init(s, 60), 0)
                self.assertEqual(lib.lat_ball_feed(s, data, len(data), used), 1)
                self.assertEqual(used.value, n)
                actual = (Signed * 256)()
                self.assertEqual(lib.lat_ball_expand(actual, s.value), 0)
                self.assertEqual(list(actual), want)

    def test_negacyclic(self):
        rng = random.Random(256)
        for size in PARAMS:
            for case in range(10):
                ball, want = self.sample(rng.randbytes(size))
                if case == 0:
                    a = [1] + [0] * 255
                elif case == 1:
                    a = [-32768, 32767] * 128
                elif case == 2:
                    a = [0] * 255 + [-32768]
                else:
                    a = [rng.randrange(-32768, 32768) for _ in range(256)]
                out = (Result * 256)()
                self.assertEqual(lib.lat_ball_mul(out, ball, (Coeff * 256)(*a)), 0)
                self.assertEqual(list(out), convolution(want, a))
        # Saturate the proved partial-sum bound with no wrap at X^255.
        s = Stream()
        used = Size()
        self.assertEqual(lib.lat_ball_init(s, 60), 0)
        self.assertEqual(lib.lat_ball_feed(s, bytes([255]) * 8 + bytes(60), 68, used), 1)
        out = (Result * 256)()
        a = (Coeff * 256)(*([-32768] * 256))
        self.assertEqual(lib.lat_ball_mul(out, s.value, a), 0)
        self.assertEqual(out[255], 60 * 32768)

    def test_invalid(self):
        s = Stream()
        used = Size(900)
        for tau in (0, 1, 38, 40, 50, 61, 64, 256+39):
            self.assertEqual(lib.lat_ball_init(s, tau), -1)
        self.assertEqual(lib.lat_ball_init(None, 39), -1)
        self.assertEqual(lib.lat_ball_feed(s, None, 0, used), -1)
        self.assertEqual(lib.lat_ball_init(s, 39), 0)
        self.assertEqual(lib.lat_ball_feed(s, None, 1, used), -1)
        self.assertEqual(lib.lat_ball_feed(s, b'X', 1, None), -1)
        self.assertEqual(used.value, 900)
        ball = Ball()
        for size in (0, 31, 33, 47, 49, 63, 65, 256+32):
            self.assertEqual(lib.lat_sample_in_ball(ball, bytes(size), size, used), -1)
        self.assertEqual(lib.lat_sample_in_ball(ball, None, 32, used), -1)
        self.assertEqual(lib.lat_sample_in_ball(None, bytes(32), 32, used), -1)
        self.assertEqual(used.value, 900)
        self.assertEqual(lib.lat_sample_in_ball(ball, bytes(32), 32, None), 0)
        # Unsupported weight, too many positions, and signs outside support.
        for support, negative in ((1, 0), ((1 << 61)-1, 0), ((1 << 39)-1, 1 << 40)):
            ball = Ball()
            ball.support[0] = support
            ball.negative[0] = negative
            dense = (Signed * 256)(9)
            sparse = (Byte * 60)(9)
            prod = (Result * 256)(9)
            self.assertEqual(lib.lat_ball_expand(dense, ball), -1)
            self.assertEqual(lib.lat_ball_indices(sparse, ball), -1)
            self.assertEqual(lib.lat_ball_mul(prod, ball, (Coeff * 256)()), -1)
            for result in (dense, sparse, prod):
                self.assertEqual(list(result), [9] + [0] * (len(result)-1))


LIBRARY = Path(__file__).resolve().parents[1] / 'build/liblattice.so'
if __name__ == '__main__':
    if len(sys.argv) > 1 and not sys.argv[1].startswith('-'):
        LIBRARY = sys.argv.pop(1)
    unittest.main()
