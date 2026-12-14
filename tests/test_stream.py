"""Streamed ML-DSA verification and independent SHAKE256 transcript checks."""
import ctypes as ct
from hashlib import shake_256
from pathlib import Path
import sys
import unittest

from test_tiny import SHARED, fixtures


class Stream(ct.Structure):
    _fields_ = [('lanes', ct.c_uint64 * 25), ('pk', ct.c_void_p),
                ('pklen', ct.c_size_t), ('level', ct.c_uint), ('position', ct.c_uint)]


class StreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = ct.CDLL(str(Path(SHARED).resolve()))
        s, p, z, u = ct.POINTER(Stream), ct.c_void_p, ct.c_size_t, ct.c_uint
        cls.lib.lat_tiny_workspace.argtypes = [u]
        cls.lib.lat_tiny_workspace.restype = z
        cls.init = cls.lib.lat_stream_init
        cls.update = cls.lib.lat_stream_update
        cls.final = cls.lib.lat_stream_final
        cls.init.argtypes = [s, u, p, z, p, z]
        cls.update.argtypes = [s, p, z]
        cls.final.argtypes = [s, p, z, p, z, u]
        cls.cases = list(fixtures())

    def workspace(self, mode):
        n = self.lib.lat_tiny_workspace(mode)
        self.assertTrue(n and n % 8 == 0)
        buf = (ct.c_uint64 * (n // 8))()
        ct.memset(buf, 0xa5, n)
        return buf, n, mode

    def test_signatures(self):
        state = Stream()
        for level, pk, sig, msg, ctx in self.cases:
            for mode, width in enumerate((1, 7, 69)):
                ws = self.workspace(mode)
                for extra in (b'', b'!'):
                    with self.subTest(level=level, mode=mode, extra=extra):
                        # Reuse and overwrite the context and chunk buffer immediately.
                        buf = ct.create_string_buffer(max(width, len(ctx)))
                        buf.value = ctx
                        self.assertEqual(self.init(state, level, pk, len(pk), buf, len(ctx)), 0)
                        for pos in range(0, len(msg), width):
                            part = msg[pos:pos + width]
                            buf.value = part
                            self.assertEqual(self.update(state, buf, len(part)), 0)
                            ct.memset(buf, 0xff, len(buf))
                        self.assertEqual(self.update(state, extra or None, len(extra)), 0)
                        self.assertEqual(self.final(state, sig, len(sig), *ws), int(not extra))
                        self.assertEqual(self.final(state, sig, len(sig), *ws), -1)
                        self.assertEqual(self.update(state, None, 0), -1)

    def test_message_hash(self):
        # White-box check of mu left by finalization. The first 66 input bytes
        # are tr, the pure ML-DSA domain byte and the one-byte context length.
        state, ws = Stream(), self.workspace(2)
        for level, pk, sig, _, _ in self.cases:
            tr = shake_256(pk).digest(64)
            for n in (0, 1, 69, 70, 71, 205, 206, 207, 255):
                ctx = bytes(range(n))
                edge = -(66 + n) % 136 or 136
                for length in (0, edge - 1, edge, edge + 1, edge + 135, edge + 136, edge + 137):
                    with self.subTest(level=level, context=n, message=length):
                        self.assertEqual(self.init(state, level, pk, len(pk), ctx or None, n), 0)
                        ref = shake_256(tr + bytes([0, n]) + ctx)
                        msg = (bytes(range(256)) * 2)[:length]
                        for part in (msg[:edge], msg[edge:]):
                            ref.update(part)
                            self.assertEqual(self.update(state, part, len(part)), 0)
                        self.assertEqual(state.position, (66 + n + length) % 136)
                        self.assertEqual(self.final(state, sig, len(sig), *ws), 0)
                        self.check_mu(state, ref)

    def check_mu(self, state, ref):
        mu = b''.join(x.to_bytes(8, 'little') for x in state.lanes[:8])
        self.assertEqual(mu, ref.digest(64))

    def test_reused_buffer(self):
        level, pk, sig, _, _ = self.cases[0]
        state = Stream()
        self.assertEqual(self.init(state, level, pk, len(pk), None, 0), 0)
        ref = shake_256(shake_256(pk).digest(64) + b'\0\0')
        # More than 1 MiB streamed through one buffer of a non-rate size.
        buf = ct.create_string_buffer(4093)
        for i in range(257):
            ct.memset(buf, i & 255, len(buf))
            ref.update(buf)
            self.assertEqual(self.update(state, buf, len(buf)), 0)
        ct.memset(buf, 0xff, len(buf))
        self.assertEqual(self.final(state, sig, len(sig), *self.workspace(0)), 0)
        self.check_mu(state, ref)

    def test_errors_consume_stream(self):
        level, pk, sig, _, _ = self.cases[0]
        state = Stream()
        start = (level, pk, len(pk), None, 0)
        buf, n, mode = self.workspace(0)
        end = (sig, len(sig), buf, n, mode)
        self.assertEqual(self.init(None, *start), -1)
        self.assertEqual(self.update(None, None, 0), -1)
        self.assertEqual(self.final(None, *end), -1)

        def consumed():
            self.assertEqual(self.update(state, b'x', 1), -1)
            self.assertEqual(self.final(state, *end), -1)

        consumed()
        for args in [(45, pk, len(pk), None, 0), (level, None, len(pk), None, 0),
                     (level, pk, len(pk) - 1, None, 0), (level, pk + b'x', len(pk) + 1, None, 0),
                     (level, pk, len(pk), None, 1), (level, pk, len(pk), bytes(256), 256)]:
            self.assertEqual(self.init(state, *start), 0)
            self.assertEqual(self.init(state, *args), -1)
            consumed()
        self.assertEqual(self.init(state, *start), 0)
        self.assertEqual(self.update(state, None, 1), -1)
        consumed()
        for expected, args in [
            (0, (sig, len(sig) - 1, buf, n, mode)),
            (0, (sig + b'x', len(sig) + 1, buf, n, mode)),
            (-1, (None, len(sig), buf, n, mode)),
            (-1, (sig, len(sig), None, n, mode)),
            (-1, (sig, len(sig), ct.addressof(buf) + 1, n, mode)),
            (-1, (sig, len(sig), buf, n - 1, mode)),
            (-1, (sig, len(sig), buf, n, 3)),
        ]:
            self.assertEqual(self.init(state, *start), 0)
            self.assertEqual(self.final(state, *args), expected)
            consumed()


if __name__ == '__main__':
    if len(sys.argv) > 1 and not sys.argv[1].startswith('-'):
        SHARED = sys.argv.pop(1)
    unittest.main()
