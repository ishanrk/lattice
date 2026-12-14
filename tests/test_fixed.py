"""Offline checks for the fixed-key ML-DSA verifier and key compiler."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from fixed_api import FIXED_BYTES, Fixed, Request, compile_key
from test_tiny import SHARED, broken_encoding, fixtures


class FixedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = Fixed(SHARED)
        cls.cases = [(level, pk, compile_key(level, pk), sig, msg, ctx)
                     for level, pk, sig, msg, ctx in fixtures()]

    def test_compile_cli(self):
        level, pk, key, *_ = self.cases[0]
        script = Path(__file__).resolve().parents[1] / 'scripts' / 'compile_key.py'
        with tempfile.TemporaryDirectory() as folder:
            raw, image = Path(folder) / 'pk.bin', Path(folder) / 'fixed.bin'
            raw.write_bytes(pk)
            command = [sys.executable, script, str(level), raw]
            subprocess.run([*command, image], capture_output=True, check=True)
            self.assertEqual(image.read_bytes(), key)
            # Refuse to overwrite the source or replace output after a bad input.
            same = subprocess.run([*command, raw], capture_output=True)
            self.assertNotEqual(same.returncode, 0)
            self.assertEqual(raw.read_bytes(), pk)
            raw.write_bytes(pk[:-1])
            short = subprocess.run([*command, image], capture_output=True)
            self.assertNotEqual(short.returncode, 0)
            self.assertEqual(image.read_bytes(), key)

    def test_signatures(self):
        for level, pk, key, sig, msg, ctx in self.cases:
            with self.subTest(level=level):
                def check(expected, label, k=key, s=sig, m=msg, c=ctx):
                    result = self.verifier.run(Request.from_bytes(k, s, m, c))
                    self.assertEqual(result, expected, label)

                check(1, 'valid')
                check(0, 'wrong key', k=compile_key(level, pk[:-1] + bytes([pk[-1] ^ 1])))
                check(0, 'empty context', c=b'')
                check(0, 'empty message', m=b'')
                check(0, 'short signature', s=sig[:-1])
                check(0, 'long signature', s=sig + b'\x00')
                check(0, 'wrong challenge', s=bytes([sig[0] ^ 1]) + sig[1:])
                for label, malformed in broken_encoding(level, sig):
                    check(0, label, s=malformed)

    def test_arguments(self):
        run = self.verifier.run
        self.assertEqual(run(None), -1)
        for level, pk, key, sig, msg, ctx in self.cases:
            with self.subTest(level=level):
                for malformed in (pk[:-1], pk + b'\x00'):
                    with self.assertRaises(ValueError):
                        compile_key(level, malformed)
                for malformed in (b'', key[:7], key[:-1], key + b'\x00'):
                    self.assertEqual(run(Request.from_bytes(malformed, sig, msg, ctx)), -1)
                for i in range(8):  # LFK1 tag, level, then three reserved bytes
                    malformed = key[:i] + bytes([key[i] ^ 1]) + key[i + 1:]
                    self.assertEqual(run(Request.from_bytes(malformed, sig, msg, ctx)), -1)
                req = Request.from_bytes(key, sig, msg, ctx)
                self.assertEqual(run(req, size=FIXED_BYTES - 1), -1)
                self.assertEqual(run(req, unaligned=True), -1)
                self.assertEqual(run(req, null=True), -1)
                self.assertEqual(run(Request.from_bytes(key, sig, msg, bytes(256))), -1)
                for name in ('key', 'sig', 'msg', 'ctx'):
                    req = Request.from_bytes(key, sig, msg, ctx)
                    setattr(req, name, None)
                    self.assertEqual(run(req), -1, name)


if __name__ == '__main__':
    if len(sys.argv) > 1 and not sys.argv[1].startswith('-'):
        SHARED = sys.argv.pop(1)
    unittest.main()
