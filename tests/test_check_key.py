"""Exercise the independent Horner checker with valid and altered LFK1 images."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from check_key import check_key
from compile_key import compile_key

Q = 8380417


def flip(blob, index):
    return blob[:index] + bytes([blob[index] ^ 1]) + blob[index + 1:]


class FixedKeyChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = {}
        lines = (ROOT / 'tests/data/tiny.txt').read_text().splitlines()
        for i, line in enumerate(lines):
            if line.startswith('level='):
                level = int(line[6:])
                pk = bytes.fromhex(lines[i + 1].removeprefix('pk='))
                cls.keys[level] = pk, compile_key(level, pk)

    def test_all_levels(self):
        for level, count in ((44, 16), (65, 30), (87, 56)):
            pk, image = self.keys[level]
            self.assertEqual(check_key(level, pk, image), count)

    def test_framing_and_binding(self):
        pk, image = self.keys[44]
        for invalid in [pk[:-1], pk + b'X', flip(pk, 0), flip(pk, len(pk) - 1)]:
            with self.assertRaises(ValueError):
                check_key(44, invalid, image)
        for invalid in [image[:-1], image + b'X', *(flip(image, i) for i in range(8)),
                        flip(image, 8), flip(image, 7 + len(pk))]:
            with self.assertRaises(ValueError):
                check_key(44, pk, invalid)
        # Substituting rho in both places still leaves a stale matrix.
        with self.assertRaisesRegex(ValueError, 'spectral index'):
            check_key(44, flip(pk, 0), flip(image, 8))

    def test_canonical_encoding(self):
        pk, original = self.keys[44]
        image = bytearray(original)
        start = 8 + len(pk)
        x, = struct.unpack_from('<I', image, start)
        # Mathematically identical modulo q, but not a canonical encoding.
        struct.pack_into('<I', image, start, x + Q)
        with self.assertRaisesRegex(ValueError, 'noncanonical'):
            check_key(44, pk, image)

    def test_swapped_matrix_coordinates(self):
        pk, original = self.keys[44]
        image = bytearray(original)
        a, b = 8 + len(pk) + 1024, 8 + len(pk) + 4 * 1024
        image[a:a+1024], image[b:b+1024] = image[b:b+1024], image[a:a+1024]
        with self.assertRaisesRegex(ValueError, r'A\[0,1\]'):
            check_key(44, pk, image)

    def test_only_the_very_last_evaluation_differs(self):
        pk, original = self.keys[87]
        image = bytearray(original)
        # Sum (1753 X)^i for i=0..255 vanishes at all FIPS roots except
        # 1753^-1 (index 255), where its value is 256. Keep residues canonical.
        for i in range(256):
            pos = len(image) - 1024 + 4 * i
            x, = struct.unpack_from('<I', image, pos)
            struct.pack_into('<I', image, pos, (x + pow(1753, i, Q)) % Q)
        with self.assertRaisesRegex(ValueError, r'A\[7,6\] differs at spectral index 255$'):
            check_key(87, pk, image)

    def test_cli(self):
        pk, image = self.keys[44]
        with tempfile.TemporaryDirectory() as tmp:
            key, compiled = Path(tmp) / 'pk.bin', Path(tmp) / 'fixed.bin'
            key.write_bytes(pk)
            cmd = [sys.executable, ROOT / 'scripts/check_key.py', '44', key, compiled]
            compiled.write_bytes(image)
            good = subprocess.run(cmd, capture_output=True, check=True)
            self.assertIn(b'4096 evaluations', good.stdout)
            compiled.write_bytes(flip(image, 7))
            bad = subprocess.run(cmd, capture_output=True)
            self.assertEqual(bad.returncode, 1)
            self.assertIn(b'FAIL', bad.stderr)


if __name__ == '__main__':
    unittest.main()
