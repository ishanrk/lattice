"""Offline checks. Add --lib PATH to replay the separate ML-KEM-768 witness in C."""

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import check_corpus as corpus

MATRIX = None


class CorpusTests(unittest.TestCase):
    def test_pin_precedes_json_parsing(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "published"
            path.mkdir()
            (path / (corpus.SETS[2][0] + "-keyGen.json")).write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                corpus.read_set(Path(root), 2)

    def test_fifth_block_and_partial_triple(self):
        # Reject 112 triples. Accept 254 zeroes and then one value per triple.
        # The final pair would produce a 257th value if both were appended.
        stream = (b"\xff" * 336 + bytes(127 * 3)
                  + (3329 + (3328 << 12)).to_bytes(3, "little")
                  + (23 + (42 << 12)).to_bytes(3, "little"))
        with patch.object(corpus.hashlib, "shake_128") as shake:
            shake.return_value.digest.side_effect = lambda n: stream.ljust(n, b"\xff")[:n]
            poly, iterations = corpus.sample_ntt(bytes(34))
        self.assertEqual(iterations, 241)
        self.assertEqual(poly, [0] * 254 + [3328, 23])

    def test_multiple_refill_depths_and_singleton(self):
        blocks = [6, 5, 5, 5, 4, 3, 3, 3, 7]
        sequential = corpus.group_maxima(blocks, 3, False)
        tiled = corpus.group_maxima(blocks, 3, True)
        self.assertEqual(sequential, [6, 4])
        self.assertEqual(tiled, [6, 5])
        self.assertEqual(corpus.work_counts(blocks, sequential, tiled), (
            (41, 0, 14), (7, 10, 8), (9, 8, 8), (7, 11, 9)
        ))

    def test_packed_can_mix_refill_depths(self):
        # A fifth block and three fourth blocks fit in the same vector call.
        blocks = [5, 4, 4, 4, 4, 4, 4, 3, 3]
        sequential = corpus.group_maxima(blocks, 3, False)
        tiled = corpus.group_maxima(blocks, 3, True)
        self.assertEqual(corpus.work_counts(blocks, sequential, tiled)[2], (3, 8, 2))

    def test_tiled_transpose_counts_for_isolated_pairs(self):
        for k in (2, 3, 4):
            for a in range(k * k):
                for b in range(a + 1, k * k):
                    blocks = [3] * (k * k)
                    blocks[a] = 4
                    blocks[b] = 5
                    transposed = [blocks[j * k + i] for i in range(k) for j in range(k)]
                    self.assertEqual(sorted(corpus.group_maxima(blocks, k, True)),
                                     sorted(corpus.group_maxima(transposed, k, True)))

    def test_768_first_refill_distribution(self):
        # Entry 8 is scalar. Enumerate all occupancy patterns in the other eight.
        mismatch = [0] * 9
        for mask in range(256):
            b = [3 + ((mask >> i) & 1) for i in range(9)]
            bt = [b[j * 3 + i] for i in range(3) for j in range(3)]
            if sum(corpus.group_maxima(b, 3, False)) != sum(corpus.group_maxima(bt, 3, False)):
                mismatch[mask.bit_count()] += 1
        self.assertEqual(mismatch, [0, 0, 12, 12, 4, 0, 0, 0, 0])

    def test_768_witness(self):
        # An extra synthetic case. It is deliberately separate from the pinned sets.
        d = (2340).to_bytes(32, "little")
        rho = hashlib.sha3_512(d + bytes([3])).digest()[:32]
        iterations = [163, 154, 159, 160, 159, 160, 169, 170, 161]
        case = dict(entryIterations=iterations, iterations=sum(iterations), extraBlocks=2)
        for transpose in (0, 1):
            tag = f"ML-KEM-768 witness transpose={transpose}"
            poly, blocks = corpus.reference(rho, 3, transpose, case, tag)
            sequential = corpus.group_maxima(blocks, 3, False)
            tiled = corpus.group_maxima(blocks, 3, True)
            counts = corpus.work_counts(blocks, sequential, tiled)
            self.assertEqual(counts, (
                (29, 0, 2), (3, 7 + transpose, 1 + transpose), (5, 6, 2), (3, 7, 1),
            ))
            if MATRIX is not None:
                for policy, expected in enumerate(counts):
                    corpus.check_c(MATRIX, rho, 3, transpose, policy, tag, poly, blocks, expected)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--lib":
        MATRIX = corpus.load_matrix(Path(sys.argv[2]))
        del sys.argv[1:3]
    unittest.main()
