"""Independent exact checks for the sampling distributions and published tables."""

import contextlib
import io
import itertools
import math
import pathlib
import sys
import unittest
from fractions import Fraction

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import tails  # noqa: E402


def enumerate_tail(s, budget):
    """Count every short input, ignoring unused candidates after success."""
    draws = max(0, (budget - s.prefix) // s.draw)
    length = draws * s.trials
    misses = 0
    for stream in itertools.product(range(s.alphabet), repeat=length):
        j = 0
        for x in stream:
            if x >= s.rejects[j]:
                j += 1
                if j == len(s.rejects):
                    break
        misses += j < len(s.rejects)
    return Fraction(misses, s.alphabet**length)


def ball_reference(max_bytes):
    """FIPS 204 Appendix C recurrence, with common denominator 256**(b-8)."""
    row = [0] + [1] * 60
    for b in range(9, max_bytes + 1):
        row = [0] + [
            (257 - tau) * row[tau - 1] + (tau - 1) * row[tau]
            for tau in range(1, 61)
        ]
        yield b, row


def binomial_tail(n, a, d):
    """Direct count of strings with fewer than 256 accepted candidates."""
    return Fraction(
        sum(math.comb(n, j) * a**j * (d - a)**(n - j)
            for j in range(min(n + 1, 256))),
        d**n,
    )


class ProbabilityTests(unittest.TestCase):
    def test_exhaustive_tiny_streams(self):
        for rejects in [(0,), (2,), (1, 1, 1), (0, 0, 0), (1, 2, 0), (2, 1, 0)]:
            for trials in (1, 2):
                s = tails.Sampler("tiny", 3, rejects, 2, trials, 5, 0, prefix=1)
                d = tails.Distribution(s)
                for budget in range(10):
                    self.assertEqual(d.tail(budget), enumerate_tail(s, budget),
                                     (rejects, trials, budget))

    def test_ball_recurrence_every_byte(self):
        for tau in (39, 49, 60):
            d = tails.Distribution(tails.SAMPLERS[f"ball{tau}"])
            self.assertEqual(d.tail(8), 1)
            for budget, nums in ball_reference(272):
                self.assertEqual(d.tail(budget), Fraction(nums[tau], 256**(budget - 8)))

    def test_direct_binomial_sums(self):
        for key, a, d, candidates, width in (
            ("kem", 3329, 4096, 2, 3),
            ("ntt", 8380417, 2**23, 1, 3),
            ("eta2", 15, 16, 2, 1),
            ("eta4", 9, 16, 2, 1),
        ):
            dist = tails.Distribution(tails.SAMPLERS[key])
            s = dist.sampler
            budgets = {s.first_bytes - 1, s.first_bytes, s.standard_bytes}
            budgets.update(range(0, s.standard_bytes + s.rate, s.rate))
            budgets.update(dist.minimum(t) for t in tails.TARGETS)
            for b in sorted(budgets):
                n = (b // width) * candidates
                self.assertEqual(dist.tail(b), binomial_tail(n, a, d), (key, b))

    def test_thresholds_and_predecessors(self):
        for key, expected in {
            "ball39": (83, 108, 132, 156),
            "ball49": (102, 131, 159, 186),
            "ball60": (124, 157, 189, 221),
            "kem": (618, 702, 771, 837),
            "ntt": (807, 840, 867, 894),
            "eta2": (163, 179, 193, 206),
            "eta4": (331, 388, 437, 481),
        }.items():
            d = tails.Distribution(tails.SAMPLERS[key])
            for t, b in zip(tails.TARGETS, expected):
                self.assertEqual(d.minimum(t), b)
                threshold = Fraction(1, 2**t)
                self.assertLessEqual(d.tail(b), threshold)
                self.assertGreater(d.tail(b - 1), threshold)
            self.assertLessEqual(d.tail(d.sampler.standard_bytes), Fraction(1, 2**256))

    def test_exact_powers_of_two_are_inclusive(self):
        d = tails.Distribution(tails.Sampler("fair", 2, (1,), 1, 1, 2, 0))
        for t in (1, 3, 64, 256):
            self.assertEqual(d.minimum(t), t)
            self.assertEqual(d.minimum(t, calls=2), t + 1)
            self.assertEqual(tails.exponent(d.tail(t)), t)

    def test_rounding_and_mass(self):
        for s in tails.SAMPLERS.values():
            d = tails.Distribution(s)
            blocks = (s.standard_bytes + s.rate - 1) // s.rate
            budget = blocks * s.rate
            self.assertEqual(d.tail(0), 1)
            self.assertEqual(d.pmf(0), 0)
            self.assertEqual(d.block_pmf(0), 0)
            self.assertEqual(sum(d.pmf(b) for b in range(budget + 1)) + d.tail(budget), 1)
            self.assertEqual(sum(d.block_pmf(j) for j in range(1, blocks + 1))
                             + d.tail(budget), 1)
            for j in range(1, blocks + 1):
                self.assertEqual(d.block_pmf(j), sum(
                    d.pmf(b) for b in range((j - 1) * s.rate + 1, j * s.rate + 1)
                ))
            self.assertGreater(d.tail(budget), 0)

    def test_matrix_bounds(self):
        for key, calls, b128, b256 in (
            ("kem", 4, 702, 837), ("kem", 9, 705, 840), ("kem", 16, 705, 840),
            ("ntt", 16, 840, 897), ("ntt", 30, 843, 897), ("ntt", 56, 843, 897),
        ):
            d = tails.Distribution(tails.SAMPLERS[key])
            for t, b in ((128, b128), (256, b256)):
                self.assertEqual(d.minimum(t, calls), b)
                self.assertLessEqual(d.bound(b, calls), Fraction(1, 2**t))
                self.assertGreater(d.bound(b - 1, calls), Fraction(1, 2**t))
            b = 504 if key == "kem" else 840
            p = d.tail(b)
            actual = d.independent_tail(b, calls)
            self.assertGreaterEqual(actual, calls * p - math.comb(calls, 2) * p**2)
            self.assertLessEqual(actual, d.bound(b, calls))
            if key == "ntt":
                self.assertEqual(actual > Fraction(1, 2**128), calls > 16)
            elif calls == 16:
                self.assertTrue(Fraction(12523, 100000) < actual < Fraction(12524, 100000))

    def test_cli_and_input_validation(self):
        d = tails.Distribution(tails.SAMPLERS["ball60"])
        for op in (lambda: d.tail(-1), lambda: d.bound(136, 0),
                   lambda: d.minimum(0), lambda: d.independent_tail(136, 0),
                   lambda: tails.Sampler("invalid", 3, (3,), 1, 1, 1, 0)):
            with self.assertRaises(ValueError):
                op()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            tails.main(["--sampler", "ball60", "--blocks", "1", "--exact"])
        self.assertIn("2^(-87)", out.getvalue())
        self.assertIn(str(d.tail(136)), out.getvalue())

    def test_tables_are_current(self):
        text = (ROOT / "docs" / "probabilities.md").read_text(encoding="utf-8")
        self.assertIn(tails.report(), text)
        self.assertIn(tails.matrix_report(), text)


if __name__ == "__main__":
    unittest.main()
