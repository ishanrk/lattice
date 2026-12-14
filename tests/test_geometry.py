"""Exhaustive finite checks independent of inclusion-exclusion."""
from collections import Counter
from fractions import Fraction
from math import comb
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.geometry import histogram, schedules, certify, mismatch, fail


class Geometry(unittest.TestCase):
    def test_exact_coefficient_table(self):
        for k in range(1,5):
            row_masks = [((1<<k)-1) << (k*i) for i in range(k)]
            col_masks = [sum(1 << (j*k+i) for j in range(k)) for i in range(k)]
            counts = Counter()
            for m in range(1<<(k*k)):
                counts[m.bit_count(),sum(bool(m&r) for r in row_masks),
                        sum(bool(m&c) for c in col_masks)] += 1
            self.assertEqual(histogram(k),counts)
            self.assertEqual(mismatch(k,Fraction(1,2)),
                             Fraction(sum(v for (_,r,c),v in counts.items() if r!=c),
                                      1<<(k*k)))
            for n in range(k*k+1):
                self.assertEqual(sum(v for (w,r,c),v in counts.items() if w==n),
                                 comb(k*k,n))

    def test_layouts(self):
        for k in (2,3,4):
            self.assertTrue(certify(k,schedules(k,True)))
            self.assertEqual(certify(k,schedules(k,False)),k==2)

    def test_block_thresholds(self):
        self.assertEqual(fail(2),1)
        self.assertTrue(Fraction(83,10000)<fail(3)<Fraction(84,10000))
        self.assertTrue(Fraction(1,2**106)<fail(4)<Fraction(1,2**105))


if __name__=='__main__':
    unittest.main()
