#!/usr/bin/env python3
"""Small hand-encoded Thumb-2 cases for the static stack checker."""

import unittest

from stack import analyze


def run(*bodies):
    return analyze({0x1000 + 8 * n: (f"f{n}", bytes.fromhex(code))
                    for n, code in enumerate(bodies)})


class TestStack(unittest.TestCase):
    def test_normal_call(self):
        # PUSH {r4,lr}, BL f1, POP {r4,pc}. The callee reserves 12 additional bytes.
        result = run("10b5 00f001f8 10bd", "83b0 03b0 7047")
        self.assertEqual(result["stack_bytes"], 20)
        self.assertEqual(result["path"], [["f0", 8], ["f1", 12]])

    def test_tail(self):
        # POP.W {r4,lr} releases the eight bytes before B f1.
        result = run("10b5 bde81040 ffe7", "83b0 03b0 7047")
        self.assertEqual(result["stack_bytes"], 12)
        self.assertEqual(result["path"], [["f0", 0], ["f1", 12]])

    def test_it_return(self):
        # IT EQ, POPEQ {r4,pc}. A skipped return retains its frame.
        self.assertEqual(run("10b5 08bf 10bd 81b0 01b0 10bd")["stack_bytes"], 12)

    def test_delayed_save(self):
        # CBZ r0, exit. Only the fallthrough path needs PUSH and POP.
        self.assertEqual(run("08b1 10b5 10bd 7047")["stack_bytes"], 8)

    def test_bad_code(self):
        cases = {
            "indirect call": "8047 7047",
            "indirect branch": "0047",
            "computed SP": "8546 7047",
            "computed PC": "8746 7047",
            "loop grows frame": "81b0 fde7",
            "frame conflict": "00d0 81b0 7047",
            "stack underflow": "01b0 7047",
            "missing restore": "81b0 7047",
            "nested register save": "10b5 10b5 10bd",
            "save in allocated frame": "81b0 10b5 10bd",
            "wrong saved mask": "10b5 04bd",
            "overwritten LR": "10b5 0190 10bd",
            "lost LR": "8646 7047",
            "recursive BL": "10b5 fff7fdff 10bd",
            "mid-instruction": "01e0 00bf 2de91040 10bd",
            "IT interior": "00e0 08bf 7047 7047",
            "incomplete IT": "08bf",
            "truncated Thumb-2": "00f0",
            "missing target": "00e0",
        }
        for label, body in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    run(body)

    def test_bad_edges(self):
        with self.assertRaisesRegex(ValueError, "unsupported frame"):
            run("10b5 01e0", "7047")  # tail call without releasing saved registers
        with self.assertRaisesRegex(ValueError, "unsupported frame"):
            run("00b5 00f001f8 00bd", "7047")  # SP isn't aligned at BL


if __name__ == "__main__":
    unittest.main()
