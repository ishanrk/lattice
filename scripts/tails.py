#!/usr/bin/env python3
"""Exact XOF output lengths for four FIPS 203 and 204 sampling algorithms.

All decisions use integer arithmetic.  A budget marks the end of a fast path.
Use the same stream to continue if a sampler needs more output.
"""

import argparse
import math
from dataclasses import dataclass
from fractions import Fraction
from typing import Iterator


@dataclass(frozen=True)
class Sampler:
    name: str
    alphabet: int             # equally likely values in one trial
    rejects: tuple            # number of rejected symbols at each stage
    draw: int                 # bytes squeezed together
    trials: int               # candidates packed into one draw
    rate: int                 # output bytes per SHAKE block
    standard_bytes: int       # minimum optional FIPS limit, converted to bytes
    prefix: int = 0           # sign bytes in SampleInBall

    def __post_init__(self):
        if not self.rejects or min(self.draw, self.trials, self.rate, self.alphabet) < 1:
            raise ValueError("expected a nonempty sampler with positive sizes")
        if self.prefix < 0 or any(r < 0 or r >= self.alphabet for r in self.rejects):
            raise ValueError("invalid prefix or rejection count")

    @property
    def first_bytes(self):
        return self.prefix + self.draw * ((len(self.rejects) + self.trials - 1) // self.trials)


SAMPLERS = {
    "ball39": Sampler("SampleInBall (39)", 256, tuple(range(38, -1, -1)), 1, 1, 136, 221, 8),
    "ball49": Sampler("SampleInBall (49)", 256, tuple(range(48, -1, -1)), 1, 1, 136, 221, 8),
    "ball60": Sampler("SampleInBall (60)", 256, tuple(range(59, -1, -1)), 1, 1, 136, 221, 8),
    "kem": Sampler("SampleNTT", 4096, (767,) * 256, 3, 2, 168, 840),
    "ntt": Sampler("RejNTTPoly", 2**23, (8191,) * 256, 3, 1, 168, 894),
    "eta2": Sampler("RejBoundedPoly (2)", 16, (1,) * 256, 1, 2, 136, 481),
    "eta4": Sampler("RejBoundedPoly (4)", 16, (7,) * 256, 1, 2, 136, 481),
}
TARGETS = (64, 128, 192, 256)


def draw_tails(s: Sampler) -> Iterator[tuple]:
    """Yield (byte budget b, Pr[bytes > b]) at every feasible draw boundary."""
    d, m = s.alphabet, len(s.rejects)
    # h[j] stores [z^r] of the product 1/(1-rejects[i]*z), i=0,...,j.
    h = [1] * m
    accepted = math.prod(d - f for f in s.rejects)
    den = d**m
    num = den - accepted
    n = m
    if not num:  # All candidate values are accepted, including a partial final draw.
        yield s.first_bytes, Fraction(0)
        return
    while True:
        if n % s.trials == 0:
            yield s.prefix + s.draw * (n // s.trials), Fraction(num, den)
        carry = 0
        for j, f in enumerate(s.rejects):
            carry += f * h[j]
            h[j] = carry
        n += 1
        den *= d
        num = num * d - accepted * carry


class Distribution:
    """Lazily memoize the survival function of one sampler invocation."""

    def __init__(self, sampler: Sampler):
        self.sampler = sampler
        self._next = draw_tails(sampler)
        self._tails = []

    def tail(self, budget: int) -> Fraction:
        """Probability more than budget output bytes are logically required."""
        if budget < 0:
            raise ValueError("negative byte budget")
        index = (budget - self.sampler.first_bytes) // self.sampler.draw
        if index < 0:
            return Fraction(1)
        while len(self._tails) <= index:
            if self._tails and self._tails[-1] == 0:
                return Fraction(0)
            self._tails.append(next(self._next)[1])
        return self._tails[index]

    def pmf(self, length: int) -> Fraction:
        """Probability of exactly length output bytes, including complete draws."""
        if length < 1:
            return Fraction(0)
        return self.tail(length - 1) - self.tail(length)

    def block_pmf(self, count: int) -> Fraction:
        """Probability of exactly count output blocks with incremental squeezing."""
        if count < 1:
            return Fraction(0)
        rate = self.sampler.rate
        return self.tail((count - 1) * rate) - self.tail(count * rate)

    def bound(self, budget: int, calls: int = 1) -> Fraction:
        """Union bound for any of calls streams exceeding the same byte budget."""
        if calls < 1:
            raise ValueError("calls must be positive")
        return min(Fraction(1), calls * self.tail(budget))

    def independent_tail(self, budget: int, calls: int) -> Fraction:
        """Exact chance of at least one overrun for independent fresh inputs."""
        if calls < 1:
            raise ValueError("calls must be positive")
        return 1 - (1 - self.tail(budget)) ** calls

    def minimum(self, bits: int, calls: int = 1) -> int:
        """Least per-call byte budget with union bound at most 2**(-bits)."""
        if bits < 1 or calls < 1:
            raise ValueError("bits and calls must be positive")
        b = self.sampler.first_bytes
        while True:
            p = self.tail(b)
            if (p.numerator * calls) << bits <= p.denominator:
                return b
            b += self.sampler.draw


def exponent(p: Fraction) -> int:
    """Largest integer k with 0 < p <= 2**(-k), without logarithm rounding."""
    if not 0 < p <= 1:
        raise ValueError("expected a probability in (0, 1]")
    return (p.denominator // p.numerator).bit_length() - 1


def approx_bits(p: Fraction) -> str:
    """Readable display only. All thresholds use the exact fraction."""
    if p == 1:
        return "0"
    k = exponent(p)
    bits = k + math.log2(p.denominator / (p.numerator << k))
    return f"{bits:.3f}" if bits >= 0.001 else "<0.001"


def markdown(headers, rows):
    """Create a compact, reproducible table with right-aligned numbers."""
    lines = [headers, ["---"] + ["---:"] * (len(headers) - 1)] + rows
    return "\n".join("| " + " | ".join(map(str, row)) + " |" for row in lines)


def report(keys=tuple(SAMPLERS), targets=TARGETS, calls=1):
    """Markdown summary including boundaries of whole SHAKE blocks."""
    caps, blocks = [], []
    family = "one call" if calls == 1 else f"a union bound over {calls} calls"
    for key in keys:
        s = SAMPLERS[key]
        dist = Distribution(s)
        budgets = [dist.minimum(t, calls) for t in targets]
        caps.append([s.name, *budgets, s.standard_bytes])
        last = max(s.standard_bytes, max(budgets))
        for i in range((s.first_bytes - 1) // s.rate + 1, (last - 1) // s.rate + 2):
            p = dist.bound(i * s.rate, calls)
            blocks.append([s.name, i, i * s.rate, exponent(p), approx_bits(p)])
    return "\n\n".join((
        f"Smallest output budgets in bytes for {family}. Each target t means at most 2^(-t). "
        "Continue the same stream on overflow. FIPS limits are separate.",
        markdown(["Sampler", *(str(t) for t in targets), "FIPS minimum"], caps),
        "At each whole block boundary, k certifies p <= 2^(-k). "
        "The last column is rounded for display.",
        markdown(["Sampler", "Blocks", "Bytes", "k", "Approx. -log2(p)"], blocks),
    ))


def matrix_report():
    """Evaluate one full matrix expansion at its first feasible block count."""
    rows = []
    for key, matrix_counts in (
        ("kem", ((512, 4), (768, 9), (1024, 16))),
        ("ntt", ((44, 16), (65, 30), (87, 56))),
    ):
        s = SAMPLERS[key]
        d = Distribution(s)
        blocks = (s.first_bytes - 1) // s.rate + 1
        budget = blocks * s.rate
        for parameter, calls in matrix_counts:
            family = "ML-KEM" if key == "kem" else "ML-DSA"
            p = d.independent_tail(budget, calls)
            risk = f"{float(p) * 100:.3f}%" if key == "kem" else f"2^(-{approx_bits(p)})"
            rows.append([f"{family}-{parameter}", calls, blocks, risk,
                         exponent(d.bound(budget, calls)), d.minimum(128, calls),
                         d.minimum(256, calls)])
    return markdown(["Matrix", "Calls", "Blocks each", "Any overrun (ideal, approx.)",
                     "Union k", "Bytes for t=128", "Bytes for t=256"], rows)


def format_fraction(p: Fraction) -> str:
    """Use hexadecimal integers for cases beyond Python's decimal output limit."""
    if p.denominator.bit_length() > 2000:
        return f"{p.numerator:#x}/{p.denominator:#x}"
    return str(p)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sampler", choices=SAMPLERS, help="default is all samplers")
    parser.add_argument("--calls", type=int, default=1,
                        help="number of sampler invocations in a union bound")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--matrices", action="store_true", help="standard matrix expansions")
    mode.add_argument("--bits", type=int, nargs="+", help="tail exponent targets")
    mode.add_argument("--bytes", type=int, dest="budget", help="one output budget in bytes")
    mode.add_argument("--blocks", type=int, help="one output budget in full blocks")
    parser.add_argument("--exact", action="store_true",
                        help="also show exact fractions for a single budget")
    args = parser.parse_args(argv)
    keys = (args.sampler,) if args.sampler else tuple(SAMPLERS)
    if args.calls < 1 or any(t < 1 for t in args.bits or ()):
        parser.error("calls and bits must be positive")
    if args.matrices:
        if args.calls != 1 or args.sampler or args.exact:
            parser.error("--matrices takes no other options")
        print(matrix_report())
        return
    if args.budget is None and args.blocks is None:
        if args.exact:
            parser.error("--exact requires --bytes or --blocks")
        print(report(keys, args.bits or TARGETS, args.calls))
        return
    if (args.budget or 0) < 0 or (args.blocks or 0) < 0:
        parser.error("a budget cannot be negative")
    for key in keys:
        d = Distribution(SAMPLERS[key])
        is_block = args.blocks is not None
        b = args.blocks * d.sampler.rate if is_block else args.budget
        prob = d.bound(b, args.calls)
        mass = d.block_pmf(args.blocks) if is_block else d.pmf(b)
        print(f"{key}  {b} bytes  {args.calls} call(s)  "
              f"upper bound 2^(-{exponent(prob)})  -log2(bound) ~ {approx_bits(prob)}")
        if args.exact:
            print(f"  single-call mass at requested {'block' if is_block else 'byte'} count = {format_fraction(mass)}")
            print(f"  single-call tail = {format_fraction(d.tail(b))}")
            if args.calls != 1:
                print(f"  union bound = {format_fraction(prob)}")


if __name__ == "__main__":
    main()
