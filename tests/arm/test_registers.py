#!/usr/bin/env python3
"""Compare one concrete evaluation of the symbolic Thumb trace with Unicorn."""

import argparse
from collections import deque
from functools import lru_cache
from hashlib import shake_256
from io import BytesIO
from pathlib import Path

from capstone import arm
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as uc

from permutation import Machine, Pointer
from stack import DEMO_LAYOUT, FIXED_LAYOUT, check
from test_permutation import execute

NAMES = [f"R{i}" for i in range(13)] + ["SP", "LR"]
INDEX = {getattr(arm, "ARM_REG_" + r): i for i, r in enumerate(NAMES)}
READ = [getattr(uc, "UC_ARM_REG_" + r) for r in NAMES] + [uc.UC_ARM_REG_XPSR]


class Projection(Machine):
    def __init__(self, image, fixed):
        super().__init__(image, fixed)
        limit, workspace = FIXED_LAYOUT if fixed else DEMO_LAYOUT
        self.bases = {"state": 0x20000000, "stack": 0x20000000 + limit}
        self.records = deque()
        self.registers_checked = self.flags_checked = 0
        state = shake_256(b"tiny_perm registers" + bytes([fixed])).digest(200)
        self.assignment = int.from_bytes(state, "little")
        execute(ELFFile(BytesIO(image)), self.pc, self.end - self.pc, limit,
                workspace, state, 6, observer=self.observe)

    def observe(self, cpu, pc):
        self.records.append((pc, cpu.reg_read_batch(READ)))

    @lru_cache(maxsize=2048)
    def value(self, word):
        if isinstance(word, int):
            return word
        if isinstance(word, Pointer):
            return self.bases[word.region] + word.offset
        # A monomial is one iff all its variable bits are set. XOR takes parity.
        out = 0
        for i, terms in enumerate(word):
            parity = sum((t & self.assignment) == t for t in terms) & 1
            out |= parity << i
        return out

    def freshen(self):
        # Rebind the next round's variables to the previous symbolic output.
        self.assignment = sum(self.value(word) << (32*i) for i, word in enumerate(self.state))
        self.value.cache_clear()
        super().freshen()

    def execute(self):
        # The Unicorn hook observes pre-instruction state and omits skipped IT slots.
        count, pc, regs = self.executed, self.pc, self.reg.copy()
        zero, low = self.zero, self.low
        super().execute()
        if count == self.executed:
            return
        check(self.records, "symbolic execution outlasted emulation")
        observed_pc, values = self.records.popleft()
        where = f"event {count} at {pc:#x}"
        check(pc == observed_pc, f"{where}: different PC")
        for reg, word in regs.items():
            i = INDEX[reg]
            check(self.value(word) == values[i], f"{where}: different {NAMES[i]}")
            self.registers_checked += 1
        # LO is the inverse of carry after an unsigned comparison.
        if zero is not None:
            check(zero == bool(values[-1] & (1 << 30)), f"{where}: different Z")
            self.flags_checked += 1
        if low is not None:
            check(low != bool(values[-1] & (1 << 29)), f"{where}: different C")
            self.flags_checked += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--fixed", action="store_true")
    args = parser.parse_args()
    model = Projection(args.elf.read_bytes(), args.fixed)
    model.prove()
    check(not model.records, "emulation outlasted symbolic execution")
    print(f"PASS {model.executed} PCs, {model.registers_checked} registers and "
          f"{model.flags_checked} known flags on one concrete state")


if __name__ == "__main__":
    main()
