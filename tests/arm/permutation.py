"""Check the linked Thumb tiny_perm routine by exact Boolean polynomials."""

import argparse
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys

from capstone.arm import (ARM_CC_AL, ARM_CC_EQ, ARM_CC_LO, ARM_CC_NE,
                          ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG,
                          ARM_REG_LR as LR, ARM_REG_PC as PC, ARM_REG_SP as SP,
                          ARM_REG_R0 as R0, ARM_REG_R4 as R4, ARM_REG_R11 as R11,
                          ARM_SFT_LSL, ARM_SFT_LSR)
from elftools.elf.elffile import ELFFile

from stack import check, decode, functions

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from prove_round import constants, rotations, spec_slice

MASK = (1 << 32) - 1
ZERO, ONE = frozenset(), frozenset({0})
INPUT = tuple(tuple(frozenset({1 << (32*i+j)}) for j in range(32)) for i in range(50))


@lru_cache(maxsize=4096)
def product(x, y):
    # Monomials are bitmasks of variable sets. Union implements x^2=x.
    check(len(x) * len(y) <= 512, "unexpected polynomial size")
    terms = set()
    for a in x:
        for b in y:
            term = a | b
            if term in terms:
                terms.remove(term)
            else:
                terms.add(term)
    return frozenset(terms)


def bits(x):
    if isinstance(x, int):
        return tuple(ONE if (x >> i) & 1 else ZERO for i in range(32))
    check(isinstance(x, tuple) and len(x) == 32, "expected data word")
    return x


def number(x):
    check(type(x) is int and 0 <= x <= MASK, "expected concrete unsigned word")
    return x


def shift(x, direction, amount):
    n = number(amount)
    check(direction in (ARM_SFT_LSL, ARM_SFT_LSR) and n <= 31, "unsupported shift")
    if isinstance(x, int):
        return (x << n) & MASK if direction == ARM_SFT_LSL else x >> n
    pad = (ZERO,) * n
    return (pad + bits(x))[:32] if direction == ARM_SFT_LSL else bits(x)[n:] + pad


def logic(op, x, y):
    if isinstance(x, int) and isinstance(y, int):
        return {"eor": x ^ y, "orr": x | y, "bic": x & ~y, "and": x & y}[op]

    def bit(a, b):
        if op == "eor":
            return a ^ b
        if op == "bic":
            return product(a, b ^ ONE)
        if op == "orr":
            return a ^ b ^ product(a, b)
        check(op == "and", "unsupported Boolean operation")
        return product(a, b)
    return tuple(bit(a, b) for a, b in zip(bits(x), bits(y)))


@dataclass(frozen=True)
class Pointer:
    region: str
    offset: int = 0


def add(x, displacement):
    if isinstance(x, Pointer):
        return Pointer(x.region, x.offset + displacement)
    return (number(x) + displacement) & MASK


@lru_cache(maxsize=1)
def reference():
    result = [None] * 1600
    offsets = rotations()
    for z in range(64):
        for lane, p in enumerate(spec_slice(z, offsets)):
            if lane == 0:
                p.remove(1 << (1600 + z))  # Substitute each iota constant later.
            result[lane*64 + z] = frozenset(p)
    return tuple(result)


class Machine:
    def __init__(self, image, fixed):
        bodies = functions(image, firmware=not fixed, fixed=fixed)
        (start, code), = [(addr, body) for addr, (name, body) in bodies.items()
                          if name == "tiny_perm"]
        self.code, self.guarded = decode(start, code)
        self.pc = start
        self.end = start + len(code)
        self.cut = min(ins.operands[0].imm for ins, op in self.code.values()
                       if op == "b" and ins.operands[0].imm < ins.address)
        elf = ELFFile(BytesIO(image))
        self.rom, = [s for s in elf.iter_sections() if s.name == ".rodata"]
        a, n = self.rom["sh_addr"], self.rom["sh_size"]
        load, = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"
                 and s["p_vaddr"] < a + n and a < s["p_vaddr"] + s["p_memsz"]]
        check(load["p_flags"] == 4 and load["p_vaddr"] == load["p_paddr"] == a
              and n <= load["p_filesz"] == load["p_memsz"]
              and load["p_offset"] == self.rom["sh_offset"]
              and self.rom["sh_flags"] == 2 and self.rom["sh_type"] == "SHT_PROGBITS",
              "unexpected read-only table mapping")
        self.table = self.rom.data()
        check(self.table == load.data()[:n] and len(self.table) == n, "inconsistent ROM")
        self.reg = {R0: Pointer("state"), SP: Pointer("stack")}
        self.stack = {}
        self.state = list(INPUT)
        self.zero = self.low = None
        self.saved = None
        self.steps = 0
        self.trace = sha256()
        self.executed = 0
        self.used = set()

    def load(self, ptr, width):
        if isinstance(ptr, int):
            off = ptr - self.rom["sh_addr"]
            check(width in (1, 2) and 0 <= off <= len(self.table) - width
                  and off % width == 0, "unexpected table access")
            return int.from_bytes(self.table[off:off+width], "little")
        check(width == 4 and ptr.offset % 4 == 0, "unaligned load")
        if ptr.region == "state":
            check(0 <= ptr.offset < 200, "load outside state")
            return self.state[ptr.offset // 4]
        check(ptr.region == "stack" and self.reg[SP].offset <= ptr.offset < -36,
              "load outside scratch frame")
        return self.stack[ptr.offset]

    def store(self, ptr, value):
        check(isinstance(ptr, Pointer) and ptr.offset % 4 == 0, "invalid store")
        if ptr.region == "state":
            check(0 <= ptr.offset < 200, "store outside state")
            self.state[ptr.offset // 4] = value
        else:
            check(ptr.region == "stack" and self.reg[SP].offset <= ptr.offset < -36,
                  "store outside scratch frame")
            self.stack[ptr.offset] = value

    def operand(self, arg):
        if arg.type == ARM_OP_IMM:
            check(not arg.shift.type, "unexpected immediate shift")
            return arg.imm & MASK
        check(arg.type == ARM_OP_REG, "unsupported operand")
        x = self.reg[arg.reg]
        return shift(x, arg.shift.type, arg.shift.value) if arg.shift.type else x

    def memory(self, ins, op):
        args = ins.operands
        count = 2 if op in ("ldrd", "strd") else 1
        check(len(args) == count + 1 + int(ins.writeback) and args[count].type == ARM_OP_MEM,
              "unsupported addressing")
        arg = args[count]
        m = arg.mem
        check(m.scale == 1 and m.lshift == 0 and not arg.subtracted, "unsupported indexing")
        ptr = add(self.reg[m.base], m.disp)
        if m.index:
            idx = self.reg[m.index]
            if arg.shift.type:
                idx = shift(idx, arg.shift.type, arg.shift.value)
            ptr = add(ptr, number(idx))
        width = {"ldrb": 1, "ldrh": 2}.get(op, 4)
        for i in range(count):
            dst = args[i].reg
            check(dst not in (SP, PC), "unsupported register")
            if op.startswith("ldr"):
                self.reg[dst] = self.load(add(ptr, 4*i), width)
            else:
                self.store(add(ptr, 4*i), self.reg[dst])
        if ins.writeback:
            check(op == "strd" and args[-1].type == ARM_OP_IMM and not m.index
                  and not m.disp and m.base not in (SP, PC), "unsupported post-index")
            self.reg[m.base] = add(ptr, args[-1].imm)

    def execute(self):
        check(self.steps < 50000, "unexpected execution length")
        ins, op = self.code[self.pc]
        self.steps += 1
        self.pc += ins.size
        args = ins.operands
        # A conditional branch still executes when the branch falls through.
        # Only instructions skipped by IT predication disappear from the trace.
        predicate = True
        if op != "it" and ins.cc != ARM_CC_AL:
            predicate = {ARM_CC_EQ: self.zero, ARM_CC_LO: self.low,
                         ARM_CC_NE: None if self.zero is None else not self.zero}.get(ins.cc)
            check(predicate is not None, "branch or predicate depends on unknown data")
            if not predicate and ins.address in self.guarded:
                return
        self.used.add(ins.address)
        self.executed += 1
        self.trace.update(ins.address.to_bytes(4, "little"))
        if op == "it" or ins.mnemonic == "nop":
            return
        if not predicate:
            check(op == "b", "expected a conditional branch")
            return
        if op == "b":
            check(args[0].type == ARM_OP_IMM and args[0].imm not in self.guarded,
                  "invalid branch target")
            self.pc = args[0].imm
            return
        if op in ("push", "pop"):
            # Treat saved registers as opaque. The scratch frame cannot touch them.
            regs = [a.reg for a in args]
            group = list(range(R4, R11+1))
            if op == "push":
                check(self.steps == 1 and regs == group + [LR], "unsupported prologue")
                self.saved = regs
                self.reg[SP] = Pointer("stack", -36)
            else:
                check(self.saved == group + [LR] and regs == group + [PC]
                      and self.reg[SP] == Pointer("stack", -36) and self.pc == self.end,
                      "unsupported return")
                self.saved = None
                self.reg[SP] = Pointer("stack")
            return
        if op in ("ldr", "ldrb", "ldrh", "ldrd", "str", "strd"):
            self.memory(ins, op)
            return
        if op == "cmp":
            x, y = (number(self.operand(a)) for a in args)
            self.zero, self.low = x == y, x < y
            return
        dst = args[0].reg
        check(args[0].type == ARM_OP_REG and dst != PC, "invalid destination")
        y = self.operand(args[-1])
        if op == "mov":
            v = y
        elif op == "movt":
            v = (number(self.reg[dst]) & 65535) | (number(y) << 16)
        elif op == "mvn":
            v = MASK ^ number(y)
        else:
            x = self.operand(args[-2])
            if op in ("add", "sub"):
                v = add(x, number(y) if op == "add" else -number(y))
            elif op == "rsb":
                v = (number(y) - number(x)) & MASK
            elif op in ("lsl", "lsr"):
                v = shift(x, ARM_SFT_LSL if op == "lsl" else ARM_SFT_LSR, number(y))
            else:
                check(op in ("orr", "eor", "and", "bic"), "unsupported data processing")
                v = logic(op, x, y)
        if dst == SP:
            check(isinstance(v, Pointer) and v.region == "stack"
                  and v.offset in (-56, -36), "unsupported SP adjustment")
        self.reg[dst] = v
        if ins.update_flags:
            self.zero = v == 0 if isinstance(v, int) else None
            self.low = None

    def compare(self, rnd, rc):
        ref = reference()
        for i, word in enumerate(self.state):
            for j, polynomial in enumerate(bits(word)):
                k = i*32 + j
                expected = ref[k] ^ ONE if (rc >> k) & 1 else ref[k]
                check(polynomial == expected, f"round {rnd}, output bit {k} differs from FIPS 202")

    def freshen(self):
        # Replace only *proved equal* words by the corresponding independent
        # inputs of the next round. Forget every other data-dependent value.
        mapping = {v: x for v, x in zip(self.state, INPUT)}
        check(len(mapping) == 50, "unexpected equal output words")
        for d in (self.reg, self.stack):
            for k, v in list(d.items()):
                if isinstance(v, tuple):
                    if v in mapping:
                        d[k] = mapping[v]
                    else:
                        del d[k]
        self.zero = self.low = None
        self.state = list(INPUT)

    def prove(self):
        while self.pc != self.cut:
            self.execute()
        for rnd, rc in enumerate(constants()):
            check(self.pc == self.cut, "round boundary not reached")
            while True:
                self.execute()
                if self.pc in (self.cut, self.end):
                    break
            check((self.pc == self.end) == (rnd == 23), "wrong number of rounds")
            self.compare(rnd, rc)
            if rnd != 23:
                self.freshen()
        check(self.saved is None and self.reg[SP] == Pointer("stack")
              and self.used == set(self.code), "incomplete instruction coverage or return")
        return self.steps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--fixed", action="store_true")
    args = parser.parse_args()
    data = args.elf.read_bytes()
    machine = Machine(data, args.fixed)
    steps = machine.prove()
    print("ELF SHA256", sha256(data).hexdigest())
    print("Executed addresses", machine.executed, "SHA256", machine.trace.hexdigest())
    print(f"PASS tiny_perm: {len(machine.code)} Thumb instructions, {steps} steps including "
          "predicated skips, all 38,400 output bit identities over 24 rounds")


if __name__ == "__main__":
    main()
