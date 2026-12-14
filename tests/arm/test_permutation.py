#!/usr/bin/env python3
"""Check the linked Thumb tiny_perm against an independent Keccak-f[1600]."""

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as arm
from permutation import Machine
from stack import DEMO_LAYOUT, FIXED_LAYOUT, check, functions


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & ((1 << 64) - 1)


def reference(state):
    """Use FIPS 202 coordinates, generating the rotations and iota bits directly."""
    a = list(struct.unpack("<25Q", state))
    rho = [0] * 25
    x, y = 1, 0
    for t in range(24):
        rho[x + 5*y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2*x + 3*y) % 5
    lfsr = 1
    for _ in range(24):
        c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        b = [0] * 25
        for x in range(5):
            d = c[x-1] ^ rol(c[(x+1) % 5], 1)
            for y in range(5):
                i = x + 5*y
                b[y + 5*((2*x + 3*y) % 5)] = rol(a[i] ^ d, rho[i])
        for i in range(0, 25, 5):
            row = b[i:i+5]
            for x in range(5):
                a[i+x] = row[x] ^ (~row[(x+1) % 5] & row[(x+2) % 5])
        for j in range(7):
            a[0] ^= (lfsr & 1) << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 128 else 0)) & 255
    return struct.pack("<25Q", *a)


def execute(elf, base, size, limit, workspace, state, case, observer=None):
    ram, stop = 0x20000000, 12  # demo_stop is validated by stack.functions.
    top = ram + limit
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB, cpu=arm.UC_CPU_ARM_CORTEX_M4)
    cpu.ctl_set_page_size(limit)
    check(cpu.ctl_get_cpu_model() == arm.UC_CPU_ARM_CORTEX_M4, "wrong CPU model")
    end = elf.get_section_by_name(".inputs")["sh_addr"]
    cpu.mem_map(0, end, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_map(ram, limit, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    for name in (".vectors", ".text", ".rodata"):
        section = elf.get_section_by_name(name)
        cpu.mem_write(section["sh_addr"], section.data())
    cpu.mem_write(ram, state + b"\xa5" * (limit - 200))
    cpu.reg_write(arm.UC_ARM_REG_R0, ram)
    cpu.reg_write(arm.UC_ARM_REG_LR, stop | 1)
    cpu.reg_write(arm.UC_ARM_REG_SP, top)
    saved = {getattr(arm, f"UC_ARM_REG_R{i}"): 0xcafe0000 + 256*case + i
             for i in range(4, 12)}
    for reg, value in saved.items():
        cpu.reg_write(reg, value)

    trace = bytearray()
    low = top

    def observe(machine, pc, width, _):
        nonlocal low
        sp = machine.reg_read(arm.UC_ARM_REG_SP)
        check(ram + workspace <= sp <= top, "SP outside the stack")
        check(base <= pc and pc + width <= base + size, "control left tiny_perm")
        low = min(low, sp)
        trace.extend(struct.pack("<I", pc))
        if observer is not None:
            observer(machine, pc)

    cpu.hook_add(uc.UC_HOOK_CODE, observe)
    cpu.emu_start(base | 1, stop, count=100_000)
    check(cpu.reg_read(arm.UC_ARM_REG_PC) == stop and trace, "missing return")
    check(cpu.reg_read(arm.UC_ARM_REG_SP) == top, "SP was not restored")
    check(all(cpu.reg_read(r) == v for r, v in saved.items()), "r4-r11 changed")
    check(cpu.mem_read(ram, 200) == reference(state), f"case {case} permutation mismatch")
    gap = low - ram - 200
    check(cpu.mem_read(ram + 200, gap) == b"\xa5" * gap, "write outside state and stack")
    return len(trace) // 4, hashlib.sha256(trace).hexdigest(), top - low


def altered_tables(image, fixed):
    """Change one table entry at a time in a private copy. Require a mismatch."""
    elf = ELFFile(BytesIO(image))
    ro = elf.get_section_by_name(".rodata")
    for name, index, expected_round in (("shift", 1, 0), ("dest", 0, 0), ("rc", 46, 23)):
        symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("tiny_perm." + name)
        check(index < symbol["st_size"], "table is too short")
        offset = ro["sh_offset"] + symbol["st_value"] - ro["sh_addr"] + index
        changed = bytearray(image)
        changed[offset] ^= 1
        try:
            Machine(bytes(changed), fixed).prove()
        except ValueError as e:
            if not str(e).startswith(f"round {expected_round}, output bit "):
                raise
        else:
            raise ValueError(f"undetected change in {name}")
    print("PASS independent changes to rho, pi and the final iota constant rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--fixed", action="store_true", help="use the 512-byte reset layout")
    args = parser.parse_args()
    image = args.elf.read_bytes()
    bodies = functions(image, firmware=True, fixed=args.fixed)
    (base, size), = [(addr, len(code)) for addr, (name, code) in bodies.items()
                     if name == "tiny_perm"]
    elf = ELFFile(BytesIO(image))
    limit, workspace = FIXED_LAYOUT if args.fixed else DEMO_LAYOUT
    empty = b"\x1f" + bytes(134) + b"\x80" + bytes(64)
    check(reference(empty)[:136] == hashlib.shake_256(b"").digest(136), "SHAKE cross-check")
    states = [bytes(200), b"\xff" * 200, bytes(range(200)), bytes(199) + b"\x80",
              empty, hashlib.shake_256(b"tiny_perm test").digest(200)]
    traces = {execute(elf, base, size, limit, workspace, state, i)
              for i, state in enumerate(states)}
    check(len(traces) == 1, "different instruction traces or stack peaks")
    events, digest, peak = traces.pop()
    machine = Machine(image, args.fixed)
    machine.prove()
    check((machine.executed, machine.trace.hexdigest()) == (events, digest),
          "symbolic trace disagrees with emulation")
    print("PASS all 38,400 round bit identities and symbolic instruction trace")
    altered_tables(image, args.fixed)
    print(f"PASS tiny_perm at {base:#x}, {len(states)} states, r4-r11 and SP restored, stack {peak}")
    # Hook events reflect Unicorn's Thumb IT handling. They do not measure cycles.
    print(f"{events} UC_HOOK_CODE events per state, SHA256 of little-endian 32-bit PCs {digest}")


if __name__ == "__main__":
    main()
