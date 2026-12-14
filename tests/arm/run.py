#!/usr/bin/env python3
"""Measure the stack of a complete ML-DSA verification call on emulated Cortex-M4."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import ctypes as ct
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn.arm_const import (
    UC_CPU_ARM_CORTEX_M4, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP,
)

HERE = Path(__file__).resolve().parent
FLASH, INPUT, RETURN = 0x08000000, 0x08040000, 0x0807F000
PAGE, TOP = 0x2001F000, 0x20020000
MODES = ("compact", "minimal", "fast")
LIMITS = (2048, 1024, 2560)


class Observation(ct.Structure):
    _fields_ = [("instructions", ct.c_uint64), ("min_sp", ct.c_uint32),
                ("max_sp", ct.c_uint32), ("deepest_pc", ct.c_uint32),
                ("stack_floor", ct.c_uint32), ("stack_top", ct.c_uint32),
                ("fault", ct.c_uint32), ("address", ct.c_uint32)]


def build(root, out):
    out.mkdir(parents=True, exist_ok=True)
    wheel = Path(uc.__file__).resolve().parent
    shared = out / "monitor.so"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-O3", "-fPIC", "-shared",
                    "-I", wheel / "include", HERE / "monitor.c", wheel / "lib/libunicorn.so.2",
                    "-o", shared], check=True)
    hook = ct.CDLL(str(shared)).measure
    hook.argtypes = (ct.c_void_p, ct.POINTER(Observation), ct.c_uint32, ct.c_uint32)
    hook.restype = ct.c_int
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(out / "global"),
               ZIG_LOCAL_CACHE_DIR=str(out / "local"))
    elf = out / "tiny.elf"
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m4", "-mfloat-abi=soft",
        "-Os", "-g", "-std=c11", "-fno-lto", "-ffreestanding", "-fno-stack-protector",
        "-fno-sanitize=all", "-ffunction-sections", "-fdata-sections", "-nostdlib",
        "-Wl,--gc-sections", "-Wl,-e,arm_verify", f"-Wl,-T,{HERE / 'm4.ld'}",
        "-I", root / "include", HERE / "caller.c", *sorted((root / "src").glob("tiny*.c")),
        "-o", elf,
    ], check=True, env=env)
    return elf, hook


def load_image(path):
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        if elf.header.e_machine != "EM_ARM" or not elf.header.e_entry & 1:
            raise ValueError("Expected an ARM ELF with a Thumb entry point")
        attrs = {attr.tag: attr.value
                 for sub in elf.get_section_by_name(".ARM.attributes").iter_subsections()
                 for part in sub.iter_subsubsections() for attr in part.iter_attributes()}
        if attrs.get("TAG_CPU_NAME") != "cortex-m4" or attrs.get("TAG_CPU_ARCH") != 13:
            raise ValueError("Expected Cortex-M4, ARMv7E-M")
        sections = {}
        image = {}
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 2) or not sec["sh_size"]:
                continue
            addr = sec["sh_addr"]
            if sec["sh_flags"] & 1 or not FLASH <= addr < addr + sec["sh_size"] <= INPUT:
                raise ValueError(f"Unexpected mutable or non-flash section: {sec.name}")
            sections[sec.name] = sec["sh_size"]
            image[addr] = sec.data()
        table = elf.get_section_by_name(".symtab")
        query, = table.get_symbol_by_name("lat_tiny_workspace")
        funcs = [(s["st_value"] & ~1, s["st_size"], s.name)
                 for s in table.iter_symbols() if s["st_info"].type == "STT_FUNC"]
        return image, sections, elf.header.e_entry, query["st_value"], funcs


def fixtures(path):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    digest = "27da7ef0e1af3327a524b4c644fb963d737e892574fa58928cc7a8620d88c3e3"
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected ML-DSA fixture hash")
    lines = data.decode("ascii").splitlines()
    if len(lines) != 15:
        raise ValueError("Expected three five-line test vectors")
    for i, level in enumerate((44, 65, 87)):
        data = dict(s.split("=", 1) for s in lines[5*i:5*i+5])
        if int(data["level"]) != level:
            raise ValueError("Unexpected level in test data")
        yield level, [bytes.fromhex(data[k]) for k in ("pk", "sig", "msg", "ctx")]


def invoke(cpu, stats, address, argument):
    cpu.reg_write(UC_ARM_REG_SP, TOP)
    cpu.reg_write(UC_ARM_REG_R0, argument)
    cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
    cpu.emu_start(address | 1, RETURN, timeout=300_000_000)
    if stats.fault:
        problem = {1: "stack boundary", 2: "guard read", 3: "guard write"}[stats.fault]
        raise RuntimeError(f"{problem} at {stats.address:#x}")
    if cpu.reg_read(UC_ARM_REG_PC) != RETURN or cpu.reg_read(UC_ARM_REG_SP) != TOP:
        raise RuntimeError("Target did not return normally with the stack restored")
    return cpu.reg_read(UC_ARM_REG_R0)


def guarded_cpu(hook, base):
    # In Unicorn 2.1.4 UC_MODE_MCLASS overrides explicit model selection.
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB, cpu=UC_CPU_ARM_CORTEX_M4)
    if cpu.ctl_get_cpu_model() != UC_CPU_ARM_CORTEX_M4:
        raise RuntimeError("Cortex-M4 selection failed")
    cpu.mem_map(FLASH, INPUT - FLASH, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_map(INPUT, RETURN - INPUT, uc.UC_PROT_READ)
    cpu.mem_map(RETURN, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_map(PAGE, TOP - PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    writable = [(a, b) for a, b, p in cpu.mem_regions() if p & uc.UC_PROT_WRITE]
    if writable != [(PAGE, TOP - 1)]:
        raise RuntimeError("Expected one writable RAM page")
    cpu.mem_write(PAGE, b"\xac" * (TOP - PAGE))
    stats = Observation(min_sp=TOP, stack_floor=base, stack_top=TOP)
    if hook(cpu._uch, ct.byref(stats), PAGE, base):
        raise RuntimeError("Cannot install Cortex-M4 observation hooks")
    return cpu, stats


def check_guards(hook):
    # A one-instruction Thumb probe followed by BX LR. Each must stop early.
    for limit in LIMITS:
        base = TOP - limit
        for opcode, arg, wanted in [(0x7800, base-1, 2),   # LDRB r0, [r0]
                                    (0x7001, base-1, 3),   # STRB r1, [r0]
                                    (0x4685, base+4, 1)]:  # MOV sp, r0
            cpu, stats = guarded_cpu(hook, base)
            stats.stack_floor = base + 8
            cpu.mem_write(FLASH, struct.pack("<HH", opcode, 0x4770))
            try:
                invoke(cpu, stats, FLASH, arg)
            except RuntimeError:
                if stats.fault == wanted and stats.address == arg:
                    continue
                raise
            raise RuntimeError(f"Guard failed for test instruction {opcode:#x}")


def measure(program, hook, level, mode, inputs, changed):
    image, sizes, entry, query, funcs = program
    limit = LIMITS[mode]
    start = TOP - limit
    cpu, stats = guarded_cpu(hook, start)
    for addr, data in image.items():
        cpu.mem_write(addr, data)
    workspace = invoke(cpu, stats, query, mode)
    if not (0 < workspace < limit and workspace % 8 == 0):
        raise ValueError(f"Unexpected workspace: {workspace}")
    # The real caller repeats the query. Exclude this setup query from totals.
    stats.stack_floor = start + workspace
    stats.max_sp = stats.instructions = stats.deepest_pc = 0
    stats.min_sp = TOP
    cpu.mem_write(stats.stack_floor, b"\xc7" * (limit - workspace))
    # The request is 11 AAPCS32 words. Each input has its own aligned address.
    fields = [level]
    cursor = INPUT + 64
    for i, data in enumerate(inputs):
        if changed and i == 1:
            data = bytes([data[0] ^ 1]) + data[1:]
        fields.extend((cursor, len(data)))
        cpu.mem_write(cursor, data)
        cursor += (len(data) + 7) & ~7
    cpu.mem_write(INPUT, struct.pack("<11I", *fields, mode, start))
    result = invoke(cpu, stats, entry, INPUT)
    if result != int(not changed):
        raise ValueError(f"ML-DSA-{level}, mode {mode}, changed={changed}, returned {result}")
    if not stats.stack_floor <= stats.min_sp <= stats.max_sp <= TOP or not stats.instructions:
        raise RuntimeError("Bad stack observations")
    if cpu.mem_read(PAGE, start - PAGE) != b"\xac" * (start - PAGE):
        raise RuntimeError("Workspace guard changed")
    stack = TOP - stats.min_sp
    touched = len(cpu.mem_read(stats.stack_floor, limit - workspace).lstrip(b"\xc7"))
    if touched > stack:
        raise RuntimeError("Stack write below the lowest observed SP")
    deepest = next((name for address, size, name in funcs
                    if address <= stats.deepest_pc < address + size), "unknown")
    return dict(level=level, mode=MODES[mode], case="changed" if changed else "valid",
                accepted=result, workspace=workspace, stack=stack, marked=touched,
                total_ram=workspace + stack, limit=limit, spare=limit - workspace - stack,
                instructions=stats.instructions,
                deepest=deepest, text=sizes[".text"], rodata=sizes.get(".rodata", 0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parents[1])
    parser.add_argument("--out", type=Path, help="build directory, default build/arm")
    parser.add_argument("--level", choices=[44, 65, 87], type=int)
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument("--jobs", type=int, default=1, help="parallel emulated runs")
    args = parser.parse_args()
    root = args.root.resolve()
    out = (args.out or root / "build/arm").resolve()
    elf, hook = build(root, out)
    check_guards(hook)
    print("PASS guard self-tests for out-of-budget reads, writes and SP crossings")
    program = load_image(elf)
    sizes = program[1]
    print(f"Cortex-M4 Thumb, sections in bytes {sizes}, "
          f"text + rodata {sizes['.text'] + sizes.get('.rodata', 0)}", flush=True)
    cases = [(level, mode, inputs, changed)
             for level, inputs in fixtures(root / "tests/data/tiny.txt")
             if not args.level or level == args.level
             for mode, name in enumerate(MODES) if not args.mode or name == args.mode
             for changed in (False, True)]
    rows = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for row in pool.map(lambda case: measure(program, hook, *case), cases):
            rows.append(row)
            print("ML-DSA-{level} {mode:7} {case:7} stack {stack} + workspace "
                  "{workspace} = {total_ram} of {limit} bytes, "
                  "{instructions:,} instructions".format(**row),
                  flush=True)
    with (out / "metrics.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"PASS {len(rows)} calls. Instruction counts are not cycle counts.")


if __name__ == "__main__":
    main()
