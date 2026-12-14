#!/usr/bin/env python3
"""Bound the downward SP excursion of a linked Cortex-M4 verifier ELF."""

import argparse
from collections import deque
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB
from capstone.arm import (ARM_CC_AL, ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG,
                          ARM_REG_LR as LR, ARM_REG_PC as PC, ARM_REG_SP as SP)
from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


DEMO_LAYOUT = (1024, 688)
FIXED_LAYOUT = (512, 272)


def check_reset(elf, loads, text, fixed):
    """Validate the exact reset stub and SRAM layout from demo.ld."""
    limit, workspace = FIXED_LAYOUT if fixed else DEMO_LAYOUT
    vectors, = [s for s in elf.iter_sections() if s.name == ".vectors"]
    vector_load, = [p for p in loads if p["p_vaddr"] == 0]
    check(vectors["sh_addr"] == 0 and vectors["sh_flags"] == 2
          and vectors.data() == struct.pack("<II", 0x20000000 + limit, 9)
          and vector_load["p_flags"] == 4 and vector_load["p_paddr"] == 0
          and vector_load["p_memsz"] == vector_load["p_filesz"] == 8
          and vector_load["p_offset"] == vectors["sh_offset"], "unexpected reset vectors")
    ram, = [p for p in loads if p["p_flags"] & 2]
    work, = [s for s in elf.iter_sections() if s["sh_flags"] & 3 == 3 and s["sh_size"]]
    check(work.name == ".workspace" and work["sh_type"] == "SHT_NOBITS"
          and ram["p_flags"] == 6 and ram["p_filesz"] == 0
          and ram["p_paddr"] == ram["p_vaddr"] == work["sh_addr"] == 0x20000000
          and ram["p_memsz"] == work["sh_size"] == workspace, "unexpected SRAM layout")
    # At 0x08, BL 0x10 sets LR to 0x0d. At 0x0c, B.W 0x0c loops without touching SP.
    check(text.data()[:8] == bytes.fromhex("00f002f8 fff7febf"), "unexpected reset stub")
    table = elf.get_section_by_name(".symtab")
    for name, address, kind in [("Reset_Handler", 9, "STT_FUNC"), ("demo_stop", 12, "STT_NOTYPE")]:
        sym, = table.get_symbol_by_name(name) or []
        check(sym["st_value"] == address and sym["st_info"].type == kind
              and sym["st_size"] == 0 and sym["st_shndx"] == elf.get_section_index(".text"),
              f"unexpected {name}")
    return vector_load


def functions(image, firmware=False, fixed=False):
    """Accept only the mapping and layout produced by the test's M4 linker script."""
    firmware = firmware or fixed
    elf = ELFFile(BytesIO(image))
    check(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_ARM"
          and elf["e_type"] == "ET_EXEC", "need a linked little-endian ARM32 ELF")
    attrs = {a.tag: a.value for sub in elf.get_section_by_name(".ARM.attributes").iter_subsections()
             for part in sub.iter_subsubsections() for a in part.iter_attributes()}
    check(attrs.get("TAG_CPU_NAME") == "cortex-m4" and attrs.get("TAG_CPU_ARCH") == 13
          and attrs.get("TAG_THUMB_ISA_USE") == 2, "expected ARMv7E-M, Thumb-2")
    text, = [s for s in elf.iter_sections() if s["sh_flags"] & 4]
    check(sum(s.name == ".text" for s in elf.iter_sections()) == 1, "ambiguous .text")
    base, size = text["sh_addr"], text["sh_size"]
    check(text.name == ".text" and text["sh_flags"] == 6 and text["sh_type"] == "SHT_PROGBITS"
          and base == (8 if firmware else 0x08000000) and 0 < size <= 0x40000, "unexpected code section")
    loads = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
    code, = [p for p in loads if p["p_flags"] & 1]
    check(code["p_flags"] == 5 and code["p_vaddr"] == code["p_paddr"] == base
          and code["p_memsz"] == code["p_filesz"] == size
          and code["p_offset"] == text["sh_offset"], "executable segment mismatch")
    vectors = check_reset(elf, loads, text, fixed) if firmware else None
    for p in loads:
        check(p is code or p is vectors or p["p_vaddr"] >= base + size, "overlapping load segments")
    for s in elf.iter_sections():
        if s["sh_flags"] & 2 and s["sh_size"] and s.name != ".text":
            check((firmware and s.name == ".vectors") or s["sh_addr"] >= base + size,
                  "overlapping allocated sections")
        check(s["sh_type"] not in ("SHT_REL", "SHT_RELA", "SHT_DYNAMIC"), "unresolved linkage")

    index = elf.get_section_index(".text")
    symbols, markers = [], []
    for sym in elf.get_section_by_name(".symtab").iter_symbols():
        a = sym["st_value"]
        if firmware and sym.name == "demo_stop":
            continue  # Already validated in check_reset.
        if sym["st_info"].type == "STT_FUNC":
            check(sym["st_shndx"] == index and a & 1 and sym.name, "non-Thumb function")
            length = 8 if firmware and sym.name == "Reset_Handler" else sym["st_size"]
            symbols.append((a - 1, length, sym.name))
        elif sym["st_shndx"] == index:
            check(sym.name.split(".")[0] == "$t" and sym["st_info"].type == "STT_NOTYPE",
                  f"unexpected .text symbol {sym.name}")
            markers.append(a)
    check(sorted(markers) == sorted(a for a, _, _ in symbols), "ambiguous Thumb mapping")
    check(len({n for _, _, n in symbols}) == len(symbols), "duplicate function name")
    data, end, bodies = text.data(), base, {}
    check(len(data) == size and symbols, "empty or truncated code")
    for a, length, name in sorted(symbols):
        check(base <= end <= a < a + length <= base + size and not length % 2
              and (a == end or (a - end == 2 and a % 4 == 0
                                  and data[end-base:a-base] == b"\xd4\xd4")),
              f"overlap, gap or invalid extent at {name}")
        end = a + length
        bodies[a] = (name, data[a-base:end-base])
    check(end == base + size and elf["e_entry"] == base + 1, "wrong entry or incomplete .text coverage")
    if firmware:
        check(bodies.pop(8)[0] == "Reset_Handler" and 16 in bodies
              and bodies[16][0] == "verify_image", "wrong reset call target")
    else:
        check(bodies[base][0] == "arm_verify", "wrong verifier entry")
    return bodies


# These are Capstone instruction IDs by name, independent of condition and width.
PLAIN = set("""
add and asr bfc bic clz cmp eor ldm ldr ldrb ldrd ldrh lsl lsr mla mls mov movt
mul mvn orr rsb smlal smmul stm str strb strd strh sub teq ubfx udiv umlal umull uxtab uxtb uxth
""".split())
FLOW = {"b", "bl", "bx", "cbz", "cbnz", "pop"}


def decode(base, body):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    md.detail = True
    insns, guarded = {}, set()
    remaining = 0
    expected = base
    for ins in md.disasm(body, base):
        a, op = ins.address, md.insn_name(ins.id)
        check(a == expected and ins.size in (2, 4), f"{a:#x}: instruction boundary")
        expected += ins.size
        check(op in PLAIN | FLOW | {"it", "push"} or ins.mnemonic == "nop",
              f"{a:#x}: unsupported {ins.mnemonic}")
        if remaining:
            guarded.add(a)
            remaining -= 1
            check(op != "it" and 0 < ins.cc < ARM_CC_AL and (not remaining or op not in FLOW),
                  f"{a:#x}: invalid IT block")
        elif op == "it":
            remaining = len(ins.mnemonic) - 1
            check(1 <= remaining <= 4 and 0 < ins.cc < ARM_CC_AL, f"{a:#x}: invalid IT")
        else:
            check(ins.cc == ARM_CC_AL or (op == "b" and 0 < ins.cc < ARM_CC_AL),
                  f"{a:#x}: unexpected predication")
        insns[a] = (ins, op)
    check(expected == base + len(body) and not remaining, f"{base:#x}: incomplete decode")
    return insns, guarded


def ordinary(ins, op, depth, saved):
    """Validate an instruction that must leave PC and SP alone."""
    where = f"{ins.address:#x}: unmodelled {ins.mnemonic} {ins.op_str}"
    writes = set(ins.regs_access()[1])
    check(not writes & {SP, PC} and (saved or LR not in writes), where)
    for j, arg in enumerate(ins.operands):
        if arg.type == ARM_OP_REG:
            check(arg.reg != PC and (saved or arg.reg != LR)
                  and (arg.reg != SP or (op == "add" and j == 1)), where)
        if arg.type == ARM_OP_MEM:
            m = arg.mem
            check(m.index not in (SP, PC) and m.base != PC and (saved or m.base != LR), where)
            if m.base == SP:
                check(not ins.writeback and not m.index and m.disp >= 0 and not arg.subtracted,
                      where)
                if op.startswith("str"):
                    width = {"strb": 1, "strh": 2, "str": 4, "strd": 8}[op]
                    check(m.disp + width <= depth - 4 * len(saved), where)


def frame(base, body, entries):
    """Walk both outcomes of conditional edges. Require a unique frame per PC."""
    insns, guarded = decode(base, body)
    work, states, calls = deque([(base, 0, ())]), {}, []
    peak = exits = 0
    while work:
        a, depth, saved = work.popleft()
        if a in states:
            check(states[a] == (depth, saved), f"{a:#x}: conflicting incoming frames")
            continue
        check(a in insns, f"{a:#x}: not an instruction boundary in function")
        states[a] = (depth, saved)
        peak = max(peak, depth)
        ins, op = insns[a]
        args = ins.operands
        regs = tuple(x.reg for x in args if x.type == ARM_OP_REG)
        next_pc = a + ins.size
        predicated = a in guarded
        where = f"{a:#x}: unsupported frame or target for {ins.mnemonic} {ins.op_str}"
        if op == "push":
            # A compiler can postpone the save until after a leaf fast path.
            check(depth == 0 and not saved and not predicated and regs
                  and regs[-1] == LR and len(regs) == len(args)
                  and not {SP, PC}.intersection(regs) and len(set(regs)) == len(regs), where)
            saved = regs
            depth = 4 * len(regs)
        elif op == "pop" and regs == saved:
            # Restore LR before a tail branch. Subsequent code has no frame.
            check(saved and not predicated and len(regs) == len(args) and depth == 4 * len(saved), where)
            depth, saved = 0, ()
        elif op in ("pop", "bx"):
            if op == "pop":
                check(saved and len(regs) == len(args) and regs == saved[:-1] + (PC,)
                      and depth == 4 * len(saved), where)
            else:
                check(regs == (LR,) and not depth, where)
            exits += 1
            if not predicated:
                continue
            # A skipped conditional POP leaves the entire incoming frame intact.
        elif op in ("add", "sub") and regs[:1] == (SP,):
            # Accept only Thumb T1 ADD/SUB SP, #imm7*4. Read the immediate from its bits.
            half = int.from_bytes(ins.bytes, "little")
            check(not predicated and half >> 7 == (0x161 if op == "sub" else 0x160), where)
            depth += (4 if op == "sub" else -4) * (half & 127)
            check(4 * len(saved) <= depth, where)
        elif op in ("bl", "b", "cbz", "cbnz"):
            check(args[-1].type == ARM_OP_IMM, where)
            target = args[-1].imm
            if op == "bl":
                check(target in entries and saved and depth % 8 == 0, where)
                calls.append((a, target, depth, "call"))
            else:
                if target in insns:
                    check(target not in guarded, where)
                    work.append((target, depth, saved))
                else:
                    check(target in entries and depth == 0 and op == "b", where)
                    calls.append((a, target, 0, "tail"))
                    exits += 1
                if op == "b" and ins.cc == ARM_CC_AL:
                    continue
        else:
            ordinary(ins, op, depth, saved)
        work.append((next_pc, depth, saved))
    check(exits, f"{base:#x}: no return or tail exit")
    for a in insns.keys() - states.keys():
        check(insns[a][0].mnemonic == "nop", f"{a:#x}: unreachable non-padding instruction")
    return peak, calls, len(insns), len(states)


def analyze(bodies):
    frames = {a: frame(a, body, bodies) for a, (_, body) in bodies.items()}
    active, results = set(), {}

    def visit(a):
        name = bodies[a][0]
        check(a not in active, f"recursive call graph at {name}")
        if name in results:
            return results[name]
        active.add(a)
        peak, calls, count, reachable = frames[a]
        bound, path = peak, [[name, peak]]
        edges = []
        for pc, target, depth, kind in sorted(calls):
            child = visit(target)
            edges.append(dict(pc=hex(pc), kind=kind, callee=bodies[target][0], depth=depth))
            total = depth + child["bound"]
            if total > bound:
                bound, path = total, [[name, depth]] + child["path"]
        active.remove(a)
        results[name] = dict(local=peak, bound=bound, path=path, calls=edges,
                             instructions=count, reachable=reachable)
        return results[name]

    entry = visit(min(bodies))
    check(len(results) == len(bodies), "unreferenced function")
    check(entry["bound"] <= 4096, "entry exceeds emulated RAM page")
    return dict(entry=bodies[min(bodies)][0], stack_bytes=entry["bound"],
                path=entry["path"], functions=results)


def analyze_image(image, firmware=False, fixed=False):
    report = analyze(functions(image, firmware, fixed))
    if firmware or fixed:
        limit, workspace = FIXED_LAYOUT if fixed else DEMO_LAYOUT
        bound = report["stack_bytes"]
        check(bound + workspace <= limit, "stack would overlap workspace")
        path = [["Reset_Handler", 0]] + report["path"]
        call = dict(pc="0x8", kind="call", callee="verify_image", depth=0)
        report["functions"]["Reset_Handler"] = dict(local=0, bound=bound, path=path,
            calls=[call], instructions=2, reachable=2)
        report.update(entry="Reset_Handler", path=path, workspace_bytes=workspace,
                      spare_bytes=limit - workspace - bound)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    demos = parser.add_mutually_exclusive_group()
    demos.add_argument("--firmware", action="store_true", help="require the 1 KiB reset image")
    demos.add_argument("--fixed", action="store_true", help="require the 512-byte fixed-key reset image")
    parser.add_argument("--json", type=Path, help="write frames, edges and bound")
    parser.add_argument("--max-stack", type=int, help="fail if the static SP bound exceeds this many bytes")
    args = parser.parse_args()
    if args.json and args.json.exists() and args.json.samefile(args.elf):
        parser.error("JSON output must differ from the ELF")
    image = args.elf.read_bytes()
    report = analyze_image(image, args.firmware, args.fixed)
    digest = hashlib.sha256(image).hexdigest()
    report["elf_sha256"] = digest
    if args.max_stack is not None:
        check(report["stack_bytes"] <= args.max_stack,
              f"SP bound {report['stack_bytes']} bytes exceeds {args.max_stack} bytes")
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("ELF SHA256", digest)
    for name, f in sorted(report["functions"].items()):
        print(f"{name:22s} local {f['local']:3d}   with callees {f['bound']:3d} bytes")
    print("Path", " -> ".join(f"{n} (+{d})" for n, d in report["path"]))
    print(f"Static SP bound from {report['entry']}: {report['stack_bytes']} bytes")

    if args.firmware or args.fixed:
        print(f"SRAM: {report['workspace_bytes']} bytes workspace, {report['spare_bytes']} bytes spare")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        raise SystemExit(f"Stack analysis failed: {exc}") from exc
