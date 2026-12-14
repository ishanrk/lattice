#!/usr/bin/env python3
"""Start an emulated Cortex-M4 at the reset vector and check a 128 KiB image."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as ct
import hashlib
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn.arm_const import (
    UC_CPU_ARM_CORTEX_M4, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
Observation = runpy.run_path(str(ROOT / "tests/arm/run.py"))["Observation"]

RAM, LIMIT, FLASH = 0x20000000, 1024, 256 * 1024
IMAGE_BYTES = 128 * 1024


def build(root, out):
    out.mkdir(parents=True, exist_ok=True)
    data = (HERE / "fixture.txt").read_bytes().replace(b"\r\n", b"\n")
    digest = "de5e87bc76d02ef1fecd7defd3b917bc8c78dd4e0f732369c9c77611c0e12385"
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected fixture digest")
    fields = dict(s.split("=", 1) for s in data.decode("ascii").splitlines())
    pk, sig = bytes.fromhex(fields["pk"]), bytes.fromhex(fields["sig"])
    if (fields["level"], len(pk), len(sig), bytes.fromhex(fields["ctx"])) != (
            "87", 2592, 4627, b"lattice-firmware-v1"):
        raise ValueError("Unexpected signed image metadata")
    image = hashlib.shake_256(b"lattice-demo-firmware-v1").digest(IMAGE_BYTES)
    for name, content in [("pk", pk), ("sig", sig), ("image", image)]:
        (out / f"{name}.bin").write_bytes(content)

    elf = out / "demo.elf"
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(out / "global"),
               ZIG_LOCAL_CACHE_DIR=str(out / "local"))
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m4", "-mfloat-abi=soft",
        "-Os", "-g", "-std=c11", "-fno-lto", "-ffreestanding", "-fno-stack-protector",
        "-fno-sanitize=all", "-ffunction-sections", "-fdata-sections", "-nostdlib",
        "-Wl,--gc-sections", "-Wl,-e,Reset_Handler", f"-Wl,-T,{HERE / 'demo.ld'}",
        "-I", root / "include", HERE / "verify.c", HERE / "reset.S",
        *sorted((root / "src").glob("tiny*.c")), "-o", elf,
    ], check=True, env=env, cwd=out)

    wheel = Path(uc.__file__).resolve().parent
    shared = out / "monitor.so"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-O3", "-fPIC", "-shared",
                    "-I", wheel / "include", ROOT / "tests/arm/monitor.c",
                    wheel / "lib/libunicorn.so.2", "-o", shared], check=True)
    hook = ct.CDLL(str(shared)).measure
    hook.argtypes = (ct.c_void_p, ct.POINTER(Observation), ct.c_uint32, ct.c_uint32)
    hook.restype = ct.c_int
    return elf, hook, pk + sig + image


def load(path, inputs):
    flash = bytearray(FLASH)
    with path.open("rb") as f:
        elf = ELFFile(f)
        attrs = {a.tag: a.value
                 for sub in elf.get_section_by_name(".ARM.attributes").iter_subsections()
                 for part in sub.iter_subsubsections() for a in part.iter_attributes()}
        if (elf.header.e_machine, attrs.get("TAG_CPU_NAME"), attrs.get("TAG_CPU_ARCH")) != (
                "EM_ARM", "cortex-m4", 13):
            raise ValueError("Expected a Cortex-M4 ELF")
        workspace = 0
        for sec in elf.iter_sections():
            size, addr = sec["sh_size"], sec["sh_addr"]
            if not size or not (sec["sh_flags"] & 2):
                continue
            if sec["sh_flags"] & 1:
                if sec.name != ".workspace" or addr != RAM or sec["sh_type"] != "SHT_NOBITS":
                    raise ValueError(f"Unexpected writable section {sec.name}")
                workspace = size
            else:
                if addr + size > FLASH:
                    raise ValueError("Section outside flash")
                flash[addr:addr+size] = sec.data()
        if not 0 < workspace < LIMIT:
            raise ValueError("Workspace does not fit in SRAM")
        sp, reset = struct.unpack_from("<II", flash)
        if sp != RAM + LIMIT or reset != elf.header.e_entry or not (reset & 1):
            raise ValueError("Bad initial stack or reset vector")
        syms = elf.get_section_by_name(".symtab")
        stop, sig, payload = (syms.get_symbol_by_name(s)[0]["st_value"]
                              for s in ("demo_stop", "signature", "payload"))
        start = elf.get_section_by_name(".inputs")["sh_addr"]
        if start % LIMIT or flash[start:start+len(inputs)] != inputs:
            raise ValueError("Incorrect inputs in the linked program")
        if sig != start + 2592 or payload != sig + 4627:
            raise ValueError("Incorrect signature or payload address")
        print(f"Reset vector {reset:#010x}, initial SP {sp:#010x}, workspace {workspace} bytes")
        edits = {"original": None, "changed payload": payload + IMAGE_BYTES - 1,
                 "changed signature": sig}
        return flash, workspace, stop, start, edits


def execute(hook, program, case):
    source, workspace, stop, inputs, edits = program
    flash = source.copy()
    if edits[case] is not None:
        flash[edits[case]] ^= 1

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB, cpu=UC_CPU_ARM_CORTEX_M4)
    if cpu.ctl_get_cpu_model() != UC_CPU_ARM_CORTEX_M4 or cpu.ctl_get_page_size() != LIMIT:
        raise RuntimeError("Expected Cortex-M4 with 1 KiB pages")
    cpu.mem_map(0, inputs, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_map(inputs, FLASH - inputs, uc.UC_PROT_READ)
    cpu.mem_map(RAM, LIMIT, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    writable = [(a, b) for a, b, p in cpu.mem_regions() if p & uc.UC_PROT_WRITE]
    if writable != [(RAM, RAM + LIMIT - 1)]:
        raise RuntimeError("Expected exactly one writable 1 KiB page")
    cpu.mem_write(0, bytes(flash))
    cpu.mem_write(RAM, b"\xc7" * LIMIT)
    sp, reset = struct.unpack("<II", cpu.mem_read(0, 8))
    stats = Observation(min_sp=sp, stack_floor=RAM + workspace, stack_top=sp)
    # The page preceding SRAM is unmapped. The instruction hook also checks
    # for SP entering the workspace while still inside the valid SRAM page.
    if hook(cpu._uch, ct.byref(stats), RAM - LIMIT, RAM):
        raise RuntimeError("Cannot install SP monitor")
    cpu.reg_write(UC_ARM_REG_SP, sp)
    cpu.emu_start(reset, stop, timeout=300_000_000)
    if stats.fault:
        raise RuntimeError(f"Memory guard stopped execution at {stats.address:#x}")
    if cpu.reg_read(UC_ARM_REG_PC) != stop or cpu.reg_read(UC_ARM_REG_SP) != sp:
        raise RuntimeError("CPU did not reach demo_stop with the stack restored")
    result = cpu.reg_read(UC_ARM_REG_R0)
    if result != int(case == "original") or not stats.instructions:
        raise RuntimeError(f"Unexpected result for {case}: {result}")
    stack = sp - stats.min_sp
    marked = len(cpu.mem_read(RAM + workspace, LIMIT - workspace).lstrip(b"\xc7"))
    if marked > stack or stack + workspace > LIMIT:
        raise RuntimeError("Stack measurements disagree")
    return (f"{case:17} r0={result}  stack {stack} + workspace {workspace} = "
            f"{stack + workspace} of {LIMIT} bytes  {stats.instructions:,} instructions")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="verifier source tree")
    parser.add_argument("--out", type=Path, default=ROOT / "build/firmware")
    args = parser.parse_args()
    path, hook, inputs = build(args.root.resolve(), args.out.resolve())
    program = load(path, inputs)
    print("Checking three copies of the 131,072-byte payload on fresh CPUs...", flush=True)
    with ThreadPoolExecutor(max_workers=3) as pool:
        for line in pool.map(lambda case: execute(hook, program, case), program[-1]):
            print(line, flush=True)
    print("PASS ML-DSA-87 accepted the original image and rejected both changes.")


if __name__ == "__main__":
    main()
