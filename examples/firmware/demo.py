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

RAM, FLASH = 0x20000000, 256 * 1024
IMAGE_BYTES = 128 * 1024


def build(root, out, fixed, limit):
    out.mkdir(parents=True, exist_ok=True)
    data = (root / "examples/firmware/fixture.txt").read_bytes().replace(b"\r\n", b"\n")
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

    sources = sorted((root / "src").glob("tiny*.c"))
    if fixed:
        for script in ("compile_key.py", "check_key.py"):
            subprocess.run([sys.executable, root / "scripts" / script, "87",
                            out / "pk.bin", out / "fixed.bin"], check=True)
        pk = (out / "fixed.bin").read_bytes()
        sources = [f"-DFIXED_KEY_BYTES={len(pk)}", root / "src/fixed.c", root / "src/tiny_xof.c"]

    elf = out / "demo.elf"
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(out / "global"),
               ZIG_LOCAL_CACHE_DIR=str(out / "local"))
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m4", "-mfloat-abi=soft",
        "-Os", "-g", "-std=c11", "-fno-lto", "-ffreestanding", "-fno-stack-protector",
        "-fno-sanitize=all", "-ffunction-sections", "-fdata-sections", "-nostdlib",
        f"-DSRAM_BYTES={limit}", "-Wl,--gc-sections", "-Wl,-e,Reset_Handler", f"-Wl,-T,{HERE / 'demo.ld'}",
        "-I", root / "include", HERE / "verify.c", HERE / "reset.S",
        *sources, "-o", elf,
    ], check=True, env=env, cwd=out)

    Observation = runpy.run_path(str(root / "tests/arm/run.py"))["Observation"]
    wheel = Path(uc.__file__).resolve().parent
    shared = out / "monitor.so"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-O3", "-fPIC", "-shared",
                    "-I", wheel / "include", root / "tests/arm/monitor.c",
                    wheel / "lib/libunicorn.so.2", "-o", shared], check=True)
    hook = ct.CDLL(str(shared)).measure
    hook.argtypes = (ct.c_void_p, ct.POINTER(Observation), ct.c_uint32, ct.c_uint32)
    hook.restype = ct.c_int
    return elf, hook, Observation, pk + sig + image


def load(path, inputs, limit):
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
        if not 0 < workspace < limit:
            raise ValueError("Workspace does not fit in SRAM")
        sp, reset = struct.unpack_from("<II", flash)
        if sp != RAM + limit or reset != elf.header.e_entry or not (reset & 1):
            raise ValueError("Bad initial stack or reset vector")
        syms = elf.get_section_by_name(".symtab")
        stop, sig, payload = (syms.get_symbol_by_name(s)[0]["st_value"]
                              for s in ("demo_stop", "signature", "payload"))
        start = elf.get_section_by_name(".inputs")["sh_addr"]
        if start % limit or flash[start:start+len(inputs)] != inputs:
            raise ValueError("Incorrect inputs in the linked program")
        if payload != start + len(inputs) - IMAGE_BYTES or payload != sig + 4627:
            raise ValueError("Incorrect signature or payload address")
        print(f"Reset vector {reset:#010x}, initial SP {sp:#010x}, workspace {workspace} bytes")
        text = elf.get_section_by_name(".text")["sh_size"]
        rodata = elf.get_section_by_name(".rodata")["sh_size"]
        print(f"Flash sections .text {text}, .rodata {rodata}, .inputs {len(inputs):,} bytes")
        edits = {"original": None, "changed payload": payload + IMAGE_BYTES - 1,
                 "changed signature": sig}
        return flash, workspace, stop, start, edits


def execute(hook, Observation, program, case, limit):
    source, workspace, stop, inputs, edits = program
    flash = source.copy()
    if edits[case] is not None:
        flash[edits[case]] ^= 1

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB, cpu=UC_CPU_ARM_CORTEX_M4)
    cpu.ctl_set_page_size(limit)
    if cpu.ctl_get_cpu_model() != UC_CPU_ARM_CORTEX_M4 or cpu.ctl_get_page_size() != limit:
        raise RuntimeError(f"Expected Cortex-M4 with {limit}-byte pages")
    cpu.mem_map(0, inputs, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_map(inputs, FLASH - inputs, uc.UC_PROT_READ)
    cpu.mem_map(RAM, limit, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    writable = [(a, b) for a, b, p in cpu.mem_regions() if p & uc.UC_PROT_WRITE]
    if writable != [(RAM, RAM + limit - 1)]:
        raise RuntimeError(f"Expected exactly one writable {limit}-byte page")
    cpu.mem_write(0, bytes(flash))
    cpu.mem_write(RAM, b"\xc7" * limit)
    sp, reset = struct.unpack("<II", cpu.mem_read(0, 8))
    stats = Observation(min_sp=sp, stack_floor=RAM + workspace, stack_top=sp)
    # The page preceding SRAM is unmapped. The instruction hook also checks
    # for SP entering the workspace while still inside the valid SRAM page.
    if hook(cpu._uch, ct.byref(stats), RAM - limit, RAM):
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
    marked = len(cpu.mem_read(RAM + workspace, limit - workspace).lstrip(b"\xc7"))
    if marked > stack or stack + workspace > limit:
        raise RuntimeError("Stack measurements disagree")
    return (f"{case:17} r0={result}  stack {stack} + workspace {workspace} = "
            f"{stack + workspace} of {limit} bytes  {stats.instructions:,} instructions")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="verifier source tree")
    parser.add_argument("--out", type=Path, help="build directory")
    parser.add_argument("--fixed", action="store_true", help="use a compiled public key and 512 bytes of SRAM")
    args = parser.parse_args()
    limit = 512 if args.fixed else 1024
    out = args.out or ROOT / "build" / ("fixed" if args.fixed else "firmware")
    path, hook, Observation, inputs = build(args.root.resolve(), out.resolve(), args.fixed, limit)
    program = load(path, inputs, limit)
    print("Checking three copies of the 131,072-byte payload on fresh CPUs...", flush=True)
    with ThreadPoolExecutor(max_workers=3) as pool:
        for line in pool.map(lambda case: execute(hook, Observation, program, case, limit), program[-1]):
            print(line, flush=True)
    print("PASS ML-DSA-87 accepted the original image and rejected both changes.")


if __name__ == "__main__":
    main()
