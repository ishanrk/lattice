#!/usr/bin/env python3
"""Exercise reset checks on independent in-memory copies of the linked demo ELF."""

import argparse
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from stack import analyze_image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--fixed", action="store_true", help="test the fixed-key reset image")
    args = parser.parse_args()
    image = args.elf.read_bytes()
    report = analyze_image(image, firmware=True, fixed=args.fixed)
    if report["entry"] != "Reset_Handler" or report["path"][:2] != [
            ["Reset_Handler", 0], ["verify_image", 0]]:
        raise SystemExit("unexpected reset path")
    if report["stack_bytes"] + report["spare_bytes"] != (240 if args.fixed else 336):
        raise SystemExit("unexpected SRAM budget")

    elf = ELFFile(BytesIO(image))
    vectors = elf.get_section_by_name(".vectors")["sh_offset"]
    text = elf.get_section_by_name(".text")["sh_offset"]
    # The ELF32 section header stores sh_size at byte offset 20.
    work = elf.get_section_index(".workspace")
    size = elf["e_shoff"] + work * elf["e_shentsize"] + 20
    for name, offset, error in [
        ("initial SP", vectors, "reset vectors"),
        ("reset vector", vectors + 4, "reset vectors"),
        ("BL target", text + 2, "reset stub"),
        ("stop loop", text + 6, "reset stub"),
        ("workspace size", size, "SRAM layout"),
    ]:
        copy = bytearray(image)
        copy[offset] ^= 1
        try:
            analyze_image(copy, firmware=True, fixed=args.fixed)
        except ValueError as exc:
            if error not in str(exc):
                raise
        else:
            raise SystemExit(f"unexpected acceptance of changed {name}")
    print("Firmware stack checks passed on the linked ELF and five negative controls")


if __name__ == "__main__":
    main()
