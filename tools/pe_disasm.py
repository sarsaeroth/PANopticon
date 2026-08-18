#!/usr/bin/env python3
"""Disassemble or hexdump a region of a PE image, addressed the way the loader sees it.

Regions can be named by section, by RVA, or by the image entry point. Output is
capped by instruction count so a stray argument can't dump a 62 MB section into
a terminal or an agent's context.

Usage:
    pe_disasm.py IMAGE --entry [-n 60]
    pe_disasm.py IMAGE --section .stub0 [--skip 0] [-n 60]
    pe_disasm.py IMAGE --rva 0x148000 -n 40
    pe_disasm.py IMAGE --section .riot2 --hex -n 256
"""

import argparse
import sys
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32


def resolve(pe, args) -> tuple:
    """Return (rva, size, label) for the requested region."""
    if args.entry:
        rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        return rva, args.count * 16, "entrypoint"
    if args.section:
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("utf-8", "replace")
            if name == args.section:
                return s.VirtualAddress, s.Misc_VirtualSize, f"section {name}"
        raise SystemExit(f"no section named {args.section!r}")
    if args.rva is not None:
        return args.rva, args.count * 16, f"rva 0x{args.rva:x}"
    raise SystemExit("specify --entry, --section, or --rva")


def which_section(pe, rva: int) -> str:
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.Name.rstrip(b"\x00").decode("utf-8", "replace") or "<unnamed>"
    return "?"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", type=Path)
    ap.add_argument("--entry", action="store_true", help="start at AddressOfEntryPoint")
    ap.add_argument("--section", help="start at the named section")
    ap.add_argument("--rva", type=lambda x: int(x, 0))
    ap.add_argument("--skip", type=lambda x: int(x, 0), default=0,
                    help="bytes to skip from the region start")
    ap.add_argument("-n", "--count", type=int, default=60,
                    help="instructions (or bytes, with --hex) to emit")
    ap.add_argument("--hex", action="store_true", help="hexdump instead of disassembling")
    args = ap.parse_args()

    pe = pefile.PE(str(args.image), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    bits = 64 if pe.FILE_HEADER.Machine == 0x8664 else 32

    rva, size, label = resolve(pe, args)
    rva += args.skip

    data = pe.get_memory_mapped_image()[rva : rva + min(size, args.count * 16 + 64)]
    if not data:
        raise SystemExit(f"no data at rva 0x{rva:x}")

    print(f"{args.image.name}: {label}  rva=0x{rva:x}  va=0x{base + rva:x}  "
          f"in={which_section(pe, rva)}  bits={bits}")

    if args.hex:
        data = data[: args.count]
        for off in range(0, len(data), 16):
            chunk = data[off : off + 16]
            hexs = " ".join(f"{b:02x}" for b in chunk)
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            print(f"  {base + rva + off:016x}  {hexs:<47}  |{text}|")
        return 0

    md = Cs(CS_ARCH_X86, CS_MODE_64 if bits == 64 else CS_MODE_32)
    md.detail = False
    n = 0
    for insn in md.disasm(data, base + rva):
        print(f"  {insn.address:016x}  {insn.bytes.hex():<24}  {insn.mnemonic:<8} {insn.op_str}")
        n += 1
        if n >= args.count:
            break
    if n == 0:
        print("  (no valid instructions decoded — data, encrypted, or wrong mode)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
