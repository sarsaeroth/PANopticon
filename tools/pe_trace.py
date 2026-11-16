#!/usr/bin/env python3
"""
Follow obfuscated control flow through vgk-style protection.

The protection in .riot1 is not a virtual machine; it is a chain of small
mechanical tricks between real basic blocks:

  eb ff                    jmp into its own second byte -- the classic
                           overlapping-instruction anti-disassembly trick, so
                           the real stream starts one byte on.
  lea rax,[rip+A]          a computed jump with the target split across two
  lea rax,[rax-B]          LEAs so neither constant is the address.
  jmp rax

Both are resolvable without executing anything, which is what this does: walk
the entry path, resolve each hop, and stop when it reaches something that is
neither -- a real branch, a call worth naming, or an indirect jump whose target
is not statically computable.

Usage:
    pe_trace.py IMAGE --start-entry [--max 40]
    pe_trace.py IMAGE --rva 0x3dfdd41 [--max 40]
"""
import argparse
import sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    # argparse needs a callable here; int(x, 0) accepts 0x-prefixed hex
    ap.add_argument("--rva", type=lambda s: int(s, 0))
    ap.add_argument("--start-entry", action="store_true")
    ap.add_argument("--max", type=int, default=40)
    a = ap.parse_args()
    pe = pefile.PE(a.image, fast_load=True)
    if a.start_entry:
        rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    else:
        rva = a.rva
    if rva is None:
        sys.exit("need --rva or --start-entry")

    # section table: (name, rva, vsize, raw bytes)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        secs.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.get_data()))

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    seen = set()
    for hop in range(a.max):
        if rva in seen:
            print(f"  [loop back to {base+rva:#x}]")
            return
        seen.add(rva)

        # 64 bytes at rva, and the section holding them
        buf = b""
        sec = "?"
        for name, va, vsz, data in secs:
            if va <= rva and rva < va + vsz:
                off = rva - va
                buf = data[off:off + 64]
                sec = name
                break
        if not buf:
            print(f"  [{base+rva:#x} not in any section]")
            return
        ins = list(md.disasm(buf, base + rva))
        if not ins:
            print(f"  [{base+rva:#x} does not disassemble]")
            return

        # eb ff: jump into the second byte of itself
        if buf[:2] == b"\xeb\xff":
            print(f"{base+rva:#016x} [{sec}]  eb ff  -> overlapping, +1")
            rva += 1
            continue

        # lea rax,[rip+A] ; lea rax,[rax-B] ; jmp rax
        #
        # Scanned for rather than required at offset zero: the sequence is
        # commonly preceded by a push, and requiring it first silently failed
        # to match the very first site it was written for.
        hit = None
        for k in range(0, min(len(ins) - 2, 6)):
            if (ins[k].mnemonic == "lea" and ins[k].op_str.startswith("rax, [rip")
                    and ins[k + 1].mnemonic == "lea" and ins[k + 1].op_str.startswith("rax, [rax")
                    and ins[k + 2].mnemonic == "jmp" and ins[k + 2].op_str == "rax"):
                hit = k
                break
        if hit is not None:
            i0 = ins[hit]
            i1 = ins[hit + 1]
            disp = int(i0.op_str.split("+")[-1].strip(" ]"), 16)
            t1 = i0.address + i0.size + disp
            op = i1.op_str
            if "-" in op:
                tgt = t1 - int(op.split("-")[-1].strip(" ]"), 16)
            else:
                tgt = t1 + int(op.split("+")[-1].strip(" ]"), 16)
            tgt &= 0xFFFFFFFFFFFFFFFF
            pre = ""
            for j in range(hit):
                pre += f"{ins[j].mnemonic} "
            print(f"{base+rva:#016x} [{sec}]  {pre}lea/lea/jmp -> {tgt:#x}")
            rva = tgt - base
            continue

        # plain direct jmp
        if ins[0].mnemonic == "jmp" and ins[0].op_str.startswith("0x"):
            tgt = int(ins[0].op_str, 16)
            print(f"{base+rva:#016x} [{sec}]  jmp -> {tgt:#x}")
            rva = tgt - base
            continue

        print(f"{base+rva:#016x} [{sec}]  real code:")
        for i in ins[:12]:
            print(f"    {i.address:#016x}  {i.mnemonic:<8s} {i.op_str}")
        return
    print("  [hop limit reached]")


if __name__ == "__main__":
    main()
