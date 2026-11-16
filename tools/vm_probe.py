#!/usr/bin/env python3
"""Test executable sections for bytecode-VM structure versus native obfuscation.

A bytecode virtualizer (VMProtect virtualization, Themida VM, Tigress) leaves a
dispatcher: a small number of indirect branches through a handler table that a
large share of control flow converges on, and bytecode regions that do not decode
as valid instructions. Mutation/MBA obfuscation leaves the opposite — native code
throughout, branches that scatter, no convergence.

The discriminators reported per section:

  decode_fail   share of sampled chunks yielding no valid instructions.
                High => genuine non-code (bytecode, tables, ciphertext).
  branch_pct    branches per instruction. Native compiled code ~10-15%.
                Near zero => very long straight-line blocks (mutation).
  uniq_ratio    unique direct-jmp targets / direct jmps. 1.0 => full scatter.
                Well below 1.0 => convergence on shared targets (dispatcher).
  top5_share    share of direct jmps landing on the 5 hottest targets.
                A dispatcher drives this toward 100%.
  tbl_jmp       indirect jumps through a scaled-index memory operand, i.e.
                `jmp [base + reg*8]` — the literal handler-table dispatch form.
  mba_pct       share of and/or/xor/not/imul/neg. MBA rewriting inflates this.

Usage:
    vm_probe.py IMAGE [IMAGE ...] [--chunks 12] [--chunk-size 65536]
"""

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32

BRANCH = {"jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge",
          "jl", "jle", "js", "jns", "jo", "jno", "jp", "jnp", "jrcxz", "loop",
          "loope", "loopne", "call"}
MBA_OPS = {"and", "or", "xor", "not", "imul", "neg", "mul"}

# `jmp qword ptr [rax + rbx*8]` / `jmp [rip + ...]` style dispatch
TABLE_JMP = re.compile(r"\[.*\*\s*[248]\s*\]")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("images", nargs="+", type=Path)
    ap.add_argument("--chunks", type=int, default=12)
    ap.add_argument("--chunk-size", type=int, default=65536)
    args = ap.parse_args()
    chunks = args.chunks
    csize = args.chunk_size

    hdr = (f"{'section':<12}{'vsize':>12}{'insns':>9}{'fail':>6}{'br%':>7}"
           f"{'djmp':>6}{'ijmp':>6}{'tbl':>5}{'uniq':>6}{'top5%':>7}{'mba%':>7}  verdict")
    for path in args.images:
        try:
            pe = pefile.PE(str(path), fast_load=True)
        except Exception as exc:
            print(f"{path.name}: PARSE FAILED — {exc}", file=sys.stderr)
            continue
        if pe.FILE_HEADER.Machine == 0x8664:
            bits = 64
        else:
            bits = 32
        base = pe.OPTIONAL_HEADER.ImageBase
        img = pe.get_memory_mapped_image()

        print(f"\n### {path.name}  ({path.stat().st_size/1048576:.1f} MB, {bits}-bit)")
        print(hdr)
        for sec in pe.sections:
            if not (sec.Characteristics & 0x20000000):  # MEM_EXECUTE
                continue

            # sample `chunks` evenly spaced windows of the section and disassemble
            start = sec.VirtualAddress
            size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if bits == 64:
                md = Cs(CS_ARCH_X86, CS_MODE_64)
            else:
                md = Cs(CS_ARCH_X86, CS_MODE_32)
            mn = Counter()
            targets = Counter()
            total = 0
            branches = 0
            direct = 0
            indirect = 0
            tbl = 0
            empty = 0
            step = max(1, size // chunks)
            for i in range(chunks):
                off = start + i * step
                data = img[off : min(off + csize, start + size)]
                if not data:
                    empty += 1
                    continue
                n = 0
                for insn in md.disasm(data, base + off):
                    total += 1
                    n += 1
                    m = insn.mnemonic
                    mn[m] += 1
                    if m in BRANCH:
                        branches += 1
                    if m == "jmp":
                        op = insn.op_str
                        if op.startswith("0x"):
                            direct += 1
                            targets[int(op, 16)] += 1
                        else:
                            indirect += 1
                            if TABLE_JMP.search(op):
                                tbl += 1
                if n == 0:
                    empty += 1

            # section metrics
            mba = 0
            for o in MBA_OPS:
                mba += mn[o]
            top5 = 0
            for _, c in targets.most_common(5):
                top5 += c
            name = sec.Name.rstrip(b"\x00").decode("utf-8", "replace")
            if not name:
                name = "<unnamed>"
            if chunks:
                decode_fail = empty / chunks
            else:
                decode_fail = 0.0
            if total:
                branch_pct = branches / total * 100
                mba_pct = mba / total * 100
            else:
                branch_pct = 0.0
                mba_pct = 0.0
            if direct:
                top5_share = top5 / direct * 100
            else:
                top5_share = 0.0
            if direct:
                u = f"{len(targets) / direct:.2f}"
            else:
                u = "  n/a"

            # coarse label; the evidence is in the numbers
            if total < 200 or decode_fail >= 0.6:
                label = "non-code"
            elif tbl > 0 and top5_share > 40:
                label = "VM-DISPATCH"
            elif top5_share > 40 and direct > 20:
                label = "flattened"
            elif branch_pct < 2.0 and mba_pct > 30:
                label = "MBA-mutation"
            elif branch_pct < 2.0:
                label = "straight-line"
            else:
                label = "native"

            print(f"{name:<12}{size:>12,}{total:>9,}"
                  f"{decode_fail*100:>5.0f}%{branch_pct:>7.2f}"
                  f"{direct:>6}{indirect:>6}{tbl:>5}"
                  f"{u:>6}{top5_share:>7.1f}{mba_pct:>7.1f}  {label}")
        pe.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
