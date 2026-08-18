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


def probe_section(img: bytes, base: int, sec, bits: int, chunks: int, csize: int) -> dict:
    start = sec.VirtualAddress
    size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
    md = Cs(CS_ARCH_X86, CS_MODE_64 if bits == 64 else CS_MODE_32)

    mn = Counter()
    targets = Counter()
    total = branches = direct = indirect = tbl = 0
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

    mba = sum(mn[o] for o in MBA_OPS)
    top5 = sum(c for _, c in targets.most_common(5))
    return {
        "name": sec.Name.rstrip(b"\x00").decode("utf-8", "replace") or "<unnamed>",
        "vsize": size,
        "insns": total,
        "decode_fail": empty / chunks if chunks else 0.0,
        "branch_pct": branches / total * 100 if total else 0.0,
        "direct": direct,
        "indirect": indirect,
        "tbl_jmp": tbl,
        "uniq_ratio": len(targets) / direct if direct else float("nan"),
        "top5_share": top5 / direct * 100 if direct else 0.0,
        "mba_pct": mba / total * 100 if total else 0.0,
    }


def verdict(r: dict) -> str:
    """Coarse label. Evidence is in the numbers; this is a reading aid."""
    if r["insns"] < 200 or r["decode_fail"] >= 0.6:
        return "non-code"
    if r["tbl_jmp"] > 0 and r["top5_share"] > 40:
        return "VM-DISPATCH"
    if r["top5_share"] > 40 and r["direct"] > 20:
        return "flattened"
    if r["branch_pct"] < 2.0 and r["mba_pct"] > 30:
        return "MBA-mutation"
    if r["branch_pct"] < 2.0:
        return "straight-line"
    return "native"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("images", nargs="+", type=Path)
    ap.add_argument("--chunks", type=int, default=12)
    ap.add_argument("--chunk-size", type=int, default=65536)
    args = ap.parse_args()

    hdr = (f"{'section':<12}{'vsize':>12}{'insns':>9}{'fail':>6}{'br%':>7}"
           f"{'djmp':>6}{'ijmp':>6}{'tbl':>5}{'uniq':>6}{'top5%':>7}{'mba%':>7}  verdict")
    for path in args.images:
        try:
            pe = pefile.PE(str(path), fast_load=True)
        except Exception as exc:
            print(f"{path.name}: PARSE FAILED — {exc}", file=sys.stderr)
            continue
        bits = 64 if pe.FILE_HEADER.Machine == 0x8664 else 32
        base = pe.OPTIONAL_HEADER.ImageBase
        img = pe.get_memory_mapped_image()

        print(f"\n### {path.name}  ({path.stat().st_size/1048576:.1f} MB, {bits}-bit)")
        print(hdr)
        for sec in pe.sections:
            if not (sec.Characteristics & 0x20000000):  # MEM_EXECUTE
                continue
            r = probe_section(img, base, sec, bits, args.chunks, args.chunk_size)
            u = "  n/a" if r["uniq_ratio"] != r["uniq_ratio"] else f"{r['uniq_ratio']:.2f}"
            print(f"{r['name']:<12}{r['vsize']:>12,}{r['insns']:>9,}"
                  f"{r['decode_fail']*100:>5.0f}%{r['branch_pct']:>7.2f}"
                  f"{r['direct']:>6}{r['indirect']:>6}{r['tbl_jmp']:>5}"
                  f"{u:>6}{r['top5_share']:>7.1f}{r['mba_pct']:>7.1f}  {verdict(r)}")
        pe.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
