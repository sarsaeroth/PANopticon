#!/usr/bin/env python3
"""
Derive the addresses taint_seed.py needs, straight from each binary.

Hand-maintaining a SYMS table stopped scaling once there was a variant per
implicit-flow primitive, and hardcoded addresses are how the earlier runs ended
up pointing at an ad-hoc build. Everything here comes from nm/objdump on the
binary that will actually be executed.

  main      : where taint is enabled and `seed` is labelled. NOT compute --
              compute loads seed in its first basic block, and enabling taint
              inside a block that is already executing leaves that block
              uninstrumented, so the loads happen untracked and even the
              control comes back untainted.
  compute   : entry, used to bound the block count
  post_call : the block main's `call compute` returns into; RAX is the result
  seed      : the labelled input array

Usage: symmap.py <binary>...   -> writes tools/taintlab/symmap.json
"""
import json
import re
import subprocess
import sys
import os

def nm_sym(binary, name):
    out = subprocess.run(["nm", binary], capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 3 and p[2] == name:
            return int(p[0], 16)
    return None


def nm_size(binary, name):
    out = subprocess.run(["nm", "-S", binary], capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 4 and p[3] == name:
            return int(p[1], 16)
    return None

out = {}
for b in sys.argv[1:]:
    name = os.path.basename(b)
    c = nm_sym(b, "compute")
    s = nm_sym(b, "seed")
    m = nm_sym(b, "main")
    if c is None or s is None or m is None:
        print(f"{name}: SKIP (compute={c} seed={s} main={m})")
        continue

    # post_call: address of the instruction following `call compute` inside main
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", b],
                         capture_output=True, text=True).stdout
    pc = None
    in_main = False
    prev_was_call = False
    for line in dis.splitlines():
        if re.match(r'^[0-9a-f]+ <main>:', line):
            in_main = True
            continue
        if in_main and re.match(r'^[0-9a-f]+ <', line):
            break
        mm = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
        if not mm or not in_main:
            continue
        addr = int(mm.group(1), 16)
        insn = mm.group(2)
        if prev_was_call:
            pc = addr
            break
        # match the call by target address, not by symbol text
        call = re.match(r'call\s+([0-9a-f]+)', insn)
        if call and int(call.group(1), 16) == c:
            prev_was_call = True
    if pc is None:
        print(f"{name}: SKIP (no call site found)")
        continue

    # Block counting must span every function that does the work. In the
    # launder.c targets the channel lives in launder(), called from compute(),
    # so a range covering compute alone would miss all of it.
    compute_size = nm_size(b, "compute")
    if not compute_size:
        compute_size = 0
    lo = c
    hi = c + compute_size
    la = nm_sym(b, "launder")
    if la is not None:
        launder_size = nm_size(b, "launder")
        if not launder_size:
            launder_size = 0
        lo = min(lo, la)
        hi = max(hi, la + launder_size)
    out[name] = {"main": m, "compute": c, "compute_size": compute_size,
                 "count_lo": lo, "count_hi": hi,
                 "seed": s, "seed_len": 12, "post_call": pc}
    print(f"{name}: main={m:#x} compute={c:#x} (+{out[name]['compute_size']:#x}) "
          f"seed={s:#x} post_call={pc:#x}")

dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "symmap.json")
json.dump(out, open(dest, "w"), indent=2, sort_keys=True)
print(f"-> {dest} ({len(out)} targets)")
