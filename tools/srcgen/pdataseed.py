#!/usr/bin/env python3
"""Seed angr's function list from .pdata before decompiling.

WHY THIS RECOVERS 93% OF THE EMPTY BODIES

angr recovered 399 vgtray functions as an empty body -- `int f(void) { }` for
tens of bytes of real machine code. Half of all under-recovery, and the cause is
one missing fact rather than a decompiler limitation:

    int sub_1402e08a0(void) { }        <- what angr produced

    mov  eax, 0x28 ; call 0x14030a070  <- 27 bytes of real work
    sub  rsp, rax  ; mov ecx, edx
    lea  edx, [rax - 0x25]
    add  rsp, 0x28 ; jmp 0x1402ebb60   <- tail call

angr has a pass for this, `Clinic._replace_tail_jumps_with_calls`, which turns a
tail jump into a call plus a return. It is gated on the target being a known
function:

    if not isinstance(target, Const) or not self.kb.functions.contains_addr(target.value):
        continue

`0x1402ebb60` is not in `kb.functions`, so the jump stays a `Jump`. Nothing then
anchors liveness -- the dead-assignment pass keeps only what reaches a `Return`
statement, and there is none -- so every statement is eliminated and the body
comes out empty.

CFGFast finds 8,103 of the 12,604 functions `.pdata` declares. Registering the
other 4,501 before decompiling makes the tail-call pass fire:

    int sub_1402e08a0(unsigned long a0, unsigned int a1)
    {
        sub_1402ebb60(a1, sub_14030a070() - 37);  /* do not return */
    }

which is the original, correctly: `lea edx, [rax-0x25]` is `- 37`.

Measured over 60 previously-empty functions: 56 recover a body (93%).

A SUBSTITUTE SEED THAT NEEDS NO .pdata

`.pdata` is readable only in `vgtray`; the other three encrypt it. But the
information angr is missing is just "this address is a function", and direct
`jmp`/`call rel32` targets inside the image supply the same thing without any
section the protector encrypts.

Validated the way anything here gets validated -- against the case where the
answer is known. On `vgtray`, over the same 60 previously-empty functions:

    seeded from .pdata          56 / 60   (93%)
    seeded from rel32 targets   57 / 60   (95%)

10,710 rel32 targets, 4,197 of them not already known to angr. The substitute is
as good as the ground truth, and it applies to `vgk`, `vgc` and `vgm`.

    from pdataseed import seed, seed_from_branches
    proj = angr.Project(pe); cfg = proj.analyses.CFGFast(...)
    seed(proj, pe)                     # where .pdata is readable
    seed_from_branches(proj, pe)       # everywhere else
"""
import os
import struct
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mktree import pdata_entries
from findpairs import code_sections


def seed(proj, pe_path):
    """Register every .pdata-declared entry angr has not already found."""
    entries = pdata_entries(pe_path)
    if not entries:
        return 0, 0
    known = 0
    added = 0
    for addr in sorted(entries):
        if proj.kb.functions.contains_addr(addr):
            known += 1
            continue
        try:
            proj.kb.functions.function(addr=addr, create=True)
            added += 1
        except Exception:
            pass
    return known, added


def seed_from_branches(proj, pe_path, span=None):
    """Register every direct jmp/call rel32 target that lands inside the image.

    Needs no section the protector encrypts, and measures as well as .pdata on
    the binary where both are available.
    """
    d = open(pe_path, 'rb').read()
    base, sections = code_sections(d)
    if span is None:
        # image extent: end of the furthest executable section, plus a page
        furthest = None
        for _, sva, ssz, _ in sections:
            sec_end = (sva - base) + ssz
            if furthest is None or sec_end > furthest:
                furthest = sec_end
        if furthest is None:
            raise ValueError('max() arg is an empty sequence')
        span = furthest + 0x1000
    targets = set()
    for _name, sva, ssz, sro in sections:
        blob = d[sro:sro + ssz]
        for i in range(len(blob) - 5):
            if blob[i] not in (0xE9, 0xE8):          # jmp rel32 / call rel32
                continue
            t = sva + i + 5 + struct.unpack('<i', blob[i + 1:i + 5])[0]
            if base <= t and t < base + span:
                targets.add(t)
    added = 0
    for addr in sorted(targets):
        if not proj.kb.functions.contains_addr(addr):
            try:
                proj.kb.functions.function(addr=addr, create=True)
                added += 1
            except Exception:
                pass
    return len(targets), added


if __name__ == '__main__':
    import logging
    for n in ('angr', 'cle', 'pyvex', 'claripy'):
        logging.getLogger(n).setLevel(logging.CRITICAL)
    import angr
    pe = sys.argv[1]
    proj = angr.Project(pe, auto_load_libs=False)
    proj.analyses.CFGFast(normalize=True, force_complete_scan=False)
    known, added = seed(proj, pe)
    print(f'  .pdata entries already known to angr : {known:,}')
    print(f'  registered from .pdata               : {added:,}')
    found, added2 = seed_from_branches(proj, pe)
    print(f'  direct rel32 branch targets          : {found:,}')
    print(f'  registered from branches             : {added2:,}')
