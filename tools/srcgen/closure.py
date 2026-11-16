#!/usr/bin/env python3
"""Which rebuilt functions are made entirely of recovered code?

diffcheck can only make a claim about a function whose behaviour comes from the
binary rather than from something we invented. The first cut was "no undefined
symbols at all", which is far too strict: a function that calls another rebuilt
function is still entirely real code. It is only compromised if its execution
can reach something fake.

Three kinds of symbol are fake:

  * stubs       generated to close the link; they return 0 and compute nothing
  * outside     globals the decompiler addressed outside the image, defined empty
  * absent      functions referenced but never successfully compiled

So taint propagates along the call graph: a function is trustworthy iff nothing
in its transitive callee closure touches any of those. `__vg_image` is not
taint -- it holds the program's real bytes, mapped byte-for-byte from the PE.

    closure.py <tree> [-o trusted.txt]
"""
import argparse
import collections
import os
import re
import subprocess
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recovery import under_recovered as _under_recovered


def symbols(objs):
    """(defined, undefined) per object path."""
    # -A prefixes every line with its file. Without it nm omits the header when
    # given a single object, which silently returns nothing for that file.
    out = {}
    for o in objs:
        out[o] = (set(), set())
    for i in range(0, len(objs), 300):
        r = subprocess.run(['nm', '-A', '--no-sort'] + objs[i:i + 300],
                           capture_output=True, text=True)
        for line in r.stdout.splitlines():
            path, _, rest = line.partition(':')
            if path not in out:
                continue
            f = rest.split()
            if len(f) == 2 and f[0] == 'U':
                out[path][1].add(f[1])
            elif len(f) == 3 and f[1] in 'TtDdBbRrWwVvGg':
                out[path][0].add(f[2])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree')
    ap.add_argument('-o', '--out')
    a = ap.parse_args()
    O = os.path.join(a.tree, 'obj')
    fn_objs = []
    for f in os.listdir(O):
        if f.startswith('sub_'):
            fn_objs.append(os.path.join(O, f))
    fn_objs.sort()
    info = symbols(fn_objs)

    # Source-level taint, checked before anything else.
    #
    # Synthesised CFG targets call __vg_cfg_incomplete(), and the intent was for
    # the linker to notice. It does not always: one such goto sat behind
    # `((v4 ^ 164) & 156) < 0`, which is provably false, so gcc folded the branch
    # and deleted the marker with it -- and the function came back "trustworthy"
    # while its source still referenced a block we never recovered.
    #
    # Trust is a property of the recovered source, not of what a particular
    # compiler managed to eliminate. Read the source.
    # A function angr recovered NOTHING for is not recovered code.
    #
    # This one is embarrassing in a specific way: the taint test asks what a
    # function depends on, and an empty body depends on nothing, so it scores as
    # maximally trustworthy. 22% of vgtray's trusted set had an empty body --
    # sub_1402e08a0 came back as `int sub_1402e08a0(unsigned long, unsigned long)
    # { }` for 27 bytes of machine code that probe the stack and tail-jump
    # elsewhere. Such a function also "agrees" with any original returning 0.
    #
    # The header comment carries the byte count angr was working from, so
    # under-recovery is measurable against it rather than guessed at.
    # Two header shapes in the corpus:
    #   vgtray/vgk:  @ 0x140001000  24 bytes, 3 blocks
    #   vgc/vgm:     .grfn1 @ 0x564cc9068  22 bytes
    # The pattern required the block count, so it never matched vgc or vgm and
    # the under-recovery filter was silently disabled on exactly the two
    # binaries carrying the largest substitution claim.
    under_recovered = _under_recovered

    tu = os.path.join(a.tree, 'tu')
    source_bad = set()
    n_empty = 0
    if os.path.isdir(tu):
        for f in os.listdir(tu):
            if f.endswith('.c'):
                with open(os.path.join(tu, f), errors='replace') as fh:
                    txt = fh.read()
                if under_recovered(txt):
                    source_bad.add(f[:-2])
                    n_empty += 1
                    # __vg_cfg_incomplete: a branch target the CFG never emitted
                    # __vg_concat:        an operation whose operand widths are unknown
                    if ('__vg_cfg_incomplete' in txt or '__vg_concat' in txt
                            or '__vg_unsupported_slot' in txt):
                        source_bad.add(f[:-2])

    # Addresses the binary does not call function starts are not functions.
    #
    # Only usable where .pdata is readable. In vgc, vgm and vgk the exception
    # directory is encrypted along with everything else (H = 7.98-8.00), so
    # parsing it yields noise -- 1,016 "entries" for vgk, matching 0% of its
    # corpus. Applying that would mark every function a fragment and report a
    # trusted set of zero, which is a measurement artefact, not a finding.
    #
    # So the filter applies only when it plausibly parsed: encrypting .pdata
    # destroys the binary's own record of where its functions begin, and the
    # honest response is to say the check is unavailable, not to fail everything.
    # A mid-function address is not a function. Two signals, and the reason the
    # test is a conjunction rather than either one alone:
    #
    #   .pdata absence   x64 REQUIRES an entry only for non-leaf functions, so a
    #                    leaf may legitimately be missing. Filtering on absence
    #                    alone removed 625 units from vgtray's trusted set of
    #                    which 99.7% made no calls and only 10.1% showed the
    #                    register signal below -- less than the 23.0% baseline
    #                    among CONFIRMED entries. They were leaf functions.
    #
    #   callee-saved     reading rbx/rbp/rsi/rdi/r12-r15 before writing it means
    #                    no caller set it. Alone this is weak: 23.0% of confirmed
    #                    .pdata entries trip it, because angr often fails to
    #                    model the prologue that saved the register.
    #
    # Either alone is wrong in a different direction. Requiring both keeps leaf
    # functions and still excludes the addresses that are demonstrably interior.
    SAVED = {'rbx','ebx','bx','bl','rbp','ebp','bp','bpl','rdi','edi','di','dil',
             'rsi','esi','si','sil','r12','r12d','r13','r13d','r14','r14d',
             'r15','r15d'}
    DECL_RE = re.compile(r'^[ \t]*([A-Za-z_][\w ]*?)[ \t]+(\**)[ \t]*(\w+);'
                         r'[ \t]*//[ \t]*(\w+)[ \t]*$', re.M)

    entries_path = os.path.join(a.tree, 'entries.txt')
    entries_used = False
    if os.path.exists(entries_path) and os.path.isdir(tu):
        entries = set()
        for l in open(entries_path):
            if l.strip():
                entries.add(l.strip().lstrip('0'))
        units = []
        for f in os.listdir(tu):
            if f.endswith('.c'):
                units.append(f)
        at_entry = set()
        for f in units:
            if f[4:-2].lstrip('0') in entries:
                at_entry.add(f)
        if units and len(at_entry) / len(units) >= 0.10:
            entries_used = True
            interior = set()
            for f in units:
                if f in at_entry:
                    continue
                with open(os.path.join(tu, f), errors='replace') as fh:
                    unit_src = fh.read()
                # reads a callee-saved register it never assigns or takes the
                # address of: not consistent with being a leaf function entry
                reads_saved = False
                for _typ, _st, var, reg in DECL_RE.findall(unit_src):
                    if reg in SAVED and f'&{var}' not in unit_src and not re.search(
                            r'(?<![=!<>])\b' + var + r'\s*=(?!=)', unit_src):
                        reads_saved = True
                        break
                if reads_saved:
                    interior.add(f[:-2])
            source_bad |= interior
            print(f'  interior   {len(interior):,} units are neither a .pdata entry nor '
                  f'consistent with being a leaf function')
        else:
            print(f'  .pdata     unusable ({len(at_entry)}/{len(units)} units at a '
                  f'declared entry) -- the exception directory is encrypted; '
                  f'interior addresses cannot be identified')

    fake = set()
    for special in ('__stubs.o', '__outside.o'):
        p = os.path.join(O, special)
        if os.path.exists(p):
            fake |= symbols([p])[p][0]

    defined = set()
    for d, _ in info.values():
        defined |= d

    # a call to a function that never compiled is a call to nothing
    edges = {}
    direct_bad = set(source_bad)
    for path, (d, u) in info.items():
        name = os.path.basename(path)[:-2]
        callees = set()
        for s in u:
            if s in fake:
                direct_bad.add(name)
            elif s in defined:
                callees.add(s)
            elif s.startswith('sub_'):
                direct_bad.add(name)          # referenced, never built
            elif s not in ('__vg_image', '__vg_base', '_GLOBAL_OFFSET_TABLE_'):
                direct_bad.add(name)          # libc or anything else external
        edges[name] = callees

    # propagate taint backwards along the call graph
    callers = collections.defaultdict(set)
    for n, cs in edges.items():
        for c in cs:
            callers[c].add(n)
    direct_bad &= set(edges)
    tainted = set(direct_bad)
    work = list(direct_bad)
    while work:
        n = work.pop()
        if n in callers:
            up_list = callers[n]
        else:
            up_list = ()
        for up in up_list:
            if up not in tainted:
                tainted.add(up)
                work.append(up)

    trusted = sorted(set(edges) - tainted)
    print(f'  compiled functions   {len(edges):,}')
    print(f'  under-recovered      {len(set(source_bad) & set(edges)):,} '
          f'have machine code but no recovered body')
    direct_bad &= set(edges)      # only functions that actually built can be counted
    print(f'  directly compromised {len(direct_bad):,} (call a stub, an empty global, '
          f'a function that never built, or contain synthesised control flow)')
    if entries_used:
        pdata_note = ''
    else:
        pdata_note = '   [.pdata check not applied]'
    print(f'    of which not a .pdata entry or synthesised CFG '
          f'{len(source_bad & set(edges)):,}'
          + pdata_note)
    print(f'  compromised via callees {len(tainted) - len(direct_bad):,}')
    print(f'  TRUSTWORTHY          {len(trusted):,}  '
          f'({100*len(trusted)/max(1,len(edges)):.1f}%) -- entirely recovered code')
    if a.out:
        open(a.out, 'w').write('\n'.join(trusted))
        print(f'  wrote {a.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
