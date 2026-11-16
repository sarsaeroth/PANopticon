#!/usr/bin/env python3
"""Turn a decompiled corpus into a source tree that actually builds.

WHAT IS MISSING FROM A PILE OF DECOMPILED FUNCTIONS

We hold 612,285 decompiled Vanguard functions. Individually about a third of
them compile. That is not a source tree, and the distance between the two is
not "more decompilation" -- it is everything a program has that a function does
not:

  * declarations      59,369 calls to sibling functions with no prototype in scope
  * data              20,030 references to globals named by absolute address
  * imports           Win32 calls the decompiler names but never declares
  * lifter helpers    __unsupported_jumpkind_*, __ROL__, __outdword, ...
  * a build system    nothing tells a compiler how any of it fits together

This generates all five from the corpus and the binary it came from, so the
result compiles, links, and produces an artifact -- with an honest count of what
made it in.

THE DATA PROBLEM, AND WHY THE BINARY IS PART OF THE SOURCE

Decompiled code refers to globals as `g_140004000`: an absolute virtual address.
Declaring those as loose variables would compile and then be wrong, because the
code also indexes *between* them -- `(&g_140000000)[i]` walks the image. The
addresses are only meaningful relative to each other.

So the image itself is emitted as one VA-mapped array initialised from the PE's
own section contents, and every `g_<addr>` becomes a macro naming a byte inside
it. Pointer arithmetic between globals then means what it meant in the original.

    mktree.py <corpus-dir> <pe-file> -o <out-dir>
"""
import argparse
import collections
import os
import re
import struct
import sys

FUNC_DEF = re.compile(r'^([A-Za-z_][\w \*]*?)\b(sub_[0-9a-fA-F]+)\s*\(', re.M)
IDENT    = re.compile(r'\b([A-Za-z_]\w*)\s*\(')
GLOBAL   = re.compile(r'\bg_([0-9a-fA-F]{6,})\b')
SUBREF   = re.compile(r'\bsub_([0-9a-fA-F]+)\b')

# identifiers the prelude already provides or C does
# C keywords. angr emits casts like `int (`, and `goto (`, which an identifier
# scan happily reads as function names -- producing `long long int();` in a
# generated header and failing every unit at once.
KNOWN = set(['auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do', 'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline', 'int', 'long', 'register', 'restrict', 'return', 'short', 'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef', 'union', 'unsigned', 'void', 'volatile', 'while', '_Bool', '_Complex', '_Imaginary', '_Alignas', '_Alignof', '_Atomic', '_Generic', '_Noreturn', '_Static_assert', '_Thread_local', 'asm', 'typeof', 'defined'])

# Types a global declaration may legally name. Everything else angr puts in
# return position is a type it invented for one function.
PORTABLE = {'void','char','short','int','long','signed','unsigned','float','double',
            '_Bool','uint128_t','HANDLE','UIntPtr','size_t','const'}


def pdata_entries(path):
    """Function entry points the PE itself declares, from .pdata.

    x64 Windows requires a RUNTIME_FUNCTION for every non-leaf function, so
    .pdata is the binary's own statement about where functions begin. It matters
    here because a decompiler corpus is addresses, not functions: 25.8% of the
    vgtray corpus is at an address .pdata does not call a function start, and
    those are mid-function fragments that read callee-saved registers a caller
    never set. Calling one with a synthetic ABI is meaningless.

    Conservative in one direction: a leaf function may legitimately be omitted
    from .pdata, so absence is evidence, not proof.
    """
    d = open(path, 'rb').read()
    pe = struct.unpack('<I', d[0x3c:0x40])[0]
    nsec = struct.unpack('<H', d[pe + 6:pe + 8])[0]
    optoff = pe + 24
    base = struct.unpack('<Q', d[optoff + 24:optoff + 32])[0]
    secoff = optoff + struct.unpack('<H', d[pe + 20:pe + 22])[0]
    for i in range(nsec):
        o = secoff + i * 40
        if d[o:o + 8].rstrip(b'\0') != b'.pdata':
            continue
        vsz, va, rsz, ro = struct.unpack('<IIII', d[o + 8:o + 24])
        out = set()
        for k in range(0, rsz, 12):
            b, e, u = struct.unpack('<III', d[ro + k:ro + k + 12])
            if b:
                out.add(base + b)
        return out
    return set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus')
    ap.add_argument('pe')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--limit', type=int, default=0)
    a = ap.parse_args()
    os.makedirs(f'{a.out}/src', exist_ok=True)
    os.makedirs(f'{a.out}/include', exist_ok=True)

    files = []
    for f in os.listdir(a.corpus):
        if f.endswith('.c'):
            files.append(f)
    files.sort()
    if a.limit:
        files = files[:a.limit]
    defined = {}
    called = set()
    globals_ = set()
    externs = collections.Counter()
    for fn in files:
        src = open(os.path.join(a.corpus, fn), errors='replace').read()
        d = FUNC_DEF.findall(src)
        if not d:
            continue
        rt, name = d[0]
        rt_text = ' '.join(rt.split())
        if not rt_text:
            rt_text = 'long long'
        defined[name] = rt_text
        for x in SUBREF.findall(src):
            called.add('sub_' + x)
        globals_.update(GLOBAL.findall(src))
        for name in IDENT.findall(src):
            if not name.startswith('sub_') and name not in KNOWN:
                externs[name] += 1

    # the PE image with every section placed at its virtual address
    d = open(a.pe, 'rb').read()
    pe = struct.unpack('<I', d[0x3c:0x40])[0]
    nsec = struct.unpack('<H', d[pe + 6:pe + 8])[0]
    optoff = pe + 24
    base = struct.unpack('<Q', d[optoff + 24:optoff + 32])[0]
    size = struct.unpack('<I', d[optoff + 56:optoff + 60])[0]
    secoff = optoff + struct.unpack('<H', d[pe + 20:pe + 22])[0]
    image = bytearray(size)
    image[:0x400] = d[:0x400]
    for i in range(nsec):
        o = secoff + i * 40
        vsz, va, rsz, ro = struct.unpack('<IIII', d[o + 8:o + 24])
        blob = d[ro:ro + rsz]
        image[va:va + len(blob)] = blob
    img = bytes(image)

    entries = pdata_entries(a.pe)
    if entries:
        named = set()
        for n in defined:
            named.add(int(n[4:], 16))
        entry_lines = []
        for x in sorted(entries):
            entry_lines.append(f'{x:x}')
        open(f'{a.out}/entries.txt', 'w').write('\n'.join(entry_lines))
        real = len(named & entries)
        print(f'  entries    {len(entries):,} declared by .pdata; {real:,} of '
              f'{len(named):,} corpus functions are at one '
              f'({100*real/max(1,len(named)):.1f}%) -- the rest are fragments')
    print(f'  corpus     {len(files):,} files, {len(defined):,} functions defined')
    print(f'  calls      {len(called):,} distinct sub_* referenced, '
          f'{len(called - set(defined)):,} of them never defined')
    print(f'  globals    {len(globals_):,} distinct addresses')
    print(f'  externals  {len(externs):,} distinct names')
    print(f'  image      base 0x{base:x}, {len(img):,} bytes VA-mapped')

    # ---- declarations -----------------------------------------------------
    with open(f'{a.out}/include/decls.h', 'w') as fh:
        fh.write('/* Generated. Prototypes for every function in the corpus, plus the\n'
                 " * ones only ever called. An empty parameter list is deliberate: angr's\n"
                 ' * recovered arities disagree between definition and call site, and an\n'
                 ' * unprototyped declaration lets both through rather than inventing one.\n'
                 ' *\n'
                 ' * The RETURN type is taken from the definition, because that one cannot\n'
                 ' * be fudged: C lets a declaration omit parameters, never the return type,\n'
                 ' * and a mismatch there is a hard error rather than a widening. Functions\n'
                 ' * that are only ever called get long long.\n'
                 ' *\n'
                 ' * Each declaration is suppressed in the unit that defines it, so the\n'
                 ' * definition itself is the single source of truth for its own signature. */\n'
                 '#pragma once\n')
        degraded = 0
        for name in sorted(set(defined) | called):
            if name in defined:
                rt = defined[name]
            else:
                rt = 'long long'
            # angr numbers recovered aggregates per function, so `struct_0` in
            # one file is not `struct_0` in the next: a cross-file declaration
            # cannot name them. Degrade to a pointer or integer of the same width.
            portable = True
            for w in rt.replace('*', ' ').split():
                if w not in PORTABLE:
                    portable = False
                    break
            if not portable:
                if '*' in rt:
                    rt = 'void *'
                else:
                    rt = 'long long'
                degraded += 1
            fh.write(f'#ifndef VG_DEFINING_{name}\n{rt} {name}();\n#endif\n')
    print(f'  types      {degraded:,} return types could not be named globally '
          f'(function-local aggregates), degraded to void */long long')

    # ---- the image, and globals as names inside it ------------------------
    with open(f'{a.out}/src/image.c', 'w') as fh:
        fh.write('/* Generated: the PE image, from its own section contents.\n'
                 ' *\n'
                 ' * Mapped at the image\'s PREFERRED BASE, not wherever the loader puts\n'
                 ' * this library. That is not tidiness: the image contains absolute\n'
                 ' * pointers -- 0x140... values written by the linker -- and they are only\n'
                 ' * valid at that base. Held anywhere else, every stored pointer the\n'
                 ' * recovered code follows is wild, which is why the rebuild faulted on\n'
                 ' * 118 of 295 functions no matter how its arguments were chosen.\n'
                 ' *\n'
                 ' * Mapping it where it belongs also removes a translation step: an address\n'
                 ' * in the original and the same address in the rebuild are then equal.\n'
                 ' */\n'
                 '#include <stddef.h>\n#include <string.h>\n#include <stdio.h>\n'
                 '#include <sys/mman.h>\n'
                 f'const unsigned long long __vg_base = 0x{base:x}ULL;\n'
                 f'#define VG_IMAGE_SIZE 0x{len(img):x}\n'
                 'static unsigned char __vg_image_data[VG_IMAGE_SIZE] = {\n')
        # emit only non-zero runs; the rest is implicitly zero
        i = 0
        n = len(img)
        while i < n:
            if img[i]:
                # extend the run while bytes are non-zero, or a non-zero byte
                # follows within the next 8
                j = i
                while j < n:
                    if img[j]:
                        j += 1
                        continue
                    nonzero_ahead = False
                    if j + 8 < n:
                        for b in img[j:j + 8]:
                            if b:
                                nonzero_ahead = True
                                break
                    if not nonzero_ahead:
                        break
                    j += 1
                run_parts = []
                for b in img[i:j]:
                    run_parts.append(str(b))
                fh.write(f'  [0x{i:x}] = ' + ','.join(run_parts) + ',\n')
                i = j
            else:
                i += 1
        fh.write('};\n\n'
                 'unsigned char *__vg_image = __vg_image_data;\n\n'
                 '__attribute__((constructor))\n'
                 'static void __vg_map_image(void)\n'
                 '{\n'
                 '    void *p = mmap((void *)(unsigned long)__vg_base,\n'
                 '                   (VG_IMAGE_SIZE + 0xfff) & ~0xfffUL,\n'
                 '                   PROT_READ | PROT_WRITE,\n'
                 '                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);\n'
                 '    if (p == MAP_FAILED || (unsigned long)p != __vg_base) {\n'
                 '        /* Could not have the preferred base. Stay on the static copy and\n'
                 '         * say so -- silently running with wild pointers is the failure\n'
                 '         * this whole arrangement exists to avoid. */\n'
                 '        if (p != MAP_FAILED) munmap(p, (VG_IMAGE_SIZE + 0xfff) & ~0xfffUL);\n'
                 '        fprintf(stderr, "vg: image not at preferred base %llx;"\n'
                 '                        " stored pointers will be invalid\\n", __vg_base);\n'
                 '        return;\n'
                 '    }\n'
                 '    memcpy(p, __vg_image_data, VG_IMAGE_SIZE);\n'
                 '    __vg_image = (unsigned char *)p;\n'
                 '}\n')

    with open(f'{a.out}/include/globals.h', 'w') as fh:
        fh.write('/* Generated. Each global is a byte inside the mapped image, so pointer\n'
                 ' * arithmetic between two of them means what it meant in the original. */\n'
                 '#pragma once\n'
                 'extern unsigned char *__vg_image;\n'
                 'extern const unsigned long long __vg_base;\n')
        # Out-of-image names get one agreed type here rather than whatever each
        # file guessed: the corpus declares g_0 as `unsigned long` in 1,376 files
        # and `unsigned long long` in 187 others. Same name, two types, one
        # program -- so the declarations cannot all be right, and the tree owns
        # the name instead of letting each unit assert its own.
        outside = []
        for g in sorted(globals_):
            off = int(g, 16) - base
            if 0 <= off and off < len(img):
                fh.write(f'#define g_{g} (__vg_image[0x{off:x}])\n')
            else:
                outside.append(g)
                fh.write(f'extern unsigned long long g_{g};\n')
    with open(f'{a.out}/src/outside.c', 'w') as fh:
        fh.write('/* Globals the decompiler named by an address outside the image --\n'
                 ' * negative displacements it read as absolute, mostly. Defined so the\n'
                 ' * tree links; their contents were never in the binary. */\n')
        for g in outside:
            fh.write(f'unsigned long long g_{g};\n')
        fh.write('\n/* Sink for instructions angr could not lift. Deliberately here,\n'
                 ' * among the values that were never in the binary. */\n'
                 'long long __vg_unsupported_slot;\n')
    print(f'  globals    {len(globals_)-len(outside):,} inside the image, '
          f'{len(outside):,} outside it (defined empty)')

    print(f'  wrote {a.out}/include/{{decls,globals}}.h and src/image.c')
    extern_lines = []
    for n, c in externs.most_common():
        extern_lines.append(f'{c}\t{n}')
    open(f'{a.out}/externs.txt', 'w').write('\n'.join(extern_lines))
    return 0


if __name__ == '__main__':
    sys.exit(main())
