#!/usr/bin/env python3
"""
Declare every local an integer, because on x86-64 every register is one.

After the frame-base retype (framebase.py) the remaining compile errors are all
one shape: angr declared a local as a pointer, an array, or a struct, and the
obfuscated code then complements or multiplies it.

    char *v79;
    v83 = v79 * 0xfffffffffffffe50;      error: invalid operands to binary *

Pointer-ness here is angr's inference, not the program's. The instruction stream
holds 64-bit registers, and every genuine memory access in this code already
carries an explicit cast, so nothing depends on the declared type for width.

Four cases, each found by reading errors rather than predicting them:

  1. pointer locals          `char *v79;`      -> `unsigned long long v79;`
  2. 8-byte array locals     `char v28[8];`    -> `unsigned long long v28;`
     angr annotates these itself: `// [bp-0x190], Other Possible Types:
     unsigned long long`. Only size-8 arrays are touched; a larger one is a real
     buffer and indexing it is meaningful.
  3. locals not named vN     `char *idx;` `char *index;` `p`, `x`, `e`, `k`
     An earlier version matched only `v\\d+` and left 369 errors standing on
     variables angr had named something else.
  4. uncast dereferences     `*(cond ? a : b)` -> `*(unsigned long long *)(...)`
     Matching only `*(identifier)` missed every dereference of a compound
     expression. Detected by scanning balanced parens and testing whether the
     contents BEGIN with a cast -- `*((char *)&v283)` does and is left alone,
     `*((*((char *)&v283) & 1 ? x : y))` does not and is wrapped.

WHAT THIS DELIBERATELY DOES NOT DO. C scales pointer arithmetic by element size,
so retyping a pointer to an integer silently turns `p + 1` from +8 into +1. That
hazard is confined to the sites that still use `[` indexing, and those are LEFT
ALONE so they become subscript-on-an-integer errors and the file fails to
compile. A file that comes out clean is one with no scaling-sensitive site in
it -- the opposite of quietly rewriting them into something that looks right.
"""
import argparse
import os
import re
import sys

# `struct <tag>` needs the keyword AND the tag; without the first alternative
# here, `struct struct_0 *v84;` matched only from `struct_0` onward, the leading
# `struct ` stayed, and 20 declarations kept their pointer type.
TYPEWORDS = (r'(?:unsigned |signed |const )*'
             r'(?:struct\s+\w+|enum\s+\w+|'
             r'long long|long|short|char|int|void|__int\d+|_Bool|uint\d+_t|'
             r'struct_\d+|HANDLE|Goto|UIntPtr|Char|[A-Za-z_]\w*)')
# angr casts to the array type it invented for a qword slot: `(char[8])(expr)`.
# Once that slot is an `unsigned long long` the cast has to follow it.
ARR8_CAST = re.compile(r'\(\s*(?:unsigned |signed )?char\s*\[\s*8\s*\]\s*\)')
NAME = r'([A-Za-z_]\w*)'
# a pointer-typed local of any name
PTR_DECL = re.compile(r'^(\s+)' + TYPEWORDS + r'\s*\*+\s*' + NAME + r'\s*;', re.M)
# an 8-byte array local: one qword, which angr itself offers as `unsigned long long`
ARR8_DECL = re.compile(r'^(\s+)(?:unsigned |signed |const )*char\s+' + NAME +
                       r'\s*\[\s*8\s*\]\s*;', re.M)
CAST_AT_START = re.compile(r'\s*\(\s*' + TYPEWORDS + r'\s*\*+\s*\)')


def wrap_derefs(txt):
    """Cast every dereference whose operand is not already cast."""
    out = []
    i = 0
    n = 0
    while True:
        j = txt.find('*(', i)
        if j < 0:
            out.append(txt[i:])
            break
        # `*` must be unary: the previous non-space char cannot end an operand
        k = j - 1
        while k >= 0 and txt[k] in ' \t\n':
            k -= 1
        if k >= 0 and (txt[k].isalnum() or txt[k] in '_)]'):
            out.append(txt[i:j + 2])
            i = j + 2
            continue
        depth = 1
        e = j + 2
        while e < len(txt) and depth:
            if txt[e] == '(':
                depth += 1
            elif txt[e] == ')':
                depth -= 1
            e += 1
        inner = txt[j + 2:e - 1]
        out.append(txt[i:j])
        if CAST_AT_START.match(inner):
            out.append(txt[j:e])
        else:
            out.append('*(unsigned long long *)(' + inner + ')')
            n += 1
        i = e
    return ''.join(out), n


def apply(txt):
    txt, n1 = PTR_DECL.subn(r'\1unsigned long long \2;', txt)
    txt, n2 = ARR8_DECL.subn(r'\1unsigned long long \2;', txt)
    txt, n2b = ARR8_CAST.subn('(unsigned long long)', txt)
    txt, n3 = wrap_derefs(txt)
    return txt, n1, n2 + n2b, n3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src', nargs='+')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    f = p = r = d = 0
    for path in a.src:
        try:
            txt = open(path).read()
        except OSError:
            continue
        t, n1, n2, n3 = apply(txt)
        open(os.path.join(a.out, os.path.basename(path)), 'w').write(t)
        f += 1
        p += n1
        r += n2
        d += n3
    print(f'{f} files: {p:,} pointer decls, {r:,} qword arrays, '
          f'{d:,} dereferences cast')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
