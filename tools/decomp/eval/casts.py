"""
Translate C casts into MBA-expressible masks.

Deleting a cast is wrong: `(unsigned short)X` is a truncation to 16 bits, which
is semantically `X & 0xffff`. Stripping it drops the mask and produces an
expression that looks plausible, simplifies cleanly, and is wrong -- which is
exactly what happened on 6 of 117 corpus cases before this existed.

Unsigned casts become masks. Signed casts are sign-extensions, which need a
right shift that GAMBA's grammar cannot express, so they are refused rather than
approximated.
"""
import re

WIDTH = {'char': 8, 'short': 16, 'int': 32, 'long': 64, 'long long': 64}
CAST_RE = re.compile(
    r'\(\s*(unsigned\s+)?(long\s+long|char|short|int|long)\s*\)\s*')


class UnsupportedCast(Exception):
    pass


def _operand(s, i):
    """Return (operand_text, end_index) for the operand starting at s[i]."""
    # A cast can be applied to a unary expression: (unsigned int)~(v1).
    # Consume any leading unary operators and re-attach them to the operand.
    prefix = ''
    while i < len(s) and s[i] in '~-+!':
        prefix += s[i]
        i += 1
        while i < len(s) and s[i] == ' ':
            i += 1
    if prefix:
        inner, end = _operand(s, i)
        return f'({prefix}{inner})', end
    if i < len(s) and s[i] == '(':
        depth = 0
        for j in range(i, len(s)):
            if s[j] == '(':
                depth += 1
            elif s[j] == ')':
                depth -= 1
                if depth == 0:
                    return s[i:j + 1], j + 1
        raise UnsupportedCast('unbalanced parentheses after cast')
    m = re.match(r'[A-Za-z_]\w*|\d+', s[i:])
    if not m:
        raise UnsupportedCast(f'cannot parse cast operand near {s[i:i+20]!r}')
    return m.group(0), i + m.end()


def rewrite(expr):
    """Replace casts with masks, innermost-first. Raises on signed casts."""
    for _ in range(64):
        m = CAST_RE.search(expr)
        if not m:
            return expr
        signed = m.group(1) is None
        ty = m.group(2)
        width = WIDTH[' '.join(ty.split())]
        operand, end = _operand(expr, m.end())
        if width == 64:
            if operand.startswith('('):
                repl = operand
            else:
                repl = f'({operand})'
        elif signed:
            raise UnsupportedCast(
                f'signed cast to {ty} is a sign-extension; needs >>')
        else:
            mask = (1 << width) - 1
            if operand.startswith('('):
                inner = operand
            else:
                inner = f'({operand})'
            repl = f'({inner} & {mask})'
        expr = expr[:m.start()] + repl + expr[end:]
    raise UnsupportedCast('too many casts')
