"""
Abstract subexpressions a simplifier cannot parse into fresh variables.

GAMBA's grammar is + - * & | ^ ~ << and nothing else; a right shift makes it
refuse the whole expression, which cost us 15.4% of the corpus. But `a0 >> 7` is
just a *value* as far as the surrounding algebra is concerned. Replacing it with
a fresh variable leaves pure linear MBA, which GAMBA simplifies happily, and the
atom is substituted back afterwards.

This is sound in one direction: the simplifier cannot exploit the atom's
internals, so a result is correct but possibly not maximally simplified. It also
generalises -- any unsupported operator becomes an atom, so this does not need
revisiting when the next one turns up.
"""
import re

# Precedence: tokens that bind TIGHTER than >> and so belong to its operands.
TIGHTER = set('+-*/%~')
TOKEN = re.compile(r'\s*(>>|<<|[A-Za-z_]\w*|0x[0-9a-fA-F]+|\d+|[()~&|^+\-*/%!]|\S)')


def _tokenize(s):
    out, i = [], 0
    while i < len(s):
        m = TOKEN.match(s, i)
        if not m:
            break
        out.append((m.group(1), m.start(1), m.end(1)))
        i = m.end()
    return out


def _span(toks, k):
    """Token index range of the `A >> B` expression whose operator is toks[k]."""
    lo = k - 1
    depth = 0
    while lo >= 0:
        t = toks[lo][0]
        if t == ')':
            depth += 1
        elif t == '(':
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (t in ('&', '|', '^', '>>', '<<') or t == ','):
            break
        lo -= 1
    lo += 1
    hi = k + 1
    depth = 0
    while hi < len(toks):
        t = toks[hi][0]
        if t == '(':
            depth += 1
        elif t == ')':
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (t in ('&', '|', '^', '>>', '<<') or t == ','):
            break
        hi += 1
    return lo, hi - 1


def abstract(expr, unsupported=('>>',)):
    """Return (rewritten_expr, {atom_name: original_text})."""
    mapping, n = {}, 0

    # `&v0` is the ADDRESS of a stack local -- an opaque runtime value, not an
    # operator and not an unresolved temporary. It appears throughout real
    # decompiled code (vgk's prologue computes __security_cookie ^ rsp, which
    # renders as `47936899621426 ^ &v0`). Abstracting it lets the surrounding
    # arithmetic simplify normally.
    def _addr_atom(m):
        nonlocal n
        text = m.group(0)
        name = next((k for k, v in mapping.items() if v == text), None)
        if name is None:
            name = f'p{n}'
            n += 1
            mapping[name] = text
        return name

    expr = re.sub(r'&\s*[A-Za-z_]\w*', _addr_atom, expr)
    changed = True
    while changed:
        changed = False
        toks = _tokenize(expr)
        for k, (t, _, _) in enumerate(toks):
            if t not in unsupported:
                continue
            lo, hi = _span(toks, k)
            text = expr[toks[lo][1]:toks[hi][2]]
            name = next((k2 for k2, v in mapping.items() if v == text), None)
            if name is None:
                name = f's{n}'
                n += 1
                mapping[name] = text
            expr = expr[:toks[lo][1]] + name + expr[toks[hi][2]:]
            changed = True
            break
    return expr, mapping


def concretize(expr, mapping):
    """Substitute atoms back, parenthesised so precedence is preserved."""
    for name, text in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
        expr = re.sub(rf'\b{name}\b', f'({text})', expr)
    return expr
