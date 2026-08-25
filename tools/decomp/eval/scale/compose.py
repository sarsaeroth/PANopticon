"""
Compositional simplification: simplify temporaries bottom-up.

Textual inlining is exponential. If v2 mentions v1 twice and v3 mentions v2
twice, substituting produces 2^n growth -- 8 source operations became a
7,306-character expression, and GAMBA fell over on it.

Simplifying each temporary *before* substituting it keeps every call small and
the growth linear. This is sound because each temporary is a single assignment:
replacing it with an equivalent expression cannot change the program's meaning.
"""
import os, re, subprocess, sys

GAMBA = '/home/pgclark/PANopticon/vendor/gamba/src/simplify_general.py'
CONTROL = re.compile(r'\b(if|else|while|for|goto|switch|do)\b')


def gamba(expr, timeout=600):
    # Via stdin, not argv: expressions grow past ARG_MAX (~128 KB) and argv
    # fails with "Argument list too long". GAMBA reads stdin when given no
    # positional expression.
    try:
        r = subprocess.run([sys.executable, GAMBA, '-b', '64'],
                           input=expr + '\n',
                           capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.dirname(os.path.dirname(GAMBA)))
    except subprocess.TimeoutExpired:
        return None
    for line in r.stdout.splitlines():
        if 'simplified to' in line:
            got = line.split('simplified to', 1)[1].strip()
            return got or None
    return None


def statements(c_text):
    """(assignments, return_expr) from a straight-line decompiled body."""
    body = c_text[c_text.index('{') + 1:c_text.rindex('}')]
    body = re.sub(r'//[^\n]*', '', body)
    if CONTROL.search(body):
        raise RuntimeError('control flow')
    assigns, ret = [], None
    for stmt in body.split(';'):
        s = ' '.join(stmt.split())
        if not s:
            continue
        m = re.match(r'^return\s+(.*)$', s)
        if m:
            ret = m.group(1); continue
        m = re.match(r'^(?:[\w\s*]*?\b)?(v\d+)\s*=\s*(.*)$', s)
        if m:
            assigns.append((m.group(1), m.group(2)))
    if ret is None:
        raise RuntimeError('no return')
    return assigns, ret


def simplify_composed(c_text, prep, atoms_abstract, atoms_concretize):
    """Simplify bottom-up. Returns (final_expr, stats)."""
    assigns, ret = statements(c_text)
    known, stats = {}, {'calls': 0, 'max_in': 0, 'max_out': 0}

    def resolve(e):
        for name, val in sorted(known.items(), key=lambda kv: -len(kv[0])):
            e = re.sub(rf'\b{name}\b', f'({val})', e)
        return e

    for name, val in assigns:
        e = prep(resolve(val))
        ae, am = atoms_abstract(e)
        stats['max_in'] = max(stats['max_in'], len(ae))
        out = gamba(ae)
        stats['calls'] += 1
        if out is None:
            known[name] = e            # keep it unsimplified rather than fail
        else:
            known[name] = atoms_concretize(out, am)
        stats['max_out'] = max(stats['max_out'], len(known[name]))

    e = prep(resolve(ret))
    ae, am = atoms_abstract(e)
    stats['max_in'] = max(stats['max_in'], len(ae))
    out = gamba(ae)
    stats['calls'] += 1
    final = atoms_concretize(out, am) if out else e
    stats['max_out'] = max(stats['max_out'], len(final))
    return final, stats
