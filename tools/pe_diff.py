#!/usr/bin/env python3
"""Diff two pe_triage.py JSON reports.

Answers "what changed in this binary's structure and capability surface between
two builds" without disassembling either. Imports are the interesting axis: for
a protected driver whose body is virtualized, the import table is the part that
still says what the code is allowed to do.

Usage:
    pe_diff.py OLD.json NEW.json [--imports-only]
"""

import argparse
import json
import sys
from pathlib import Path


def load(p: Path) -> dict:
    return json.loads(p.read_text())


def flat_imports(r: dict) -> dict:
    """{symbol: dll} across the whole import table."""
    out = {}
    for dll, syms in r["imports"].items():
        for s in syms:
            out[s] = dll
    return out


def diff_sections(old: dict, new: dict) -> list:
    lines = []
    o = {s["name"]: s for s in old["sections"]}
    n = {s["name"]: s for s in new["sections"]}

    for name in sorted(set(n) - set(o)):
        s = n[name]
        lines.append(f"  + {name:<12} {s['flags']}  vsize={s['vsize']:>12,}  H={s['entropy']}")
    for name in sorted(set(o) - set(n)):
        s = o[name]
        lines.append(f"  - {name:<12} {s['flags']}  vsize={s['vsize']:>12,}  H={s['entropy']}")

    for name in sorted(set(o) & set(n)):
        a, b = o[name], n[name]
        dv = b["vsize"] - a["vsize"]
        dh = round(b["entropy"] - a["entropy"], 3)
        if dv or abs(dh) >= 0.01 or a["flags"] != b["flags"]:
            pct = (dv / a["vsize"] * 100) if a["vsize"] else 0.0
            note = []
            if dv:
                note.append(f"vsize {a['vsize']:,} → {b['vsize']:,} ({pct:+.1f}%)")
            if abs(dh) >= 0.01:
                note.append(f"H {a['entropy']} → {b['entropy']} ({dh:+.3f})")
            if a["flags"] != b["flags"]:
                note.append(f"flags {a['flags']} → {b['flags']}")
            lines.append(f"  ~ {name:<12} " + "; ".join(note))
    return lines


def diff_imports(old: dict, new: dict) -> tuple:
    o, n = flat_imports(old), flat_imports(new)
    added = sorted(set(n) - set(o))
    removed = sorted(set(o) - set(n))
    return added, removed, o, n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("old", type=Path)
    ap.add_argument("new", type=Path)
    ap.add_argument("--imports-only", action="store_true")
    args = ap.parse_args()

    old, new = load(args.old), load(args.new)

    print(f"{old['name']}  {old['sha256'][:12]}…  →  {new['name']}  {new['sha256'][:12]}…")
    ds = new["size"] - old["size"]
    print(f"  size {old['size']:,} → {new['size']:,} ({ds/old['size']*100:+.1f}%)")

    if not args.imports_only:
        sec = diff_sections(old, new)
        print(f"\nsections ({len(old['sections'])} → {len(new['sections'])}):")
        print("\n".join(sec) if sec else "  (no structural change)")

    added, removed, o, n = diff_imports(old, new)
    print(f"\nimports ({len(o)} → {len(n)}):")
    if added:
        print(f"  +{len(added)} added")
        by_dll = {}
        for s in added:
            by_dll.setdefault(n[s], []).append(s)
        for dll in sorted(by_dll):
            print(f"    {dll}")
            for s in sorted(by_dll[dll]):
                print(f"      + {s}")
    if removed:
        print(f"  -{len(removed)} removed")
        by_dll = {}
        for s in removed:
            by_dll.setdefault(o[s], []).append(s)
        for dll in sorted(by_dll):
            print(f"    {dll}")
            for s in sorted(by_dll[dll]):
                print(f"      - {s}")
    if not added and not removed:
        print("  (identical import surface)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
