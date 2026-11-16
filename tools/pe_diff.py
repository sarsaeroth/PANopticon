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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("old", type=Path)
    ap.add_argument("new", type=Path)
    ap.add_argument("--imports-only", action="store_true")
    args = ap.parse_args()

    old = load(args.old)
    new = load(args.new)

    print(f"{old['name']}  {old['sha256'][:12]}…  →  {new['name']}  {new['sha256'][:12]}…")
    ds = new["size"] - old["size"]
    print(f"  size {old['size']:,} → {new['size']:,} ({ds/old['size']*100:+.1f}%)")

    # sections: added, removed, changed
    if not args.imports_only:
        old_secs = {}
        for sec in old["sections"]:
            old_secs[sec["name"]] = sec
        new_secs = {}
        for sec in new["sections"]:
            new_secs[sec["name"]] = sec
        lines = []
        for name in sorted(set(new_secs) - set(old_secs)):
            sec = new_secs[name]
            lines.append(f"  + {name:<12} {sec['flags']}  vsize={sec['vsize']:>12,}  H={sec['entropy']}")
        for name in sorted(set(old_secs) - set(new_secs)):
            sec = old_secs[name]
            lines.append(f"  - {name:<12} {sec['flags']}  vsize={sec['vsize']:>12,}  H={sec['entropy']}")
        for name in sorted(set(old_secs) & set(new_secs)):
            a = old_secs[name]
            b = new_secs[name]
            dv = b["vsize"] - a["vsize"]
            dh = round(b["entropy"] - a["entropy"], 3)
            if dv or abs(dh) >= 0.01 or a["flags"] != b["flags"]:
                if a["vsize"]:
                    pct = dv / a["vsize"] * 100
                else:
                    pct = 0.0
                note = []
                if dv:
                    note.append(f"vsize {a['vsize']:,} → {b['vsize']:,} ({pct:+.1f}%)")
                if abs(dh) >= 0.01:
                    note.append(f"H {a['entropy']} → {b['entropy']} ({dh:+.3f})")
                if a["flags"] != b["flags"]:
                    note.append(f"flags {a['flags']} → {b['flags']}")
                lines.append(f"  ~ {name:<12} " + "; ".join(note))
        print(f"\nsections ({len(old['sections'])} → {len(new['sections'])}):")
        if lines:
            print("\n".join(lines))
        else:
            print("  (no structural change)")

    # imports: added and removed symbols, grouped by DLL
    o = flat_imports(old)
    n = flat_imports(new)
    added = sorted(set(n) - set(o))
    removed = sorted(set(o) - set(n))
    print(f"\nimports ({len(o)} → {len(n)}):")
    if added:
        print(f"  +{len(added)} added")
        by_dll = {}
        for s in added:
            if n[s] not in by_dll:
                by_dll[n[s]] = []
            by_dll[n[s]].append(s)
        for dll in sorted(by_dll):
            print(f"    {dll}")
            for s in sorted(by_dll[dll]):
                print(f"      + {s}")
    if removed:
        print(f"  -{len(removed)} removed")
        by_dll = {}
        for s in removed:
            if o[s] not in by_dll:
                by_dll[o[s]] = []
            by_dll[o[s]].append(s)
        for dll in sorted(by_dll):
            print(f"    {dll}")
            for s in sorted(by_dll[dll]):
                print(f"      - {s}")
    if not added and not removed:
        print("  (identical import surface)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
