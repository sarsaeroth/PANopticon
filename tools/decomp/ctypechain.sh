#!/usr/bin/env bash
# Repair angr's decompiled C until it type-checks, in the order the errors demand.
#
# Measured on 64 vgk .grfn1 functions: 0/65 clean and 11,493 errors as emitted,
# 31/64 clean and 432 errors after. Each stage was added because the previous
# stage's REMAINING errors named it -- not because it seemed likely.
#
#   ctypechain.sh <out-root> <file.c>...
#
# Stages, and why each is a retype rather than a rewrite of meaning:
#   fold    opaque constants are constant (proved by evaluation, foldconst.py)
#   frame   the frame base is an integer address, not a char*
#   types   every register is a 64-bit integer; real accesses carry casts
#   goto    a computed goto has no C form; route it through a declared helper
#   gaps    `...` is a value angr never determined; make that explicit
#
# READ THE TWO NUMBERS. `clean` counts type-correct translation units. `clean
# with no stub` counts recovered ones -- a function that compiles only because
# __undecompiled() stands in for a value is not recovered code. On this corpus
# the gap is 31 versus 2, because 60 of 64 functions contain a gap.
set -u
cd "$(dirname "$0")/../.."
PY=tools/decomp/.venv/bin/python
OUT=$1; shift
mkdir -p "$OUT"

# stage 1 needs the opaque-constant report, which is per corpus rather than per
# file; skip it when there is none rather than failing.
if [[ -f "$OUT/opaque.tsv" ]]; then
  $PY tools/decomp/foldapply.py "$OUT/opaque.tsv" --out "$OUT/1-folded"
  SRC=("$OUT"/1-folded/*.c)
else
  mkdir -p "$OUT/1-folded"; cp -f "$@" "$OUT/1-folded/"; SRC=("$OUT"/1-folded/*.c)
fi
$PY tools/decomp/framebase.py "${SRC[@]}"        --out "$OUT/2-frame"
$PY tools/decomp/inttype.py   "$OUT"/2-frame/*.c --out "$OUT/3-types"
$PY tools/decomp/cgoto.py     "$OUT"/3-types/*.c --out "$OUT/4-goto"
$PY tools/decomp/gapstub.py   "$OUT"/4-goto/*.c  --out "$OUT/5-final"

ok=0; n=0; nostub=0; errs=0
for f in "$OUT"/5-final/*.c; do
  n=$((n+1))
  out=$(gcc -fsyntax-only -w -fpermissive -include tools/decomp/vgprelude.h "$f" 2>&1)
  if [[ -z "$out" ]]; then
    ok=$((ok+1)); grep -q "__undecompiled" "$f" || nostub=$((nostub+1))
  else errs=$((errs+$(grep -c "error:" <<<"$out"))); fi
done
echo
echo "  type-correct        : $ok / $n"
echo "  recovered (no stub) : $nostub / $n"
echo "  residual errors     : $errs"
