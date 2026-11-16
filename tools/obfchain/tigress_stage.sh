#!/usr/bin/env bash
# Source-level obfuscation stage: tigress_stage.sh <recipe> <in.c> <out.c>
#
# Tigress exits 0 even when it fails, so success is decided by grepping its
# output for an ERR marker and by the result actually existing.
set -u
# Tigress lives under tools/tigress, next to this script's directory
HERE="$(cd "$(dirname "$0")" && pwd)"
export TIGRESS_HOME="$HERE/../tigress/tigress/3.3.3"
export PATH="$TIGRESS_HOME:$PATH"
ENV=x86_64:Linux:Gcc:4.6
F=t_arith,t_mul,t_shift,t_pred,t_nested,t_loop,t_bitops,t_width,t_const
INIT="--Transform=InitEntropy --Functions=main --Transform=InitOpaque --Functions=main --InitOpaqueStructs=list,array"

case "$1" in
  encodearith)    A="--Transform=EncodeArithmetic --Functions=$F" ;;
  encodeliterals) A="$INIT --Transform=EncodeLiterals --Functions=$F" ;;
  opaque)         A="$INIT --Transform=AddOpaque --Functions=$F --AddOpaqueCount=3" ;;
  flatten)        A="--Transform=Flatten --Functions=$F" ;;
  virtualize)     A="--Transform=Virtualize --Functions=$F" ;;
  split)          A="--Transform=Split --Functions=$F" ;;
  antialias)      A="--Transform=AntiAliasAnalysis --Functions=$F" ;;
  antibranch)     A="--Transform=InitBranchFuns --InitBranchFunsCount=1 --Transform=AntiBranchAnalysis --Functions=$F" ;;
  flatten_arith)  A="--Transform=Flatten --Functions=$F --Transform=EncodeArithmetic --Functions=$F" ;;
  virt_arith)     A="--Transform=Virtualize --Functions=$F --Transform=EncodeArithmetic --Functions=$F" ;;
  opaque_arith)   A="$INIT --Transform=AddOpaque --Functions=$F --AddOpaqueCount=2 --Transform=EncodeArithmetic --Functions=$F" ;;
  arith_lit)      A="$INIT --Transform=EncodeArithmetic --Functions=$F --Transform=EncodeLiterals --Functions=$F" ;;
  *) echo "unknown recipe: $1" >&2; exit 2 ;;
esac

# run tigress; $A is deliberately unquoted so it splits into separate flags
rm -f "$3"
log=$(timeout 600 tigress --Environment=$ENV $A --out="$3" "$2" 2>&1)
if echo "$log" | grep -qiE '<<Tigress,ERR|ERR-'; then
    echo "$log" | grep -oE '<<Tigress,[A-Z-]+' | head -1
    exit 1
fi
if [ ! -s "$3" ]; then
    echo "no output produced"
    exit 1
fi
lines=$(wc -l < "$3")
echo "$lines lines of obfuscated C"
