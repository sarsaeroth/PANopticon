#!/usr/bin/env bash
# Generate obfuscated variants of targets.c across Tigress transforms.
#
# Tigress exits 0 even on failure, so success is decided by grepping its output
# for an ERR marker AND by the variant actually compiling. Recipes that need an
# Init* companion carry it here rather than failing mysteriously.
set -u
cd "$(dirname "$0")"
# Tigress lives under tools/tigress, three levels above this script
export TIGRESS_HOME="$(cd "$(dirname "$0")/../../../tigress/tigress/3.3.3" && pwd)"
export PATH="$TIGRESS_HOME:$PATH"
ENV=x86_64:Linux:Gcc:4.6
FUNCS=t_arith,t_mul,t_shift,t_pred,t_nested,t_loop,t_bitops,t_width,t_const

# name : tigress argument string (%F is replaced by the function list)
declare -A RECIPES=(
  [encodearith]="--Transform=EncodeArithmetic --Functions=%F"
  [encodeliterals]="--Transform=InitEntropy --Functions=main --Transform=InitOpaque --Functions=main --InitOpaqueStructs=list,array --Transform=EncodeLiterals --Functions=%F"
  [encodedata]="--Transform=EncodeData --Functions=t_arith,t_loop,t_width --LocalVariables=t_arith:a,b --LocalVariables=t_loop:acc --LocalVariables=t_width:lo --EncodeDataCodecs=poly1"
  [opaque]="--Transform=InitEntropy --Functions=main --Transform=InitOpaque --Functions=main --InitOpaqueStructs=list,array --Transform=AddOpaque --Functions=%F --AddOpaqueCount=3"
  [flatten]="--Transform=Flatten --Functions=%F"
  [virtualize]="--Transform=Virtualize --Functions=%F"
  [split]="--Transform=Split --Functions=%F"
  [antialias]="--Transform=AntiAliasAnalysis --Functions=%F"
  [antibranch]="--Transform=InitBranchFuns --InitBranchFunsCount=1 --Transform=AntiBranchAnalysis --Functions=%F"
  [arith_lit]="--Transform=InitEntropy --Functions=main --Transform=InitOpaque --Functions=main --InitOpaqueStructs=list,array --Transform=EncodeArithmetic --Functions=%F --Transform=EncodeLiterals --Functions=%F"
  [flatten_arith]="--Transform=Flatten --Functions=%F --Transform=EncodeArithmetic --Functions=%F"
  [virt_arith]="--Transform=Virtualize --Functions=%F --Transform=EncodeArithmetic --Functions=%F"
  [opaque_arith]="--Transform=InitEntropy --Functions=main --Transform=InitOpaque --Functions=main --InitOpaqueStructs=list,array --Transform=AddOpaque --Functions=%F --AddOpaqueCount=2 --Transform=EncodeArithmetic --Functions=%F"
)

printf '%-16s %-10s %-10s %s\n' RECIPE TIGRESS COMPILE NOTE
printf '%.0s-' {1..70}; echo
for name in "${!RECIPES[@]}"; do
  args="${RECIPES[$name]//%F/$FUNCS}"
  out="obf_${name}.c"
  rm -f "$out"
  log=$(timeout 600 tigress --Environment=$ENV $args --out="$out" targets.c 2>&1)
  if echo "$log" | grep -qiE '<<Tigress,ERR|ERR-'; then
      note=$(echo "$log" | grep -oE '<<Tigress,[A-Z-]+' | head -1)
      printf '%-16s %-10s %-10s %s\n' "$name" FAIL - "${note:-error}"
      continue
  fi
  [[ -s "$out" ]] || { printf '%-16s %-10s %-10s %s\n' "$name" FAIL - "empty output"; continue; }
  if cerr=$(gcc -O1 -fno-stack-protector -w -c "$out" -o "obf_${name}.o" 2>&1); then
      printf '%-16s %-10s %-10s %s\n' "$name" ok ok "$(stat -c%s "$out") bytes"
  else
      printf '%-16s %-10s %-10s %s\n' "$name" ok FAIL "$(echo "$cerr" | grep -oE 'error:.*' | head -1 | cut -c1-40)"
  fi
done
