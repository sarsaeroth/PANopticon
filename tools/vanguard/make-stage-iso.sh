#!/usr/bin/env bash
# Build the Vanguard staging ISO: the dated corpus plus stage-vanguard.ps1.
#
# An ISO rather than a shared folder because the guest has no guest-additions
# and no egress, and rather than writing into the qcow2 offline because
# libguestfs is not installed here and qemu-nbd needs root.
#
#   make-stage-iso.sh [corpus-dir] [out.iso]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${1:-$HERE/../../vanguard/binaries/2026-08-04}"
OUT="${2:-/tmp/vgstage.iso}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/vanguard"
cp "$SRC"/*.exe "$SRC"/*.sys "$SRC"/*.dll "$SRC"/*.ico "$WORK/vanguard/" 2>/dev/null || true
cp "$HERE/stage-vanguard.ps1" "$WORK/"
# The autorun scripts must ride along, or install-autorun.ps1 has nothing to
# copy. try-vgc.ps1 in particular is what starts the user-mode client -- the
# only path that makes vgc/vgm decrypt themselves, and its absence is why the
# first runtime capture found no unpacked user-mode code.
for f in install-autorun.ps1 precheck.ps1 diag-vgk.ps1 try-vgc.ps1 collect-logs.ps1; do
  cp "$HERE/$f" "$WORK/" 2>/dev/null || true
done
genisoimage -quiet -J -r -V VGSTAGE -o "$OUT" "$WORK"
echo "$OUT ($(du -h "$OUT" | cut -f1), $(ls "$WORK/vanguard" | wc -l) binaries)"
