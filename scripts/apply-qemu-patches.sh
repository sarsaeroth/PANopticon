#!/usr/bin/env bash
# Rebuild the patched QEMU tree: the vendor/qemu submodule at its pinned upstream
# commit, then the platform series (patches/qemu), then each named target's series
# (targets/<name>/patches/qemu), committed onto a local branch with git am.
#
#   scripts/apply-qemu-patches.sh [target ...]      e.g.  scripts/apply-qemu-patches.sh vanguard
#
# QEMU_DIR overrides the tree to patch (default vendor/qemu); BRANCH overrides the
# branch name (default panopticon/applied). Moving the pinned hash means
# re-factoring the series against the new base; this script does not rebase.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
QEMU_DIR="${QEMU_DIR:-$ROOT/vendor/qemu}"
BRANCH="${BRANCH:-panopticon/applied}"

# pinned upstream commit, as recorded by the superproject's gitlink
PIN=$(git ls-files -s vendor/qemu | awk '$1 == "160000" {print $2}')
if [ -z "$PIN" ]; then
  echo "vendor/qemu is not registered as a submodule (no gitlink)" >&2
  exit 1
fi

# fetch the submodule if it is not there yet
if [ "$QEMU_DIR" = "$ROOT/vendor/qemu" ] && [ ! -e "$QEMU_DIR/.git" ]; then
  git submodule update --init vendor/qemu
fi

# refuse to run over uncommitted work in the tree being patched
if [ -n "$(git -C "$QEMU_DIR" status --porcelain --untracked-files=no)" ]; then
  echo "$QEMU_DIR has uncommitted changes to tracked files; commit or stash them first" >&2
  exit 1
fi

# collect the series: platform first, then each target in the order given
SERIES=()
for p in "$ROOT"/patches/qemu/*.patch; do
  SERIES+=("$p")
done
for t in "$@"; do
  if [ ! -d "$ROOT/targets/$t/patches/qemu" ]; then
    echo "no QEMU series for target '$t' (expected targets/$t/patches/qemu)" >&2
    exit 1
  fi
  for p in "$ROOT/targets/$t/patches/qemu"/*.patch; do
    SERIES+=("$p")
  done
done

# fresh branch at the pin, then apply in order; git am stops on the first conflict
git -C "$QEMU_DIR" checkout -q -B "$BRANCH" "$PIN"
git -C "$QEMU_DIR" -c user.name="${GIT_AUTHOR_NAME:-PANopticon}" -c user.email="${GIT_AUTHOR_EMAIL:-panopticon@localhost}" \
  am -q --committer-date-is-author-date "${SERIES[@]}"
echo "applied ${#SERIES[@]} patches onto $PIN as $BRANCH in $QEMU_DIR"
