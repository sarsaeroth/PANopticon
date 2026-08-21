#!/usr/bin/env bash
# Run a taintlab script inside the PANDA container.
#
# The repo is mounted at /work and the PANDA image cache at /root/.panda, so
# the multi-GB guest image is downloaded once and reused.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
exec docker run --rm -it \
  -v "$REPO:/work" \
  -v "$REPO/tools/panda-cache:/root/.panda" \
  -w /work/tools/taintlab \
  pandare/panda:latest \
  python3 "$@"
