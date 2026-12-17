#!/usr/bin/env bash
# Set up the analysis tools the platform's workflow drives, and write
# .mcp.json for this machine.
#
#   scripts/setup-analysis-tools.sh
#
# The workflow: PANopticon presents the hardware a driver or process needs to
# decrypt itself into memory; Volatility dumps the memory, WinDbg pulls the
# keys, Ghidra analyses the result statically. The Volatility and WinDbg MCP
# servers are submodules under analysis/, pinned to the commits the platform is
# checked against. They are marked update = none, so a plain clone (even
# --recursive) leaves them out; this script checks them out. GhidraMCP is used
# from its own checkout (GHIDRA_MCP_DIR), which is developed and synced to
# Forgejo on its own.
#
# Environment (all optional):
#   GHIDRA_MCP_DIR      GhidraMCP checkout with its venv (uv sync --extra
#                       headless) and built extension jar (default ~/GhidraMCP)
#   GHIDRA_INSTALL_DIR  Ghidra installation (default ~/cerg/ghidra)
#   GHIDRA_PROJECT      Ghidra project the server opens headless, as DIR/NAME
#                       (default harness/state/ghidra/analysis); every program
#                       in it is available to the tools
#   VOLATILITY_SYMBOLS  Volatility symbol (ISF) cache
#                       (default harness/state/volatility-symbols)
#   WINDBG_MCP_URL      mcp-windbg's Streamable HTTP endpoint. WinDbg runs in
#                       the analysis guest image, not on this machine; the
#                       endpoint is forwarded to host loopback
#                       (default http://127.0.0.1:8765/mcp)
#
# Volatility runs here from a venv in harness/state/mcp-venvs, Ghidra from
# GhidraMCP's own venv. The Volatility and WinDbg servers need the 1.x MCP SDK:
# 2.x renamed FastMCP and McpError.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

GHIDRA_MCP_DIR="${GHIDRA_MCP_DIR:-$HOME/GhidraMCP}"
GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$HOME/cerg/ghidra}"
GHIDRA_PROJECT="${GHIDRA_PROJECT:-$ROOT/harness/state/ghidra/analysis}"
VOLATILITY_SYMBOLS="${VOLATILITY_SYMBOLS:-$ROOT/harness/state/volatility-symbols}"
WINDBG_MCP_URL="${WINDBG_MCP_URL:-http://127.0.0.1:8765/mcp}"
VENVS="$ROOT/harness/state/mcp-venvs"
VOL3="$ROOT/analysis/Volatility-MCP-Server/volatility3/volatility3-2.11.0"

# Submodules at their pinned commits (--checkout overrides update = none).
git submodule update --init --checkout \
  analysis/Volatility-MCP-Server analysis/mcp-windbg

# GhidraMCP: its own checkout, venv and extension jar.
if [[ ! -x "$GHIDRA_MCP_DIR/.venv/bin/ghidra-mcp" ]]; then
  echo "no $GHIDRA_MCP_DIR/.venv/bin/ghidra-mcp: run 'uv sync --extra headless' there" >&2
  exit 1
fi
if [[ ! -f "$GHIDRA_MCP_DIR/extension/build/libs/GhidraMCP.jar" ]]; then
  echo "no GhidraMCP.jar: run tools/build-jar.sh in $GHIDRA_MCP_DIR" >&2
  exit 1
fi
mkdir -p "$(dirname "$GHIDRA_PROJECT")"

# Volatility server, and volatility3's own requirements (minus the cloud and
# acquisition extras: leechcorepyc, gcsfs, s3fs).
if [[ ! -x "$VENVS/volatility/bin/python" ]]; then
  python3 -m venv "$VENVS/volatility"
fi
"$VENVS/volatility/bin/pip" install -q 'mcp<2' \
  -r "$VOL3/requirements-minimal.txt" \
  yara-python 'capstone>=3.0.5,<6' pycryptodome
mkdir -p "$VENVS" "$VOLATILITY_SYMBOLS"

# .mcp.json, with this checkout's absolute paths.
ROOT="$ROOT" VENVS="$VENVS" VOL3="$VOL3" GHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" \
GHIDRA_MCP_DIR="$GHIDRA_MCP_DIR" GHIDRA_PROJECT="$GHIDRA_PROJECT" \
VOLATILITY_SYMBOLS="$VOLATILITY_SYMBOLS" WINDBG_MCP_URL="$WINDBG_MCP_URL" \
python3 - <<'EOF'
import json
import os

root = os.environ['ROOT']
venvs = os.environ['VENVS']
project = os.environ['GHIDRA_PROJECT']
servers = {
    'windbg': {
        'type': 'http',
        'url': os.environ['WINDBG_MCP_URL'],
    },
    'volatility': {
        'command': venvs + '/volatility/bin/python',
        'args': [root + '/analysis/Volatility-MCP-Server/volatility_mcp_server.py'],
        'env': {
            'VOLATILITY_DIR': os.environ['VOL3'],
            'VOLATILITY_SYMBOLS': os.environ['VOLATILITY_SYMBOLS'],
        },
    },
    'ghidra': {
        'command': os.environ['GHIDRA_MCP_DIR'] + '/.venv/bin/ghidra-mcp',
        'args': ['--headless', '--project', os.path.dirname(project),
                 '--project-name', os.path.basename(project)],
        'env': {'GHIDRA_INSTALL_DIR': os.environ['GHIDRA_INSTALL_DIR']},
    },
}
with open(root + '/.mcp.json', 'w') as f:
    f.write(json.dumps({'mcpServers': servers}, indent=2) + '\n')
EOF
echo "wrote $ROOT/.mcp.json (restart the session or /mcp to reconnect)"
