#!/usr/bin/env bash
# Set up the analysis tools the platform's workflow drives, and write
# .mcp.json for this machine.
#
#   scripts/setup-analysis-tools.sh
#
# The workflow: PANopticon presents the hardware a driver or process needs to
# decrypt itself into memory; Volatility dumps the memory, WinDbg pulls the
# keys, Ghidra analyses the result statically. The MCP servers for the three
# are submodules under analysis/, pinned to the commits the platform is
# checked against. They are marked update = none, so a plain clone (even
# --recursive) leaves them out; this script checks them out.
#
# Environment (all optional):
#   GHIDRA_INSTALL_DIR  Ghidra installation, for the bridge's headless tools
#   VOLATILITY_SYMBOLS  Volatility symbol (ISF) cache
#                       (default harness/state/volatility-symbols)
#   WINDBG_MCP_URL      mcp-windbg's Streamable HTTP endpoint. WinDbg runs in
#                       the analysis guest image, not on this machine; the
#                       endpoint is forwarded to host loopback
#                       (default http://127.0.0.1:8765/mcp)
#
# Ghidra and Volatility run here, from venvs in harness/state/mcp-venvs.
# All three servers need the 1.x MCP SDK: 2.x renamed FastMCP and McpError.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-}"
VOLATILITY_SYMBOLS="${VOLATILITY_SYMBOLS:-$ROOT/harness/state/volatility-symbols}"
WINDBG_MCP_URL="${WINDBG_MCP_URL:-http://127.0.0.1:8765/mcp}"
VENVS="$ROOT/harness/state/mcp-venvs"
VOL3="$ROOT/analysis/Volatility-MCP-Server/volatility3/volatility3-2.11.0"

# Submodules at their pinned commits (--checkout overrides update = none).
git submodule update --init --checkout \
  analysis/GhidraMCP analysis/Volatility-MCP-Server analysis/mcp-windbg

# Ghidra bridge.
mkdir -p "$VENVS"
if [[ ! -x "$VENVS/ghidra/bin/python" ]]; then
  python3 -m venv "$VENVS/ghidra"
fi
"$VENVS/ghidra/bin/pip" install -q 'mcp<2' requests

# Volatility server, and volatility3's own requirements (minus the cloud and
# acquisition extras: leechcorepyc, gcsfs, s3fs).
if [[ ! -x "$VENVS/volatility/bin/python" ]]; then
  python3 -m venv "$VENVS/volatility"
fi
"$VENVS/volatility/bin/pip" install -q 'mcp<2' \
  -r "$VOL3/requirements-minimal.txt" \
  yara-python 'capstone>=3.0.5,<6' pycryptodome
mkdir -p "$VOLATILITY_SYMBOLS"

# .mcp.json, with this checkout's absolute paths.
ROOT="$ROOT" VENVS="$VENVS" VOL3="$VOL3" GHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" \
VOLATILITY_SYMBOLS="$VOLATILITY_SYMBOLS" WINDBG_MCP_URL="$WINDBG_MCP_URL" \
python3 - <<'EOF'
import json
import os

root = os.environ['ROOT']
venvs = os.environ['VENVS']
ghidra_args = [root + '/analysis/GhidraMCP/bridge_mcp_ghidra.py',
               '--ghidra-server', 'http://127.0.0.1:8080/']
if os.environ['GHIDRA_INSTALL_DIR']:
    ghidra_args.append('--ghidra-path')
    ghidra_args.append(os.environ['GHIDRA_INSTALL_DIR'])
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
        'command': venvs + '/ghidra/bin/python',
        'args': ghidra_args,
    },
}
with open(root + '/.mcp.json', 'w') as f:
    f.write(json.dumps({'mcpServers': servers}, indent=2) + '\n')
EOF
echo "wrote $ROOT/.mcp.json (restart the session or /mcp to reconnect)"
