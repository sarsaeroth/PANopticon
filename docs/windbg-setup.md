# WinDbg on the host, driven through MCP

The debug leg of the loop: **WinDbg → Volatility → Ghidra → PANDA rollback**.

## What is installed

| Piece | Location | Version |
|---|---|---|
| WinDbg (cdb/kd/kdnet) | `%LOCALAPPDATA%\Microsoft\WindowsApps\` | 10.0.29617.1000 |
| Python (host) | `%LOCALAPPDATA%\Programs\Python\Python312` | 3.12.10 |
| `mcp-windbg` venv | `C:\tools\venv` | 1.0.0 |
| `mcp-windbg` source | `C:\tools\mcp-windbg` (staged from `~/mcp-windbg`) | 7 local patches applied |

`mcp-windbg` auto-discovers both debuggers: `DEFAULT_CDB_PATHS` and
`DEFAULT_KD_PATHS` already include the `WindowsApps\{cdb,kd}X64.exe` paths that
winget's WinDbg installs to, so no `--cdb-path`/`--kd-path` is needed.

**Pin `mcp==1.28.1`.** The package declares `mcp>=1.28.1`, so pip resolves to the
2.x SDK, which renamed `McpError` → `MCPError` and makes the server fail to
import. `uv.lock` pins 1.28.1; a plain `pip install` does not.

## Wiring

`.mcp.json` registers the server. The Windows `.exe` speaks stdio directly
through WSL interop, so no SSH hop is needed (unlike the `windbg-windows` entry
in `~/Agentic-RE/.mcp.json`, which targets a separate Windows VM):

```json
{ "mcpServers": { "windbg": {
    "command": "/mnt/c/tools/venv/Scripts/mcp-windbg.exe",
    "args": ["--symbols-path", "srv*C:\\symbols*https://msdl.microsoft.com/download/symbols",
             "--timeout", "180"] } } }
```

Verified: 29 tools, including `open_kd_session`/`run_kd_command` for kernel work,
typed `set_breakpoint` (incl. hardware `ba`), `execution_control`, and
`hide_debugger`.

> **Egress note.** `srv*...msdl.microsoft.com` fetches PDBs from Microsoft on
> demand, which discloses the module names and build GUIDs being debugged — from
> the *host*, not the lab guest. Microsoft has no Riot symbols, so those lookups
> just 404, but they are still an outbound request per module. Drop the `srv*`
> half to go local-cache-only; kernel output is largely unusable without
> `ntoskrnl.pdb`, so this is on by default.

## Getting guest state to the debugger

Two paths, only one of which works today.

### Physical-memory dump → Volatility (works now)

```
dump-guest-memory paging=false protocol=file:<out> detach=true
```

QEMU pauses the vCPUs, writes, then resumes. 4 GiB takes ~30 s. Volatility 3
reads the QEMU ELF natively via `Elf64Layer` — no conversion:

```
python3 vol.py -q -f <dump>.elf windows.info
```

### WinDbg-native `win-dmp` (not yet)

`dump-guest-memory format=win-dmp` emits a real Windows crash dump that cdb/kd
open directly. Our QEMU offers it (`query-qmp-schema` lists `win-dmp`), and
`harness/t1-qemu.sh` now passes `-device vmcoreinfo`.

That is **necessary but not sufficient**: `create_win_dump` reads the dump header
out of the guest-published vmcoreinfo ELF note (`dump/win_dump.c:410`), which on
Windows is written by the virtio-win *fwcfg* driver. Until that driver is in the
guest, `win-dmp` fails and only `elf`/`kdump-raw-*` work. Tracked as `pan-8t6`.

### Live kd (the one that matters)

Post-hoc dumps cannot set breakpoints. Connecting host `kd.exe` to the guest over
KDNET (UDP, forwardable through QEMU user-net) or serial is what makes the loop
interactive. Tracked as `pan-hz5`.

## First result from this path

A dump of the guest taken after `vgk`'s `DriverEntry` returned `0xC0000365`
(`harness/state/runs/vgkwatch/vgk-postfail.elf`) yielded the full 16-section map
of the Aug-2026 `vgk.sys` — see `targets/vanguard/docs/vgk-entry-path.md`.
