# WinDbg in the guest, driven through MCP

The debug leg of the loop: **WinDbg → Volatility → Ghidra → PANDA rollback**.
## What is installed

In the guest image (to install, `pan-rcy`): WinDbg (cdb/kd) via winget, a Python
3.12 venv with `mcp-windbg` from `analysis/mcp-windbg` (pin `mcp==1.28.1`,
below). The earlier install on the WSL host's Windows side (`C:\tools\venv`)
is gone.


`mcp-windbg` auto-discovers both debuggers: `DEFAULT_CDB_PATHS` and
`DEFAULT_KD_PATHS` already include the `WindowsApps\{cdb,kd}X64.exe` paths that
winget's WinDbg installs to, so no `--cdb-path`/`--kd-path` is needed.

**Pin `mcp==1.28.1`.** The package declares `mcp>=1.28.1`, so pip resolves to the
2.x SDK, which renamed `McpError` → `MCPError` and makes the server fail to
import. `uv.lock` pins 1.28.1; a plain `pip install` does not.

## Wiring

WinDbg and `mcp-windbg` run **inside the PANopticon guest image**, not on the
Windows machine hosting WSL: the debugger sees the emulated machine directly.
The server runs in the guest over Streamable HTTP and `.mcp.json` reaches it on
the host's loopback, through a host-to-guest forward of the port:

```
# in the guest
mcp-windbg --transport streamable-http --host 0.0.0.0 --port 8765 --timeout 180
```

```json
{ "mcpServers": { "windbg": { "type": "http", "url": "http://127.0.0.1:8765/mcp" } } }
```

The HTTP transport has no authentication: the forward must stay bound to
127.0.0.1 on the host. The guest-side install (WinDbg, the server and its venv)
and the forward in `harness/t1-qemu.sh` are tracked in bd (see `pan-rcy`).

The other two servers run on the WSL host. All three are submodules under
`analysis/` (`GhidraMCP` branch `custom`, `Volatility-MCP-Server`,
`mcp-windbg` branch `custom`, all on the local Forgejo), left out of a
normal clone. `scripts/setup-analysis-tools.sh` checks them out, builds venvs
in `harness/state/mcp-venvs/{ghidra,volatility}` with `mcp<2` (the 2.x SDK
renamed `FastMCP`), and writes `.mcp.json`, which is per-machine and not
tracked. Set `GHIDRA_INSTALL_DIR` and `VOLATILITY_SYMBOLS` when running it.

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

### WinDbg-native crash dump, built on the host (`tools/windmp`)

`dump-guest-memory format=win-dmp` needs a dump header that the guest's
virtio-win *fwcfg* driver publishes through `-device vmcoreinfo`
(`dump/win_dump.c`). That driver would sit inside the target guest, a tell.
`tools/windmp/elf2windmp.py` builds the same file from the ELF dump on the host
instead. It is a Volatility 3 plugin:

```
vol.py -p tools/windmp -f <dump>.elf elf2windmp.ElfToWinDmp --output <dump>.dmp
```

It writes a `DUMP_HEADER64` full dump (DumpType 1, bugcheck
`LIVE_SYSTEM_DUMP` 0x161):

- **Header values:** DTB, PsLoadedModuleList, PsActiveProcessHead, the
  processor count, the build number and KUSER_SHARED_DATA all come from the
  kernel Volatility located. PfnDatabase comes via the KDBG.
- **KDBG:** Windows 10 keeps it encoded (KdpDataBlockEncoded, with KiWaitNever
  and KiWaitAlways), so the plugin decodes it in the output and clears the flag.
- **CPU context:** one CONTEXT per CPU, from the ELF's NT_PRSTATUS notes. CPU
  0's goes in the header; every CPU's also goes into its KPRCB ContextFrame, as
  QEMU's writer does.
- **Memory:** every page-aligned PT_LOAD becomes a run. The TPM CRB window
  (0xfed40080+0xf80) is skipped.

Run on a 4.2 GB dump it takes 8 s. Volatility opens the result through
`WindowsCrashDump64Layer` with the same process list as the ELF. Only three
pages differ from the ELF: the KDBG, the encoding flag, and the context frame.
Opening it in kd (`kd -z`, `!process 0 0`, `lm`) is the remaining check, in
the analysis guest (`pan-rcy`). Tracked as `pan-3km.2`.

### Live kd (the one that matters)

Post-hoc dumps cannot set breakpoints. Connecting host `kd.exe` to the guest over
KDNET (UDP, forwardable through QEMU user-net) or serial is what makes the loop
interactive. Tracked as `pan-hz5`.

## First result from this path

A dump of the guest taken after `vgk`'s `DriverEntry` returned `0xC0000365`
(`harness/state/runs/vgkwatch/vgk-postfail.elf`) yielded the full 16-section map
of the Aug-2026 `vgk.sys` — see `targets/vanguard/docs/vgk-entry-path.md`.
