---
date: 2026-08-23
status: plan
---

# Getting from binary to something VR can be done against

The target is complete decompilation, not because it is tidy but because
everything between the binary and source is a gate in front of vulnerability
research. Targeted decompilation is where to start; it is a sequencing choice,
not a smaller goal.

## What makes this hard, specifically

`targets/vanguard/docs/packer-identification.md` established that `vgk.sys` is MBA-obfuscated
native code rather than a bytecode VM. That is worse for decompilation, not
better: there is no interpreter to lift and no bytecode to recover, and a
decompiler will emit technically-correct unreadable output.

`targets/vanguard/docs/vgk-entry-path.md` measured the consequence. The status the driver
returns, `0xC0000365`, appears **zero times** in the 68 MB file — constants are
synthesized at runtime. So the decision site cannot be found by grep, and the
obfuscation is doing what it was built to do.

## Why angr rather than more hand-written pattern matching

`tools/pe_trace.py` resolves the two mechanical tricks the protection uses --
`eb ff` overlapping instructions, and computed jumps whose target is split
across two LEAs. It works, and it required teaching each pattern by hand. That
does not scale to 62 MB.

angr needs none of that, because it executes rather than pattern-matches.
Pointed at the same resolver, it arrives at the same place `pe_trace.py`
computes:

| | result |
|---|---|
| `pe_trace.py`, taught the patterns | `0x143dfdd41` → `0x143e5cecc` |
| angr, taught nothing | reaches `0x143e5cfdf`, having passed through it |

Two independent methods agreeing on obfuscated control flow is worth more than
either alone.

## `tools/decomp/mba.py`

Lifts a region to VEX, runs it symbolically over fresh symbols, and prints the
simplified expression each register holds. Where the obfuscation is arithmetic
over concrete inputs, the solver folds it; where a value genuinely depends on
input, the expression names which.

**It validates itself before being trusted.** `--verify` runs the entry stub,
whose behaviour was read statically first, and checks `rbx` against the
independently computed `0x143dea0c0`. Three separate instrument faults earlier
in this work produced confident wrong readings, each of which looked like
evidence about the target; a tool that cannot be checked against something
already known should not be believed.

## The loop this fits into

    WinDbg breakpoint  ->  Volatility carve  ->  Ghidra decompile  ->  snapshot rollback
                                    \
                                     angr: resolve flow, collapse MBA

Two pieces are not yet in place:

- **WinDbg** is not installed on the Windows host (no Windows Kits debuggers
  present). `mcp-windbg` already carries hardware data breakpoints (`ba`) and
  `hide_debugger`, which is a sharper instrument for "what is it checking" than
  block tracing.
- **Rollback** is available now and unused: `harness/qmp.py` supports
  `savevm`/`loadvm`. Every hypothesis currently costs a 45-minute TCG boot. A
  snapshot taken just before `vgk` loads turns that into seconds, and it is the
  single cheapest change available to this investigation.
