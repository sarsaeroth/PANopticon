---
tags: [binary, vanguard, userland, loader, stage0]
binary_name: "vgrl.dll"
architecture: "x64"
format: "PE32+ DLL"
sha256: "2f8e2f035659d830d5a5f144138ae9402aeacc266737a28955adced74bd2d07d"
date_observed: "2026-05-05"
stage: 0
---

# vgrl.dll

Vanguard runtime loader / runtime library. **The most architecturally unusual of
the userland binaries** — at 3 MB it should be analytically cheap, but its
section layout is bizarre and worth understanding before sinking time into
[[vgk.sys]].

## Header-level overview

| Property | Value |
|----------|-------|
| Architecture | x86-64 |
| Format | PE32+ DLL (console subsystem) |
| File size | 3,224,528 bytes (3.1 MB) |
| Sections | 9 |
| ImageBase | `0x0000000180000000` (standard x64 DLL) |
| SHA-256 | `2f8e2f035659d830d5a5f144138ae9402aeacc266737a28955adced74bd2d07d` |

## Section layout — the weird part

| # | Name | RSize | VSize | Notes |
|--:|------|------:|------:|-------|
| 0 | `.text` | **0** | _alloc only_ | Standard code section **EMPTY in file** — placeholder |
| 1 | `.rdata` | **0** | _alloc only_ | Standard read-only data **EMPTY in file** |
| 2 | `.data` | **0** | _alloc only_ | Standard mutable data **EMPTY in file** |
| 3 | `.pdata` | **0** | _alloc only_ | x64 unwind info **EMPTY in file** |
| 4 | `.fptable` | **0** | _alloc only_ | Function-pointer table **EMPTY in file** |
| 5 | `.stub0` | **0** | _alloc only_ | VMP stub **EMPTY in file** |
| 6 | **`.stub1`** | **3.0 MB** | 3.0 MB | **Everything that exists in this file is here** |
| 7 | `.reloc` | 232 B | 232 B | Relocations |
| 8 | `.rsrc` | 1.4 KB | 1.4 KB | Resources |

**The unique pattern:** all the standard sections (`.text`, `.rdata`, `.data`,
`.pdata`, `.fptable`, `.stub0`) are declared with `ALLOC, LOAD` flags but have
`RSize = 0` — they take VMA space at load time but contain **nothing in the
file**. Sections 0–5 are placeholders that get populated *at load time* from
either:
- (a) `.stub1`'s content unpacking itself into them, or
- (b) the loader allocating zero-init memory that subsequent code fills

Combined with the section name `.stub1` (rather than e.g. `.vmp1`), this looks
like a **custom Vanguard loader** rather than stock VMProtect packing.

## Hypothesis

vgrl.dll is the **Vanguard runtime loader**: a small DLL that, when loaded
into a process, unpacks itself into the standard PE sections at runtime,
restores its own IAT, and then either:
1. Hands control to game-client code that loads it as a dependency, or
2. Acts as an in-process unpacker / anti-tamper layer for other Vanguard
   userland components

This pattern is interesting for two reasons:
1. **It's analytically much smaller** than the multi-tens-of-MB binaries — at
   3 MB, manual analysis of the loader is feasible.
2. **It may contain Vanguard-specific protection primitives** that get
   reused across the larger binaries. Understanding `.stub1`'s unpacker
   logic could shortcut understanding the larger binaries' loaders.

## Stage-1 plan (once import completes)

1. Find the DLL entry point (`DllMain`) — should be in `.stub1`
2. Trace what `DllMain` does on `DLL_PROCESS_ATTACH`:
   - Does it allocate memory for the standard sections?
   - Does it decrypt content out of `.stub1` and write into them?
   - Does it do its own VirtualProtect dance?
3. Look for unpacked-code entry points (post-unpacking jumps)
4. Compare `.stub1`'s unpacker logic against `.stub0` patterns in
   [[vgk.sys]] / [[vgc.exe]] — common unpacker?
5. Identify exports — what does vgrl.dll expose, and what loads it?

## Why prioritize this early

**vgrl.dll might be the cheapest learning surface for the project.** It's small
enough to read end-to-end, it's the loader layer (which Vanguard reuses across
binaries), and understanding it may give us the unpacking primitives for the
larger Vanguard-custom layers in `.riot*` sections of vgc.exe and vgk.sys.

Caveat: we don't know yet whether `.stub1` itself is VMProtected. If it is,
this becomes another devirt target. If it's just custom-packed-but-not-VMP,
it's tractable. **First Stage-1 task on vgrl.dll: is `.stub1` virtualized?**

## Open questions

- Does the same loader pattern appear in [[vgtray.exe]] / [[installer.exe]] /
  [[log-uploader.exe]]? (Their section counts are similar.)
- What entrypoint does the system load this from? — likely a Vanguard-spawned
  process injects it, or game-client SDK loads it
- Is `.stub1` itself VMP3-virtualized or "just" custom-packed?

## Related

- [[vgk.sys]] — same Vanguard layer probably appears as `.stub0`
- [[vgc.exe]] — userland orchestrator that may load this
- [[../internals/unpacking-vmprotected-driver]] — applicable if `.stub1` turns
  out to be a VMP loader
