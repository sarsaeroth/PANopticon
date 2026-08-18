---
tags: [binary, vanguard, kernel-driver, vmprotect, stage0]
binary_name: "vgk.sys"
architecture: "x64"
format: "PE32+ native (kernel driver)"
sha256: "2f0b8ead6d0daf9cf92696c5829ef53db4a07b002917766e9c10dd1ca4307f4b"
date_observed: "2026-05-05"
stage: 0
---

# vgk.sys

Riot Vanguard's kernel-mode anti-cheat driver. Boot driver (`start= boot`,
`type= kernel`), expects Secure Boot + HVCI on the host. **The substrate for the
devirt R&D project.**

## Header-level overview

| Property | Value |
|----------|-------|
| Architecture | x86-64 |
| Format | PE32+ native (`IMAGE_SUBSYSTEM_NATIVE`, kernel-mode) |
| File size | 53,793,336 bytes (51.3 MB) |
| Sections | 16 |
| ImageBase | `0x0000000140000000` (standard x64 kernel-mode) |
| SHA-256 | `2f0b8ead6d0daf9cf92696c5829ef53db4a07b002917766e9c10dd1ca4307f4b` |

## Section layout

| # | Name | VSize | Role (inferred) |
|--:|------|------:|------------------|
| 0 | `.text` | 627 KB | Unprotected dispatcher / DriverEntry stub / IRP table glue (Track A target) |
| 1 | _(unnamed)_ | 4 KB | Anti-disasm pad |
| 2 | `_ENTROPY` | 64 B | TPM/PCR / boot-integrity attestation hint (Vanguard-custom) |
| 3 | `.rdata` | 49 KB | Read-only data — strings, IAT, vtables (some likely encrypted at rest) |
| 4 | `.data` | 17 KB | Mutable globals |
| 5 | `.pdata` | 9.5 KB | x64 unwind info — function-boundary recovery for Ghidra |
| 6 | `.nt` | 16 KB | Vanguard's NT-API wrapper layer (Vanguard-custom) |
| 7 | `.edata` | 77 B | Export table (~minimal) |
| 8 | `INIT` | 2.7 KB | Init-only code, destroyed by `MiFreeInitializationCode` after DriverEntry |
| 9 | `.stub0` | 290 KB | VMProtect loader stub + IAT trampolines |
| 10 | `.riot2` | 1.1 KB | Vanguard-custom |
| 11 | `.rsrc` | 23 KB | Resources |
| 12 | **`.grfn1`** | **45 MB** | **VMProtect bulk-virtualized code — the body** |
| 13 | `.riot0` | 389 KB | Vanguard-custom data |
| 14 | `.riot1` | 6.4 MB | Vanguard-custom code (anti-debug? VM-detect? integrity checks?) |
| 15 | `.reloc` | 1.5 KB | Relocations |

**Key observation:** the unprotected surface (`.text` + section 1 + `.nt` =
~647 KB) is **~1.2% of the file**. The remaining **~98.8% is either VMP-virtualized
(`.grfn1`) or Vanguard-custom (`.riot*`, `.nt`)**.

## What Track A can recover (without devirt)

From `.text` alone (which doesn't require devirt to read):
- `DriverEntry` wrapper (the function that calls into the VMP-protected init)
- `DriverObject->MajorFunction[]` IRP dispatch table
- `IoCreateDevice` calls — the device name(s) usermode can open
- IOCTL switch statement(s) in the dispatcher — the set of IOCTL codes accepted
- Imports table (resolved via `.stub0` trampolines per the eversinc33 recipe) —
  which `nt!Foo` APIs vgk.sys calls

From `.riot0/1` (also presumably unprotected — needs verification):
- Vanguard-specific globals (signature lists? denylists? telemetry endpoints?)
- Custom anti-debug + VM-detect logic if not VMP-protected

## What requires devirt (Track B)

Everything in `.grfn1`. Including:
- The actual handler bodies for each IOCTL
- The registered kernel callbacks' bodies (`PsSetCreate*Notify`, `ObRegisterCallbacks`)
- Process-scanning logic
- Memory-scanning logic
- The "guarded regions" enforcement (per Xyrem's public RE — see
  [[../internals/literature-survey-2026-05]])

## Public RE precedent (per survey)

| Researcher | What they reached | Where they stopped |
|------------|-------------------|---------------------|
| Archie (2025-04) | `HalPrivateDispatchTable` hooks Vanguard installs | Hook bodies (VMP) |
| Xyrem | "Guarded regions" via PML4 manipulation | Region-protection enforcement (VMP) |
| rhaym-tech (gist) | DriverEntry callback list, IOCTL enumeration | Handler bodies (VMP) |

**Per the survey: no one has publicly devirtualized a single vgk.sys handler.**
That's the open problem this project targets.

## Stage-1 plan (once import completes + we have ghidra MCP)

1. `decompile_function` on DriverEntry (in `.text`) — entry stub
2. Locate `IoCreateDevice` call; capture device name
3. Walk `DriverObject->MajorFunction[]` to find the IRP dispatcher
4. Decompile the dispatcher; extract the IOCTL switch
5. Identify the `.riot0/1` xrefs from `.text` — what unprotected Vanguard-custom code does
6. Apply [[../internals/unpacking-vmprotected-driver|eversinc33 method]] (needs Windows runtime) to dump `.grfn1` post-VMP-loader
7. Begin populating [[../internals/vmp3-handler-zoo-vgk-sys|the handler zoo]]

## Open questions

- What's in `_ENTROPY` (64 bytes)? TPM measurement? PCR mask? Build-ID hash?
- What's the structure of `.riot1` (6.4 MB)? — too large to be just config;
  likely code, possibly the custom anti-debug / VM-detect layer that Vanguard
  applies on top of VMP
- Are `.riot*` sections VMP-virtualized too, or unprotected? Easy to check
  once we have the disasm
- Imports list — what `nt!Foo` APIs does it call? (resolves via `.stub0`
  trampolines; eversinc33 recipe needed for full resolution, but the .stub0
  pointers can be enumerated even without runtime)

## Related

- [[../internals/literature-survey-2026-05]]
- [[../internals/unpacking-vmprotected-driver]] — recipe for converting `.grfn1` into static-analyzable form
- [[../internals/vmp3-handler-zoo-vgk-sys]] — Track B target
- [[../internals/agentic-handler-classification]] — LLM-classification methodology against the handler zoo
- [[../internals/operational-isolation]] — runtime safety for the unpack step
- [[vgc.exe]] — the userland orchestrator that drives this driver via DeviceIoControl
