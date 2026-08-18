---
tags: [binary, vanguard, userland, vmprotect, stage0]
binary_name: "vgc.exe"
architecture: "x64"
format: "PE32+ GUI (userland)"
sha256: "d572f9c2ee197e172580521defc4bc1722aa099534c51f298e44062a6be52e64"
date_observed: "2026-05-05"
stage: 0
---

# vgc.exe

Vanguard's userland orchestrator. Talks to [[vgk.sys]] via `DeviceIoControl` and
provides the bridge between the Vanguard kernel driver and the Valorant /
League of Legends game clients. Runs as a Windows service.

**Originally** I expected this to be "probably not VMProtected" (per earlier
Track A planning). **Section layout disproved that** — vgc.exe is heavily
VMProtected too. Track A "easy boundary map from unprotected vgc" is wrong;
even the userland orchestrator's IOCTL emission logic is in `.grfn1`.

## Header-level overview

| Property | Value |
|----------|-------|
| Architecture | x86-64 |
| Format | PE32+ GUI |
| File size | 66,393,768 bytes (63.3 MB) |
| Sections | 10 |
| ImageBase | `0x0000000564701000` — **non-standard high base** (probably randomized at build time or obfuscation hint) |
| SHA-256 | `d572f9c2ee197e172580521defc4bc1722aa099534c51f298e44062a6be52e64` |

The non-standard ImageBase explains the unusual `0x564...` addresses we've been
seeing in Ghidra analysis logs.

## Section layout

| # | Name | VSize | Role (inferred) |
|--:|------|------:|------------------|
| 0 | `.text` | 3.9 MB | Unprotected userland code — surprisingly large, may include init + IPC + service-control |
| 1 | `.rdata` | 1.2 MB | Read-only data, strings, IAT |
| 2 | `.data` | 62 KB | Mutable globals |
| 3 | `.pdata` | 168 KB | x64 unwind info |
| 4 | `.fptable` | 256 B | Function-pointer table (CFG / vtable bookkeeping?) |
| 5 | `.rsrc` | 28 KB | Resources |
| 6 | `.toir` | 512 B | Unknown (Vanguard-custom; "to-IR" something? table-of-something?) |
| 7 | **`.grfn1`** | **53 MB** | **VMProtect bulk-virtualized code** |
| 8 | `.riot0` | 528 KB | Vanguard-custom data |
| 9 | `.riot1` | 6.4 MB | Vanguard-custom code |

**Surface ratio:** unprotected text (3.9 MB) ÷ total file (63.3 MB) = **~6%
visible without devirt**, vs vgk.sys's 1.2%. More to chew on without devirt,
but the bulk of vgc.exe's *logic* is still virtualized.

The thunk-overlap errors we saw during analysis (vgm.exe was the loudest, but
vgc.exe.old also produces them) likely come from `.text` containing some of the
unprotected entry stubs to the protected handlers — same pattern that confused
Ghidra's auto-function discovery in vgm.

## What Track A can recover (without devirt)

- The **`DeviceIoControl(\\.\vgk, ...)`** call sites — this is the headline win.
  Each call site uses a specific IOCTL code; enumerating them maps the IOCTL
  surface vgk.sys accepts from usermode.
- The **service entry points** (`ServiceMain`, `SvcCtrlHandler`)
- The **imports table** — what user-mode Windows APIs vgc.exe uses
- The **`vgc.exe` ↔ Valorant** IPC mechanism (likely named pipe or shared memory)
- The **CLI flag / configuration parsing** (if any unprotected init reads them)
- The **service-installation logic** (if not virtualized)

## What requires devirt

The bulk of `.grfn1`:
- The actual IOCTL packet construction
- Any policy logic deciding *what* to send to the kernel driver and *when*
- Telemetry construction (what gets uploaded to Riot)
- Anti-tamper of vgc.exe itself

## Cross-binary edges

```
   game client (Valorant.exe / LoL)
            │
            ▼  (IPC: named pipe / shared memory)
        vgc.exe  ← this binary
            │
            ▼  (DeviceIoControl)
        vgk.sys
```

The IPC end (game ↔ vgc) is interesting from a research-attack-surface
standpoint but out of scope for the devirt R&D project. The vgk-facing end is
where Track A's IOCTL map lives.

## Diff target

`vgc.exe.old` (53 MB, same section layout) is the prior build. Diffing
unprotected sections (`.text`, `.rdata`) between old and current gives a free
changelog of recent surface changes — what IOCTLs got added/removed, what
imports changed, what service plumbing was rewritten.

## Stage-1 plan (once import completes)

1. Identify `DeviceIoControl` import in `.rdata` IAT
2. Find all xrefs to that import — those are the IOCTL emission sites
3. For each site, capture the IOCTL code (usually an immediate constant or
   a small computation) and the input/output buffer shapes
4. Build IOCTL table → store in [[../internals/vgk-ioctl-table]] (new page, TBD)
5. Diff `.text` xref sets between vgc.exe and vgc.exe.old
6. Identify the `.riot0/1` content layout

## Open questions

- Why the non-standard ImageBase? Build-time-randomized? Obfuscation? Conflict
  avoidance with HVCI-protected ranges?
- What's `.toir`? Custom name, only 512 bytes — probably a small table or magic
  values
- Does `.text` contain unprotected IOCTL emission or is even that virtualized
  with thin trampolines in `.text`?
- Service architecture — is vgc.exe a single service or does it spawn child
  processes for sandboxed roles?

## Related

- [[vgk.sys]] — the driver this binary talks to
- [[vgc.exe.old]] — diff target (page TBD)
- [[../internals/literature-survey-2026-05]]
- [[../internals/operational-isolation]]
