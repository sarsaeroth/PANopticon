---
tags: [internals, unpacking, vmprotect, kernel-driver, methodology]
status: planning
sources:
  - "https://eversinc33.com/2025/11/21/driver-reverse-engineering-101-part-ii-unpacking-a-vmprotected-kernel-driver"
---

# Unpacking a VMProtected kernel driver — applied to vgk.sys

Methodology page adapted from [eversinc33's recipe (2025-11-21)](https://eversinc33.com/2025/11/21/driver-reverse-engineering-101-part-ii-unpacking-a-vmprotected-kernel-driver),
specialized to `vgk.sys`. **Unpacking only** — gets us a static-analyzable post-loader
image with IAT resolved. The virtualized handler bodies remain virtualized;
[[vmp3-handler-zoo-vgk-sys|devirting them]] is a separate phase.

## Goal

Produce a `vgk.sys.unpacked` image where:
- Sections are realigned to file layout (PeBear)
- Indirect references in `.rdata` are resolved to readable `nt!Foo` symbols
- The unprotected dispatcher / IRP table / IOCTL handlers / callback registrations
  are visible to Ghidra
- Only the actually-virtualized handler bodies are still opaque

## Prerequisites

- Windows VM with kernel debugging enabled (PANDA-QEMU TCG when isolation is set up,
  or bare-metal Windows + WinDbg over network — see [[operational-isolation]])
- `vgk.sys` registered as boot driver:
  ```
  sc.exe create vgk binPath= "C:\Windows\system32\drivers\vgk.sys" start= boot type= kernel
  ```
- WinDbg attached with "Break on connection" set
- `ntoskrnl` base recorded for IAT-offset computation

## Sequence (eversinc33-derived, vgk.sys-specialized)

1. **Restart debuggee VM** — WinDbg breaks at boot.
2. **Set module-load breakpoint**:
   ```
   sxe ld:vgk.sys
   ```
3. **At module-load break**, dump headers and note entry-point offset:
   ```
   !dh @$exentry
   ```
4. **Set breakpoint at DriverEntry**: `bp <vgk_base>+<entry_offset>`
5. **At DriverEntry break**, capture return address from stack (`k 1`).
6. **Set breakpoint at DriverEntry's return address.** This is the moment
   *after* VMProtect's loader has decrypted the IAT and unpacked all sections,
   but *before* `MiFreeInitializationCode` destroys the INIT section.
7. **Dump the mapped image**:
   ```
   .writemem C:\temp\vgk-dumped.sys <vgk_base> <vgk_base>+<vgk_size>
   ```
8. **Note ntoskrnl base**: `lm k`
9. **Realign PE sections** with PeBear so RAW_ADDR == VIRTUAL_ADDR (mapped layout
   → file layout). Save as `vgk.sys.realigned`.
10. **Run IAT-resolution script** (see below) on `vgk.sys.realigned`.

## IAT resolution — the Unicorn trampoline emulator

VMProtect replaces direct IAT entries with trampolines: short function stubs
that decrypt + dispatch to the real `nt!Foo` address at runtime, leaving only
indirect references in the dumped image. The article's script:

- Iterates `.rdata` entries pointing into `.text`
- Identifies trampolines (function pointers within the driver's `.text`)
- Emulates each trampoline with Unicorn until it hits `xchg rcx, [rsp+imm]`
  (VMP's "deliver computed address" instruction)
- Reads RCX, computes offset relative to ntoskrnl base
- Annotates the original indirect ref with the resolved `nt!Foo` symbol

Key snippet (from article):
```python
if b[0] == 0x48 and b[1] == 0x87:  # xchg rcx, [rsp+imm]
    rcx = uc.reg_read(UC_X86_REG_RCX)
    offset = rcx - NTOSKRNL_BASE
    print(f"nt+{hex(offset)}")
```

vgk.sys-specific adaptations to think about:
- Trampoline pattern may differ (newer VMP3 build than article's KSophon target).
  First task: check the trampoline-end signature on a known-easy import.
- vgk.sys is much larger (53MB) than typical samples; iteration cost matters —
  parallelize per-trampoline emulation if needed.
- The pattern `xchg rcx, [rsp+imm]` may be split across multiple instructions
  in newer VMP3; widen the matcher accordingly.

## What the unpacked image gives us

After successful unpacking:
- IRP dispatcher entry visible, dispatch table populated with `nt!IoCreateDevice`,
  etc. resolved
- `DriverEntry` body decompilable in Ghidra (the unprotected wrapper around
  whatever VMP-protected init it does)
- Callback-registration sites visible: `nt!PsSetCreateProcessNotifyRoutine*`,
  `nt!ObRegisterCallbacks`, `nt!CmRegisterCallbackEx`, etc.
- IOCTL dispatcher's switch statement visible (for the IOCTL-by-IOCTL handler routing)

What's *still opaque*:
- The actual virtualized handler bodies (~most of the file)
- Anti-debug logic if VMP-virtualized
- Custom Vanguard logic if Vanguard-VMP-virtualized

These are the [[vmp3-handler-zoo-vgk-sys|devirt targets]].

## Open questions

- Does Vanguard's vgk.sys do extra unpacking *after* DriverEntry returns?
  (Some anti-cheats unpack lazily on first IOCTL; if so, the article's
  DriverEntry-return breakpoint may be too early.)
- VMP version detection — what specifically is in this binary? (Determines
  whether NoVMP/published tools have any chance.)
- Section realignment may need adjustment if vgk.sys has unusual section attributes
  (e.g., RWX kernel sections that PeBear's defaults mishandle).

## Related

- (panda-as-devirt-substrate — page dropped, framework TBD) — runtime where this happens
- [[operational-isolation]] — how to run Vanguard safely while doing this
- [[vmp3-handler-zoo-vgk-sys]] — what we do with the unpacked image
- [[devirt-state-of-art]]
