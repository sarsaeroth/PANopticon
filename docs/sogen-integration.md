# sogen for the usermode half

## What it is, against what we have

| | sogen | PANopticon |
|---|---|---|
| scope | **usermode only** | full system |
| OS | emulates syscalls, loads the *real* ntdll/kernel32 | real Windows kernel in a guest |
| CPU | Unicorn / icicle / WHP / KVM / FEX | QEMU TCG + PANDA |
| observability | every instruction, memory access and API call hookable; debugger sits outside the process | `before_block_exec`, same out-of-process property |
| transparency target | Windows *internals* fidelity | *hardware* fidelity — TPM, Secure Boot, PCRs |

`vgk.sys` is a kernel driver, so sogen cannot touch it: everything we know about
the driver — the 12,394-block trace, `DriverEntry` returning `0xC0000365`, the
carrier-in-an-immediate at `0x42618d` — is out of scope for a usermode emulator
by construction.

The reverse is also true, and more useful. **Tier 3 is entirely usermode.**
`vgc.exe` and `vgm.exe` ship ~100 MB of ciphertext that can only be read by
letting the process decrypt itself, and "every instruction hookable" is exactly
the primitive `capture_unpack.py` needs: control transfer into writable memory.

## On "undetectable"

Two different claims that are easy to conflate.

**Anti-debug** sogen wins cleanly: the debugger runs at emulator level, so
in-process checks see nothing. Our PANDA plugin has the same property for the
same reason — `vgkwatch` observed 900M blocks from outside the guest.

**Anti-emulation** neither gets free, and the surfaces differ. sogen must fake
Windows internals convincingly: syscall semantics, structure layouts, timing.
We must fake hardware, and we have measured exactly where we fail — TCG
advertises 3 of 15 SVM features, so `winload` rejects the platform before
loading `hvax64`. Conversely we have PCR values matching real hardware
bit-for-bit, which a usermode emulator has no equivalent of because it never
boots firmware.

## Containment: sogen runs in the guest, not on the host

Running sogen with a Vanguard binary on the host would execute Vanguard's code
outside any containment — emulated under Unicorn, and *natively* under the
KVM/WHP backends. That is not a thing to do on the analyst's machine.

The line:

- **Host:** static analysis only. The decompilation pipeline reads the Riot
  binaries as data and never executes a Riot instruction; angr lifts bytes to
  IR.
- **Guest:** anything that runs Riot code — `vgc.exe`, `vgm.exe`, sogen driving
  either, the unpack capture.

Running sogen *inside* the guest is strictly better than running `vgc.exe`
natively there, which was the earlier plan: instruction-level observability
**and** VM containment, instead of one or the other.

## Staging plan

1. **Build `analyzer.exe`** for Windows (CMake, C++20). The host has VS Build
   Tools with MSVC 14.44 and ClangCL from the Simplifier work, so this is a
   compile — no Riot code involved.
2. **Harvest the emulation root from the guest**, not from `sogen.dev/root.zip`.
   `src/tools/grab-registry.bat` run as administrator in the guest produces a
   registry dump; pair it with that guest's `System32` DLLs. The emulated
   environment then matches the one Vanguard already ran in, which matters for a
   target that inspects its environment.
3. **Stage into the guest** over the existing ISO path used for the Vanguard
   corpus.
4. **Run `analyzer.exe vgc.exe`** inside the guest, hooking writes-then-executes
   to catch the unpack.

## The open question

Whether `vgc.exe` runs at all without `vgk.sys` present. The client may check for
its driver and bail — the same wall we hit from the kernel side, approached from
the other direction. Worth testing rather than assuming, and cheap to test once
staged.

If it does bail, the fallback is unchanged: run `vgc.exe` natively in the guest
with the driver loaded, and take the memory dump there.
