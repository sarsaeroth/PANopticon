---
date: 2026-08-20
tier: T2/T3 boundary
status: characterised, not resolved
---

# Why Hyper-V does not launch under TCG+SVM

Systematic elimination. Every row is an experiment, not an argument.

## Configuration is complete

```
bcdedit /enum {current}        hypervisorlaunchtype  Auto
Get-WindowsOptionalFeature     Microsoft-Hyper-V-All          Enabled
                               Microsoft-Hyper-V              Enabled
                               Microsoft-Hyper-V-Hypervisor   Enabled
                               Microsoft-Hyper-V-Services     Enabled
                               (+ Tools-All, Management-*)    Enabled
systeminfo                     VM Monitor Mode Extensions:          Yes
                               Virtualization Enabled In Firmware:  Yes
                               Second Level Address Translation:    Yes
                               Data Execution Prevention Available: Yes
```

Nothing on the Windows side is missing.

## Device Guard sees the platform as capable

`Win32_DeviceGuard.AvailableSecurityProperties`:

| run | value | meaning |
|---|---|---|
| without `--iommu` | `1,2,4,5` | hypervisor support, Secure Boot, secure memory overwrite, UEFI RO |
| **with `--iommu amd-iommu`** | **`1,2,3,4,5`** | **+ DMA protection** |

Two things follow. **Property 1 — hypervisor support — is present**, so Windows
does not consider the platform incapable. And attaching QEMU's emulated
`amd-iommu` genuinely changes what Windows reports, which is positive evidence
for the vIOMMU work rather than mere instantiation.

## With VBS enabled, the state is "Enabled but not running"

After setting `EnableVirtualizationBasedSecurity`,
`RequirePlatformSecurityFeatures` and the HVCI scenario key:

```
VBS = 1     (0 = off, 1 = enabled but NOT running, 2 = enabled and running)
Cfg = 2     HVCI configured
Run = 0     nothing running
HypervisorPresent = False
EFER.SVME = clear
```

**This is precisely the symptom PLAN.md 3.4 recorded from Proxmox** — VBS
reporting "Enabled but not running" on hardware that appears capable. The plan
predicted it from other people's KVM experience; the harness now reproduces it
directly, which makes it debuggable here rather than only observable elsewhere.

## Eliminated

| hypothesis | how |
|---|---|
| Hyper-V feature not installed | installing it flipped `CR4.VMXE` under KVM |
| only the sub-feature installed | all seven Hyper-V features report Enabled |
| setting on the wrong BCD entry | confirmed on `{current}` |
| CPUID hypervisor-present bit | cleared with `-hypervisor`; no change |
| TCG's SVM feature set | advertising **all** of Fn8000_000A: no change |
| `NRIPSAVE` specifically | implemented; no change |
| 40-bit `phys_bits` | fixed; boot proceeds much further |
| CPU vendor change | install and test both AuthenticAMD |
| a Windows-visible requirement | all four report Yes |
| missing DMA protection | supplied by `amd-iommu`; property 3 appears; still no launch |
| nothing requesting the hypervisor | VBS+HVCI configured; state moves 0 -> 1, still not running |

## Incidental confirmation

`EFER` changed from `0x0d01` to `0x4d01` across this work — bit 14, `FFXSR`.
Windows is actively using the `fxsr-opt` feature advertised in this session, so
that implementation is exercised by a real guest rather than merely reported.

## What remains

The failure is now bounded to the transition itself: everything Windows exposes
says the platform qualifies, VBS is configured and acknowledged, and the
hypervisor still never executes VMRUN. The next diagnostics are ones that
observe the boot loader rather than query Windows afterwards:

1. `bcdedit /set hypervisordebug on` with `hypervisordebugtype serial` — the
   harness already captures COM1, so any hypervisor debug output would land in
   `serial.log`. Carries a risk of halting for a debugger.
2. Carve the guest's own `C:\Windows\Logs\MeasuredBoot\*.log` out of the disk
   image (the technique in `docs/t1-pcr-checkpoint.md`) and check whether
   `winload` measured `hvax64.exe` at all. If it was never measured, it was
   never loaded, which separates "declined to load" from "loaded and failed".
3. Kernel-debug `winload` over the gdbstub the harness already exposes.

Option 2 is the cheapest and needs nothing new built.

## Diagnostic 2 result: winload never loads the hypervisor

Windows measures every module `winload` loads into PCR 13, and keeps a per-boot
copy of the TCG log in `C:\Windows\Logs\MeasuredBoot`. Searching all of them
from inside the guest:

```
logs = 13
bootmgfw      in 13 logs     <- control
winload       in  9 logs     <- control
ntoskrnl      in  9 logs     <- control
hvax64        in  0 logs
hvix64        in  0 logs
securekernel  in  0 logs
```

**The hypervisor is never measured, in any boot.** Since measurement happens as
part of loading, this separates the two possibilities cleanly: `winload` is not
loading `hvax64` and having it fail — it is declining to load it at all. The
decision is made in `winload`'s own logic, before anything is measured, which is
also why the Hyper-V operational event log is empty.

That is the boundary of what black-box diagnosis reaches. Everything Windows
exposes says the platform qualifies; the refusal happens somewhere that leaves no
trace in any log or WMI surface. Debugging `winload` over the gdbstub the harness
already exposes is the remaining option.

### A methodological note worth keeping

The first run of this search reported `hvax64`, `hvix64`, `winload` and
`securekernel` all absent — including `winload`, which certainly does load.
`[Text.Encoding]::Unicode.GetString()` decodes UTF-16 from a fixed alignment, so
any string beginning at an odd byte offset decodes to garbage. `bootmgfw`
happened to sit on an even offset and `winload` on an odd one, which made a
broken method look like a clean negative result.

Searching both alignments (and ASCII) fixed it, and the controls are the reason
the error was caught: a search that cannot find `winload` in a Windows boot log
is not reporting on `hvax64`, it is reporting on itself. Any future search of
these logs should keep a known-present string in the query for exactly that
reason.
