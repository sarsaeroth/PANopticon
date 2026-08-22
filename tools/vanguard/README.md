# Staging Vanguard without the installer

    tools/vanguard/make-stage-iso.sh
    tools/netlab/netlab.sh exec -- ./harness/t1-qemu.sh \
        --state /tmp/vgstate --cpu EPYC --accel kvm --smp 2 --mem 4096 \
        --disk harness/state/win10/disk-vanguard.qcow2 \
        --cdrom /tmp/vgstage.iso --net lab

Then, in an elevated PowerShell in the guest, run `D:\stage-vanguard.ps1`.

## What this answered

The long-open question was whether files plus registry keys are enough, or
whether the Riot Client installer has to run. Measured, on the 2026-08-04
corpus:

| | result |
|---|---|
| copy 8 binaries to `C:\Program Files\Riot Vanguard` | works |
| `vgk.sys` Authenticode | **Valid**, `CN="Riot Games, Inc."` — the signing chain verifies inside the guest |
| `sc create vgk` (kernel driver) | 0 |
| `sc create vgc` | 0 |
| **`sc start vgk`** | **"Access is denied", WIN32_EXIT_CODE 5, STATE STOPPED** |
| `C:\ProgramData\Riot Games\Metadata\machine.cfg` | **absent** |

So **file-and-registry staging is not sufficient to run the driver.** Everything
up to the load succeeds: the binary is present, correctly signed, and registered
as `\??\C:\Program Files\Riot Vanguard\vgk.sys` with `TYPE: 1 KERNEL_DRIVER`.
The refusal is at load time.

Error 5 from `sc start` on a kernel service generally means the driver's own
entry path returned `STATUS_ACCESS_DENIED` — that is, `vgk` decided not to load,
rather than Windows refusing to load it. Distinguishing "the driver checked
something and declined" from "code integrity blocked it" is the first real
reversing task rather than a staging problem, and it is where this hands off.

`machine.cfg` being absent after a successful stage is the useful negative:
it is created by the Riot Client installer, not by Vanguard. That matches its
location under `ProgramData\Riot Games` rather than the Vanguard directory, and
narrows `pan-u0e.1` — whatever generates `machine_id`, it is not the driver.

## Deliberate choices

`vgk` is registered `start= demand`, not `start= boot` as the real install uses.
A boot-start driver that faults makes the guest unbootable; demand-start means
it can be started deliberately and watched. Worth revisiting, since boot-start
is one of the conditions `vgk` may be checking for.

The disk is `disk-vanguard.qcow2`, an overlay on `disk-amd-hv.qcow2`, so the
base image is never touched and a wedged experiment costs a re-create.

## On-demand compliance, built on Windows 10 first

Riot's on-demand announcement lists the prerequisites: Windows 11 25H2, Secure
Boot, TPM 2.0, VBS with HVCI, and IOMMU. Four of the five are platform
properties rather than OS-version properties, so they can be built and debugged
on the Windows 10 guest we already have. Moving to Windows 11 then becomes a
change of media rather than a change of method.

| script | what it does |
|---|---|
| `precheck.ps1` | reports every prerequisite in one shot, to COM1 — our equivalent of Vanguard's own pre-check |
| `enable-vbs.ps1` | turns on VBS and HVCI via DeviceGuard policy plus `hypervisorlaunchtype auto` |
| `install-autorun.ps1` | registers the checks to run at every logon as SYSTEM, reporting to COM1 |
| `diag-vgk.ps1` | why `vgk` declines: start attempt, CodeIntegrity, SCM, platform state |

### Everything reports to COM1

The harness redirects the guest's first serial port to `$STATE/serial.log`, so
results are read off a host file rather than screenshotted. This is not a
nicety. Driving the guest GUI over QMP `sendkey` is slow and lossy — the console
renders lazily, drops characters, and under TCG needs `PANOPT_TYPE_DELAY` well
above the default. Most of two sessions went into fighting stale framebuffers
instead of reading answers. `install-autorun.ps1` removes the interaction
entirely, which matters most under TCG where interaction is worst.

### The IOMMU coupling

`enable-vbs.ps1` defaults to `RequirePlatformSecurityFeatures = 3`, meaning
Secure Boot **and** DMA protection, because on-demand lists IOMMU as a
prerequisite. The guest must then actually have one — run the harness with
`--iommu amd-iommu`. Without it VBS configures and then refuses to run, which
reads as a silent failure rather than an error.

### The fork this runs into

VBS means Windows runs Hyper-V, and that collides with an open bug and an open
question at once:

- **under TCG**, Hyper-V is blocked by `pan-31w.1` — a repeating unresolvable
  NPF at the real-mode VP startup trampoline. Parked as modern-QEMU-specific;
  on-demand compliance makes it load-bearing.
- **under KVM**, Hyper-V works with nested virt, but the CPUID
  hypervisor-present bit is almost certainly visible — and that is the leading
  hypothesis for why `vgk` declines today (`pan-u0e.3`).

Testing VBS on Windows 10 settles which path the Windows 11 guest must be built
for, before the media arrives rather than after.
