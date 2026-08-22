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
