# VM disk images: what we keep, and how to re-derive the rest

The Windows guest images are large (12–21 GB each) and were multiplied during the
Aug 2026 boot-bring-up and CPU-vendor experiments. This documents the ones worth
keeping and the exact, reproducible path to recreate any we delete — so stale
images are disk space, not lost work.

## How images are built (the reproducible methodology)

1. **Base install** — `harness/install-win10.sh` drives an unattended Windows
   install to completion under the T1 harness (answers the UEFI CD prompt over
   QMP, survives via `setsid`). Output: a standalone base qcow2. Cost: hours
   under TCG; fast under KVM (`--cpu qemu64 --accel kvm`, AuthenticAMD — see
   `findings/2026-08-20.md`).
2. **Run overlays** — `harness/new-run-disk.sh` makes a copy-on-write overlay:
   `qemu-img create -f qcow2 -b <base> -F qcow2 <overlay>`. Every experiment disk
   is such an overlay on a base; the base is never mutated.
3. **Guest configuration** (enable Hyper-V, set CPU vendor, stage Vanguard) is
   scripted: `targets/vanguard/tools/stage-vanguard.ps1`, `install-autorun.ps1`,
   `run-guest-phase.sh`, `make-stage-iso.sh`.

## Keep (the active chain — do not delete)

    disk-clean-21h1.qcow2 (base)  ──►  disk-amd-hv.qcow2  ──►  disk-vanguard.qcow2 (ACTIVE)

- `disk-vanguard.qcow2` — the live analysis disk (the vgk capture/boot target).
- `disk-amd-hv.qcow2` — its backing image; deleting it destroys disk-vanguard.
- `disk-clean-21h1.qcow2` — the clean 21H1 base of the chain.

`qemu-img info` shows the backing pointers; never delete a backing image while a
child exists.

## Deleted 2026-09-13 (stale, reproducible via the above)

| image | size | was | re-derive |
|---|---|---|---|
| `disk.qcow2` | 13 G | raw base install, superseded by disk-clean-21h1 | `install-win10.sh` |
| `disk-amd-hv.backup.qcow2` | 21 G | backup overlay of disk-amd-hv (which we keep) | `new-run-disk.sh` on disk-clean-21h1, or copy disk-amd-hv |
| `disk-hyperv-enabled.qcow2` | 17 G | Hyper-V-enabled base for the CPU-vendor experiments | install + enable Hyper-V (stage scripts) |
| `disk-intel-check.qcow2` | 628 M | Intel-vendor CPU experiment overlay | `new-run-disk.sh` on a base, `--cpu` Intel |
| `disk-t2run.qcow2` | 485 M | T2 experiment overlay | `new-run-disk.sh` on a base |
| `disk-amd-hv-ready.qcow2` | 2.9 G | prep overlay on disk-clean-21h1 | `new-run-disk.sh` on disk-clean-21h1 |

The CPU-vendor experiment these supported is fully written up in
`findings/2026-08-20.md` (BAD_SYSTEM_CONFIG_INFO = CPU vendor change;
qemu64/EPYC are both AuthenticAMD). Nothing in the deleted overlays is a result
that isn't already recorded there.
