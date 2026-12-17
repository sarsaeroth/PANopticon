# PANopticon

A deterministic, replayable whole-system emulator for analysing privileged
Windows code that resists observation: anti-cheat, EDR, DRM and bootkits.

PANopticon is QEMU 10.2 running under TCG, plus a downstream patch series and a
PANDA-style plugin layer. It presents a Windows guest with a believable modern
security platform:

- TPM 2.0 and Secure Boot;
- measured boot;
- AMD SVM, so a guest hypervisor can run;
- hardware-like MSRs and timers.

It also records the whole execution, so the same run can be replayed exactly,
as often as needed, and inspected after the fact.

The intended workflow:

```
present the hardware -> the target decrypts itself in memory -> dump memory
  -> Volatility -> WinDbg pulls keys -> Ghidra
```

## Why it exists

Off the shelf, Proxmox/KVM and upstream QEMU each give half of what is needed,
and the two halves don't combine:

| | Proxmox (KVM) | upstream QEMU (TCG) | PANopticon |
|---|---|---|---|
| Windows + TPM 2.0 + Secure Boot | yes | device exists | yes |
| deterministic record/replay | no | yes | yes |
| TPM survives replay | n/a | no | yes |
| a guest hypervisor runs | yes | no | yes |
| guest cannot tell it is emulated | not a goal | not a goal | yes |

### Against QEMU and PANDA

PANopticon draws on two codebases, and each has something the other lacks:

| | upstream QEMU 10.2 | PANDA (QEMU 2.9.1) | PANopticon |
|---|---|---|---|
| swtpm backend and the TPM CRB interface Windows needs | yes | no | yes |
| record/replay | yes, but TPM traffic is not journalled | yes, PANDA's own | QEMU's, with the TPM journalled |
| SVM under TCG, so a guest hypervisor runs | present, but a real hypervisor fails on it | no | yes |
| analysis plugin and callback API | no (its plugin API hides TCG dataflow) | yes | ported from PANDA |
| TCG-to-LLVM lifter and taint | no | yes (`taint2`) | lifter ported; `taint2` not yet |
| hides that the guest is emulated | no | no | yes |

How we build on each:

- **QEMU is the base.** `vendor/qemu` is pinned at upstream v10.2.0, and every
  change ships as a patch in `patches/qemu`. We use its record/replay, not
  PANDA's.
- **PANDA is a source of parts, not the base.** We carried its callback core,
  memory API and TCG-to-LLVM lifter forward onto QEMU 10.2, rather than
  re-creating the TPM and SVM work on PANDA's 2017 QEMU. The plugin API stays
  source-compatible with `panda/plugin.h`, so PANDA plugins build unmodified.
  Porting `taint2` onto the lifter is the main open piece.

The reasoning and sizes are in
[docs/panda-forward-port.md](docs/panda-forward-port.md) and
[docs/taint-assessment.md](docs/taint-assessment.md).

### When to use it

The platform is worth its cost only when both requirements hold:

- you need deterministic replay, and
- you need the guest not to detect the analysis.

If either is soft, use a hypervisor and a kernel debugger instead. The full
argument is in [docs/what-this-is.md](docs/what-this-is.md), and the original
plan is in [PLAN.md](PLAN.md).

## Layout

| Path | What it is |
|---|---|
| `vendor/qemu` | Submodule: upstream QEMU, pinned at v10.2.0 |
| `patches/qemu` | The platform's QEMU patch series (see below) |
| `scripts/` | `apply-qemu-patches.sh` builds the patched tree; `setup-analysis-tools.sh` fetches the analysis MCP servers |
| `harness/` | Launching, installing and driving Windows guests (`t1-qemu.sh`, `install-win10.sh`, `qmp.py`, TPM and event-log tools) |
| `tools/` | Analysis tools and plugins (see below) |
| `analysis/` | Submodules for the Volatility and WinDbg MCP servers. Not fetched by default. GhidraMCP is used from its own checkout (`GHIDRA_MCP_DIR`, default `~/GhidraMCP`) |
| `docs/` | Design notes, decisions and the dated research record in `docs/findings/` |
| `targets/<name>` | **Not part of this repository.** Each target is its own git repo with its scripts, its own QEMU patches, its data and its findings |

**Boundary rule:** platform code never imports or calls anything under
`targets/`. A target drives the platform, and the platform is parameterized
(module name, RVA window, paths) rather than hardcoded to one target.

## The QEMU patch series

`patches/qemu` is applied on top of upstream v10.2.0. The main areas:

- **Platform fidelity:**
  - SVM that a real hypervisor can run on;
  - CPUID and ACPI tables that look like a board, not QEMU;
  - unknown MSRs raise #GP the way hardware does (`PANOPT_MSR_GP`);
  - APERF/MPERF and DEBUGCTL behave like hardware (`PANOPT_HW_MSRS`);
  - a TSC-deadline timer that behaves like hardware;
  - chosen TPM properties (`PANOPT_TPM_PROPS`).
- **Record/replay:**
  - TPM traffic goes into the replay journal;
  - icount fixes so that RDMSR, CPUID and async events replay deterministically;
  - an RTC base that replays.
- **PANDA layer:**
  - plugin and callback core;
  - exported memory API;
  - `panda_disable_tb_chaining`;
  - a TCG-to-LLVM lifter with an in-process JIT.

Each patch's commit message says what it fixes and how it was checked.

## Building

Requirements: a Linux host with QEMU's normal build dependencies, `swtpm`, and
OVMF with Secure Boot keys enrolled.

```bash
git submodule update --init vendor/qemu
scripts/apply-qemu-patches.sh              # platform series only
scripts/apply-qemu-patches.sh vanguard     # platform + targets/vanguard/patches/qemu

cd vendor/qemu
mkdir -p build-opt && cd build-opt
../configure --target-list=x86_64-softmmu --enable-tpm --enable-slirp \
  --disable-docs --disable-werror --disable-debug-info --enable-plugins
ninja qemu-system-x86_64
```

`harness/panopticon-vmm` is a symlink to `vendor/qemu/build-opt/qemu-system-x86_64`.

`apply-qemu-patches.sh` commits the series onto a local branch
(`panopticon/applied`). It refuses to run over uncommitted work. Moving the
pinned upstream commit means re-factoring the series against the new base.

The analysis MCP servers are optional:

```bash
scripts/setup-analysis-tools.sh   # checks out analysis/*, builds venvs, writes .mcp.json
                                  # (Ghidra: GhidraMCP headless over harness/state/ghidra/analysis)
```

The WinDbg server is meant to run inside a separate analysis guest, not on the
host.

## Running a guest

```bash
harness/install-win10.sh                     # unattended Windows install
harness/t1-qemu.sh --disk IMG --cpu EPYC     # boot under TCG with TPM 2.0 + Secure Boot
harness/t1-qemu.sh --disk IMG --cpu EPYC --record rr.bin
harness/t1-qemu.sh --disk IMG --cpu EPYC --replay rr.bin
```

Options worth knowing (the full list is at the top of `harness/t1-qemu.sh`):

- `--identity stable|fresh`: whether the SMBIOS UUID, disk serial, MAC and TPM
  state persist between runs. The default is `stable`.
- `--net none|lab`: `none` gives the guest no NIC. `lab` attaches it to the
  contained lab network and must run inside `tools/netlab`.
- `--iommu`, `--smm`, `--accel kvm`: for installs and experiments only. Analysis
  runs use TCG, because replay requires it.

Network posture: the lab network is **fail-closed**. The guest sees a working
DNS, NCSI and TLS endpoint, and nothing leaves the host. See
[docs/network-posture.md](docs/network-posture.md) and
[tools/netlab/README.md](tools/netlab/README.md).

## Tools

| Tool | Purpose |
|---|---|
| `tools/sysmon` | TCG plugin that logs the system calls of chosen Windows processes, with optional argument buffers |
| `tools/netlab` | Contained lab network: DNS, NCSI and record-and-drop TLS |
| `tools/taintlab` | Taint seeding and result analysis |
| `tools/decomp` | Decompilation and deobfuscation pipeline, with an evaluation corpus in `eval/` |
| `tools/obfchain`, `tools/srcgen` | Recovering the post-compilation obfuscation stage; turning decompiler output toward source |
| `tools/windmp` | Converts ELF memory dumps to Windows crash dumps for WinDbg |
| `tools/memcarve` | Carves chosen kernel modules and processes' memory out of a full dump with Volatility, so the 4 GB dump need not be kept |
| `tools/imgstore` | Stores module images dumped from guests as page diffs against a shared base (two boots' dumps of one driver differ in a few dozen pages) |
| `tools/msrtest`, `tools/svmtest`, `tools/l2test`, `tools/vmtest` | Bare-metal and guest regression tests for MSR, timer, SVM and nested-virtualization fidelity |
| `tools/pe_*.py`, `tools/vm_probe.py` | Static PE triage, diffing, disassembly and bytecode-VM detection |
| `tools/qcow2_ntfs_get.py`, `tools/hive_set.py`, `tools/gpt_reguid.py` | Disk-image surgery without root: copying files out, editing registry hives, re-GUIDing a disk |

The tools with a `README.md` in their directory document themselves.

## Conventions

- Issues are tracked with [beads](https://github.com/gastownhall/beads)
  (`bd ready`, `bd show <id>`). See `AGENTS.md`.
- Hand-written code is kept flat and explicit: large basic blocks, helpers only
  when they are reused, and no dense idioms. Generated code, vendored trees and
  the upstream QEMU code inside the patch series follow their own style.
- `docs/findings/` keeps the dated record, mistakes included. When a finding is
  corrected, the original and the correction both stay.
