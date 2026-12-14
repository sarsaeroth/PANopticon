# msrtest: what a guest sees of APERF/MPERF, DEBUGCTL and the TSC-deadline timer

A 32-bit multiboot kernel that reads the MSRs and arms the local APIC timer,
printing `key=value` lines on the debugcon port. `check.sh` boots it under
each configuration and compares what it saw with hardware behavior.

```bash
tools/msrtest/check.sh            # vendor/qemu/build-opt/qemu-system-x86_64
tools/msrtest/check.sh /path/to/qemu-system-x86_64
```

Expected: `RESULT PASS`. Takes about a minute.

| configuration | checks |
|---|---|
| EPYC, `PANOPT_HW_MSRS=1` | CPUID 6 ECX[0] set; MPERF tracks the TSC (level 1 is what existing recordings were made with, and must not change) |
| EPYC, `PANOPT_HW_MSRS=2` | MPERF stops in HLT; a write to MPERF takes; DEBUGCTL faults on reserved bits 6 and 16 |
| EPYC, `PANOPT_HW_MSRS=0` | off: CPUID 6 ECX[0] clear |
| Skylake-Client, with and without icount | IA32_TSC_DEADLINE reads 0 outside deadline mode; an armed deadline fires exactly once and then reads 0; a deadline already passed fires once |

The pre-fix binary (before patches 0022 and 0023) fails 18 of these and
hangs in the TSC-deadline test, which is pan-8dd: the timer re-fired forever
and the QEMU main loop ignored SIGTERM. `check.sh` uses `timeout -k` for that.
