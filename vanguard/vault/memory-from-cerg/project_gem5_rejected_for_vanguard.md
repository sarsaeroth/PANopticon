---
name: gem5 rejected for vanguard devirt work
description: Validated decision (2026-05-05) — cycle-accurate gem5 not used for vanguard devirt R&D; throughput too low for whole-system traces, cycle accuracy unneeded
type: project
originSessionId: 138ba788-3462-4095-8cc8-63a9d1918edd
---
User considered using gem5 for the runtime substrate of vanguard devirt R&D
(motivated by the architectural-config angle — could simulate features Vanguard
might fingerprint). Rejected after consideration.

**Why:** Cycle-accurate timing is for cache / TLB / branch-predictor / side-channel
research. Devirt R&D needs throughput on whole-program/system traces (recording
millions of executed VMP handler iterations to build pattern corpora and validate
lifted IR). gem5's cycle accuracy slows that to the point of being useless without
giving anything devirt R&D needs.

**How to apply:** PANDA-on-QEMU TCG is the chosen substrate for any runtime work
that needs out-of-guest visibility (instruction-level instrumentation, record/replay,
taint). KVM is faster but gives no introspection. Bare-metal is fastest but no
record/replay. PANDA is the visibility/speed sweet spot.

If a future need arises for cycle-accurate analysis (e.g., a side-channel angle on
Vanguard's anti-debug timing), gem5 could be reconsidered scoped to that specific
sub-question — but not as the primary runtime substrate.

The user's existing gem5+PANDA research track (memory: `project_gem5_panda.md`)
is separate from this work and stays separate.
