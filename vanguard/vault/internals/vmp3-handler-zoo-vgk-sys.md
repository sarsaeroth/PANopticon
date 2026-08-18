---
tags: [internals, devirt, vmp3, handler-zoo, observations]
status: empty
---

# VMP3 handler zoo — vgk.sys (this build)

Observed VMP3 virtual-machine handlers in the specific vgk.sys build at
`~/panopticon/vanguard/binaries/vgk.sys` (SHA-256 to be filled after first analysis).

The thesis driving this page: VMP3 emits a finite set of handler shapes (PUSH,
POP, ADD, AND, JCC, READ_MEM, etc.) but **diversifies** them across binary
samples and across builds — same semantics, different x86 implementation. The
zoo for *this Vanguard build* differs from NoVMP's published corpus and
warrants its own reverse engineering.

This page is the running record of: handler shape → semantic role → x86
implementation pattern → distinguishing features.

## Method (planned)

1. Identify VM dispatch loop in unpacked vgk.sys (after eversinc33 dump)
2. Enumerate handler addresses (jump table or computed-goto target list)
3. For each handler:
   - Disassemble, look for trailing dispatch back to loop
   - Hand-decode semantic role on a small subset (5-10 handlers)
   - Use [[agentic-handler-classification]] to scale to full enumeration
4. Cross-validate against runtime behavior (Triton concrete execution + side-by-side
   comparison with hand-decoded semantics)

## Open table (to populate)

| Address | Shape | Semantic role | Distinguishing pattern | Confirmed by |
|---------|-------|--------------:|------------------------|--------------|
| _TBD_   | _TBD_ | _TBD_         | _TBD_                  | _TBD_        |

## Comparison anchors

When this table starts populating, compare against:
- NoVMP's published handler set (2020 paper appendix)
- VATOR's handler enumeration (2024 paper)
- Any handler signatures found in public VMP3-targeting tools

Differences are signal — they tell us where this build diverges from prior art.

## Related

- [[devirt-state-of-art]]
- [[unpacking-vmprotected-driver]] — prerequisite (this page can't be populated
  until we have an unpacked image)
- [[agentic-handler-classification]] — scaling method
