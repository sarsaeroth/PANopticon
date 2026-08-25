# Technique defeats, not implementation defeats

Tigress exists in this project as ground truth, not as a target. The goal is to
defeat each *technique*, so that lifting to Vanguard — or to VMProtect, or to a
bespoke protector — costs as little as possible.

## The discipline

**A technique-level defeat exploits an invariant the technique cannot avoid.**

Every obfuscation buys concealment by paying a price: it must still compute the
original thing, still be decodable by the CPU, still get its plaintext into
memory. That price is the invariant. A defeat aimed at the invariant transfers
by construction; a defeat aimed at how Tigress spells the technique does not.

This is not new here. The anti-taint work was framed this way on 2026-08-21 and
it is why it worked:

> VMProtect, Tigress, and a bespoke implementation all have to move a value from
> a tainted source to an untainted destination without a data dependency, and
> the ways to do that at the ISA level are enumerable. If we inventory the
> channels, tool identity stops mattering.

That produced 17/24 laundering sites defeated, against an inventory of channels
rather than a catalogue of Tigress emissions.

## The transfer test

Claiming implementation-independence is cheap; it needs to be falsifiable. So
for each defeat:

1. Validate against Tigress, where ground truth is generated.
2. Validate against a **second, independently-implemented instance of the same
   technique** — our own generator using different templates, hand-written
   cases, or another obfuscator.
3. Only after (2) does a defeat count as technique-level.

A defeat that passes (1) and fails (2) has found a Tigress artifact, and we want
to know that before we point it at 62 MB of Vanguard.

## The inventory

| Technique | Invariant it cannot avoid | Defeat | Status |
|---|---|---|---|
| **MBA** | must remain semantically equivalent to the original | semantics-preserving simplification, verified against the binary | GAMBA + SiMBA, 31.6% corpus, 0% wrong |
| **Constant synthesis** | the constant must materialise in a register at some point | falls out of the same simplification; or a reachability query | covered |
| **Opaque predicates** | must evaluate to a constant on every reachable path — that is what makes them opaque | subsumed by path enumeration: a constant predicate yields one live path | **done** — `opaque` 9/9 |
| **CFG flattening** | must carry a state variable that selects the next block | subsumed by path enumeration — the dispatcher need not be understood, only executed | **done** — `flatten` 9/9 |
| **Control flow generally** | the region computing a value has a data-flow closure | **path-enumeration slicing** | **done** — +52 points, corpus 99.1% |
| **Anti-taint / implicit flow** | the value still arrives, so an equality witness exists somewhere | channel inventory + label re-injection | done, 17/24 |
| **Anti-disassembly (overlap)** | at runtime the CPU decodes exactly one stream | trace-driven disassembly | **done** — 100% recall vs 27% linear, 20% static CFG |
| **Packing / self-decryption** | plaintext must exist in memory to execute | capture on control transfer into writable memory | **done** — byte-exact recovery, key/algorithm unknown |
| **Timing / environment checks** | must observe the platform through some channel | transparency harness — T1–T4, the project thesis | T1 done, T2 measured |
| **Virtualization** | the interpreter must still compute the original value | subsumed by path enumeration — CFG shape is never read | **done** — 0/9 to 9/9, *easier* than plain MBA |
| **Unsupported operators** | a simplifier's grammar gap is not a semantic gap | atom abstraction: substitute a fresh variable, simplify around it | **done** — +15 points, no GAMBA fork |

## What this changes

Two entries are worth calling out because the invariant makes the defeat much
cheaper than it first appeared:

**Anti-disassembly is a static-analysis problem only.** `eb ff` works by making
byte-level decode ambiguous. But at runtime the CPU resolves that ambiguity
exactly once, and we already record every basic block executed — `vgkwatch`
counted 95,172 blocks inside the vgk image. So the defeat is not a cleverer
disassembler; it is using the trace we already produce as the disassembly
oracle. This also means the anti-disassembly *generator* (`pan-lk8`) is mainly
useful for measuring how badly static CFG recovery degrades, not for building a
defeat.

**Packing has exactly one invariant and we are already positioned for it.** The
plaintext must be in memory when it runs. Everything else — which cipher, which
schedule, how many regions — is implementation detail we never need to
understand. The defeat is a memory capture timed by the execution trace, which
is precisely what the PANDA scaffolding plus `savevm`/`loadvm` exist to do. The
reason `pan-e2s` is currently unanswerable is not that the technique is hard,
but that we dumped *after* the driver unloaded.

## Status

Every technique in the inventory now has a defeat validated against ground
truth. Three of them — opaque predicates, flattening, virtualization — were
never built directly: **path enumeration subsumed all three**, because each
attacks CFG readability and path enumeration never reads the CFG. That is the
principle paying rent: one defeat aimed at an invariant retired three techniques
aimed at a representation.

| deliverable | where |
|---|---|
| path-enumeration slicing | `tools/decomp/slice.py` |
| atom abstraction | `tools/decomp/eval/atoms.py` |
| trace-driven disassembly | `tools/decomp/trace_disasm.py` |
| unpack capture | `tools/decomp/capture_unpack.py` |
| ground-truth packer | `tools/decomp/eval/packed/` |
| overlap generator | `tools/decomp/eval/antidis/` |

## What remains

Coverage is over *techniques*, not over Vanguard. Two things are still unproven:

1. **The transfer test** (`pan-tdk`). Every defeat is validated against Tigress
   plus, for the two we built ourselves, our own generators. A defeat that
   passes both could still be exploiting something both share.
2. **Scale.** Everything here is measured on ≤1 KB expressions and a 31-byte
   payload. `.grfn1` is 62 MB. Nothing about these results predicts behaviour
   three orders of magnitude up.

A second implementation of each technique, for the transfer test, is a
prerequisite for claiming any of these lift — and building those generators is
the same work as `pan-u3m` and `pan-lk8`.
