---
tags: [internals, devirt, methodology, llm-assisted, novel]
status: methodology-design
---

# Agentic-AI-assisted VMP handler classification

A methodology page for the **novel sub-track**: using LLM agents (Claude in this
workstation) to identify, classify, and propose semantic interpretations of VMP3
virtual-machine handlers, with symbolic execution as the validation oracle.

The hypothesis: LLM pattern-matching is well-suited to "this short x86 sequence
implements a pop+add+push pattern" classification at scale, where humans tire and
purely-symbolic methods waste compute on obvious cases. Symbolic execution
(Triton/maat) then *validates* the LLM's semantic guess against ground-truth
arithmetic.

## Why this is novel

Recent academic devirt literature (NoVMP, VATOR, Loophole) uses purely-symbolic
or trace-based approaches. None of the published work uses LLM-assisted
classification as a stage in the pipeline. The user has prior good results
applying agentic AI to firmware RE, suggesting the approach generalizes.

If it works on VMP3, the methodology paper writes itself.

## Pipeline design

```
  raw x86 disasm of handler region
            │
            ▼
  ┌──────────────────────────┐
  │ LLM classifier (Claude)  │
  │ - shape recognition      │   propose: "this looks like POP_REG_ADD"
  │ - semantic guess         │
  └────────────┬─────────────┘
               │
               ▼
  ┌──────────────────────────┐
  │ Triton/maat validator    │
  │ - symbolic execution     │   verify: input invariants → output formula
  │ - SMT equivalence check  │            matches LLM's proposed semantics?
  └────────────┬─────────────┘
               │
               ▼
       confidence-tagged
       handler-zoo entry
```

Failure modes feed back: when validator rejects LLM's guess, the disagreement
itself is a learning signal (was the LLM matching surface form not semantics?
was the validator's invariant set wrong?).

## Practical realization in this workstation

- **Classifier prompt** lives in `~/panopticon/vanguard/prompts/handler-classifier.md` (TBD)
- **Validator** is a Python harness around Triton, in `~/panopticon/vanguard/devirt/validator/` (TBD)
- **Handler corpus** is built incrementally in [[vmp3-handler-zoo-vgk-sys]]
- **Disagreement log** in `~/panopticon/vanguard/vault/sessions/disagreements.md` — for
  iteration on the prompt design

## What the LLM sees per handler

Inputs:
- Disassembled x86 sequence (raw bytes + annotated insns)
- Surrounding handler context (the dispatch loop, the handler's neighbours)
- Known handler vocabulary so far (handler-zoo entries already classified)

Outputs:
- Proposed semantic role (from a controlled vocabulary: PUSH_IMM, POP_REG, etc.)
- Confidence (low / med / high)
- Pattern features the LLM relied on (interpretability)

## Validation oracle choices

| Oracle | Strength | Weakness |
|--------|----------|----------|
| Triton symbolic | Sound | Slow on MBA-heavy handlers |
| Triton concrete | Fast | Coverage gaps |
| maat | Cleaner API | Newer, less battle-tested |
| Concrete execution + diff | Trivial | Requires runtime substrate (PANDA) |

Likely start with Triton symbolic on small handlers, fall back to concrete
execution + behavioral diffing for handlers where SMT blows up.

## Open questions

- Prompt-engineering: how much context (preceding/following handlers, dispatch
  loop layout) does the LLM need to classify accurately?
- Calibration: how do we know a "high confidence" classification is actually
  reliable? Need a held-out hand-decoded validation set.
- Generalization: does a classifier trained on this Vanguard build's handlers
  transfer to other VMP3 binaries? (publishability hinges on this)
- Cost: token spend per handler classification × number of handlers in vgk.sys
  (likely thousands). Architectural decisions for batching, caching.

## Related

- [[devirt-state-of-art]]
- [[vmp3-handler-zoo-vgk-sys]]
- (panda-as-devirt-substrate — page dropped, framework TBD) — for the concrete-validation oracle path
