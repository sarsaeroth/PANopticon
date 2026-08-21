# Anti-taint hardening: what it does, what it costs, and how far it holds

Measured against Tigress 3.3.3 and PANDA's `taint2`, using `tools/vmtest` as a
target with known ground truth (`result=0x59d4c3ff`, so a wrong answer is
immediately visible).

The question is not "can taint be beaten" -- it can, cheaply. It is **when can we
say a taint result failed *because* of a specific countermeasure**, and what that
costs the opponent.

## Summary

1. `AntiTaintAnalysis` converts data flow into control flow by copying values
   through counting or bit-testing loops. Applied to our payload it is thorough:
   *every* assignment to the protected variables is laundered.
2. **Whether it actually works is decided by the optimiser, not by the
   transform.** Two of the four working integer-family primitives are silently
   undone by `gcc -O1`, which keeps the loop -- so the runtime cost is still paid
   in full -- while restoring the original data dependency.
3. Laundering is detectable blind, via an equality signature, and reversible by
   re-applying the label. On `vm_antitaint` this takes the vPC signal from 0/24
   to 17/24.
4. The timing/microarchitectural primitives could not be made to work at all,
   even natively. Recorded as unresolved, not as a negative result.

## What the transform emits

Tigress rewrites each assignment to a protected variable into a byte-wise copy
whose destination is built by counting:

```c
exp_orig54 = r0 * r1;                       /* the real value, tainted */
size_iter58 = 0;
while (size_iter58 < 4) {                   /* per byte */
  charCopy59 = 0; copy_iter60 = 0;
  while (copy_iter60 < *exp_orig54_origPtr55) {   /* tainted only as a bound */
    charCopy59 ++; copy_iter60 ++;
  }
  *exp_orig54_copyPtr57 = (unsigned char)charCopy59;
  exp_orig54_origPtr55 ++; exp_orig54_copyPtr57 ++; size_iter58 ++;
}
r0 = exp_orig54_copy56;                     /* semantically equal, no dataflow */
```

Coverage is complete: `r0 = r0*r1`, `r0 ^= r2` and `acc = acc*31+r0` are each
laundered, so in the *source* there is no data path from the input to the result.

## Availability: 23 primitives, most of them awkward

`--InitImplicitFlowKinds` accepts 23 kinds in four families -- counting
(`counter_int`, `counter_float`, `counter_signal`), bit-copy (`bitcopy_loop`,
`bitcopy_unrolled`, `bitcopy_signal`), filesystem (`file_write`,
`file_cache_*`), and timing (`mem_cache_*`, `jit_*`, `branchPrediction_time`,
`trivial_clock`).

Deployment friction is itself a result. Only four generate against a source with
no libc surface. The rest require `--Transform=InitEntropy`, pthreads, and
hand-declared `log`, `signal`, `posix_memalign`, `qsort`, `nanosleep`,
`getpagesize`, `fscanf`, `perror` -- our targets avoid `#include` because CIL
cannot parse modern glibc headers, so all of these had to be declared by hand
(`tools/vmtest/payload3.c`). `jit_*` additionally needs the MyJit library, which
we did not get loaded.

### The timing family is unresolved

Natively, on real hardware: `trivial_clock` returns `0x00201202` on one run and
`0x00000000` on the next; `mem_cache_time`, `file_cache_time`,
`branchPrediction_time` and `trivial_counter` hang. The generated code shows why
-- `qsort(timeArray23, 0, 8, ...)`, an empty timing array.

Tigress has a training subsystem for exactly this (`--InitImplicitFlowTrain`,
`TrainingGapMaxFailureRateClock`, `ResendTargetErrorRate`,
`ResendConfidenceLevel`); the option names concede these are lossy channels
needing per-host calibration and retransmission. Training ran to completion once
the `qsort` prototype was fixed and `-lm` passed, but the timing array stayed
empty and the binary still produced no output.

**This is recorded as "we could not make it work", not "it does not work."** The
interesting downstream question -- whether TCG's lack of a cache and branch
predictor breaks these channels under emulation, making them an anti-emulation
tell -- is untested, because we never got a working native build to compare
against.

## Measured effect on taint

Isolated from `Virtualize`. Inputs read from a global `seed[3]`, those 12 bytes
labelled at `main`, and the question is whether `compute`'s return value still
carries the label. `at_none` is the control.

| variant | result | correct | **tainted** | blocks in `compute()` |
|---|---|---|---|---|
| `at_none` (control) | `0x59d4c3ff` | yes | **YES** | 13 |
| `counter_int` | `0x59d4c3ff` | yes | **YES** | 9170 |
| `counter_float` | `0x59d4c3ff` | yes | **NO** | 9139 |
| `bitcopy_loop` | `0x59d4c3ff` | yes | **NO** | 1616 |
| `bitcopy_unrolled` | `0x59d4c3ff` | yes | **YES** | 187 |
| `file_write` | `0x59d4c3ff` | yes | **YES** | 1280 |

Every variant computes the right answer, so nothing here is a broken build.

## The finding: the optimiser decides

The source is laundered identically in all four cases. The generated code is not.

**`counter_int` -- loop kept, value folded back:**
```
4019b9:  movzbl (%rcx),%edi     ; load the tainted byte
4019bc:  movzbl %dil,%edx       ; edx = the ORIGINAL value
4019c0:  mov    $0x0,%eax
4019d0:  add    $0x1,%eax       ; the counting loop still runs...
4019d3:  cmp    %edx,%eax
4019d5:  jne    4019d0
4019d7:  mov    %dl,(%rsi)      ; ...but %dl is stored, not %al
```
GCC proved `charCopy == *origPtr` at loop exit and substituted the original. The
loop still executes -- 9170 blocks, the full runtime cost -- while the data
dependency it existed to break is intact. **The obfuscation is paid for and does
nothing.**

**`counter_float` -- survives, because the compiler cannot see through FP:**
```
4019e0:  addsd  %xmm1,%xmm0     ; accumulate 1.0
4019e7:  cmp    %edx,%eax
4019eb:  cvttsd2si %xmm0,%eax
4019ef:  mov    %al,(%rsi)      ; stores the COUNTED value
```

**`bitcopy_loop` -- survives, via conditional moves:**
```
401a02:  sar    %cl,%esi
401a0b:  test   $0x1,%sil       ; tainted bit tested
401a0f:  cmovne %eax,%edx       ; selected values are not tainted
```

**`bitcopy_unrolled` -- leaks on one bit:**
```
4019b5:  movzbl (%rsi),%edx
4019ba:  and    $0x1,%eax       ; bit 0 taken ARITHMETICALLY from the tainted byte
4019c5:  cmovne %edi,%eax       ; bits 1-7 use cmov
```
GCC turned the first bit's conditional into an `and`. One tainted bit taints the
byte, and the whole value leaks.

This also explains why our hand-written `vm_antitaint` works: `implicit_copy()`
marks its locals `volatile` specifically to stop this fold. Tigress emits C and
inherits whatever the optimiser does to it.

**Caveat on the two "successes".** `bitcopy_loop`'s variable shifts are exactly
what `taint2` warns about (`Variable shift amount for opcode 25; control bits may
be incorrect`), and `counter_float` routes through FP. Both negatives could be
partly tool precision loss rather than pure implicit flow. Distinguishing those
needs the differential-toggle test described below, and has not been run.

## Detecting laundering blind

`tools/taintlab/launder_detect.py`. The signature needs no knowledge of where the
laundered value lives:

> in one CPU state, an **untainted location** holds a value equal to the value in
> a **tainted register**.

An ordinary copy propagates the label, so equal values normally share taint
status. An untainted twin of a tainted value is the laundering, and the equality
cannot be removed without breaking the copy.

Scanning registers alone is not enough -- the counting accumulator lives in a
stack slot and reaches a register only in the instruction that consumes it, so
the register equality exists mid-block and a block-entry scan misses it. Scanning
a window of the stack frame catches it. Against `vm_antitaint`, told only which
region was labelled and the bounds of `run()`:

```
0x401c3e  RAX  == RDX  x4  values=['0x12']
```

`0x12` is the JNZ target -- the vPC value the transform was hiding -- and
`0x401c3e` is the laundering point identified by hand.

One expectation was wrong: distinct-value count is not a good discriminator here.
This payload's loop has a single backward target, so the true witness has
`distinct=1` while a coincidence between a loop counter and a small tainted
operand ranks above it with `distinct=4`. Ranking needs more thought; the value
is recovered either way.

## Defeating it

Same tool, `defeat` mode: re-apply the label to the untainted location at each
witness, so propagation continues past the laundering point.

| | vPC slot tainted |
|---|---|
| `vm_antitaint`, unaided | 0 / 24 dispatches |
| `vm_antitaint`, with relabelling | **17 / 24 dispatches** |

There is a cascade: repairing the first site makes further sites visible
(`0x401d3e`→`0x16`, `0x401b3e`→`0x1a`, `0x4019de`→`0x1c`), each the counting copy
in a different handler. Restoring a label re-creates the tainted operand the next
site's equality depends on.

This is validation, not discovery -- the slot address is supplied in `defeat`
mode so we can ask whether the repair works, having already established that the
witness can be found blind.

## Bounds on attribution

A missing label alone attributes nothing. `taint2` drops labels silently for at
least four different reasons -- no dependence, circumvention, mislabelling, and
precision caps (`max_taintset_card` is documented as "maximum size a label set
can reach before stop tracking taint on it"; `max_tcn` and `detaint_cb0` likewise
discard), and it emits no message when they fire.

Deterministic attribution therefore needs the dependence established *outside*
the tracker, then subtracted:

1. **Prove dependence semantically** -- vary the labelled bytes, observe the
   output change. One-sided: a change proves dependence, no change proves
   nothing. That asymmetry is fine, since it is only needed in the accusing
   direction.
2. **Subtract.** Dependence witnessed and no label reported means the tracker
   under-approximated. Sound.
3. **Eliminate precision loss** before claiming circumvention: re-run with caps
   lifted and pointer propagation toggled, and confirm a positive control at the
   source. Our runs use a single label, so the cardinality cap cannot explain
   them; `max_tcn` has **not** been excluded.
4. **Localise and classify.** Bisect to the first instruction where a
   semantically-dependent value is unlabelled, then read the channel off it:
   branch condition or loop bound → control flow; address → pointer laundering,
   decided by the toggle test; neither → residual (timing, unmodelled).

What stays out of reach: naming the *tool* (channel class is decidable, "this is
Tigress `counter_int`" is idiom-matching and fragile), proving independence, and
the paired-build trick, which is lab-only. Real targets ship no control -- which
is what makes `vm_antitaint` worth having.

## Open

- `max_tcn` not excluded as an explanation for the two negatives.
- Toggle test (pointer propagation on/off, caps lifted) not run, so the
  `counter_float` / `bitcopy_loop` negatives are not yet separated from `taint2`
  precision loss.
- Timing family never worked; the TCG-versus-native comparison is untested.
- `file_write` leaks and we have not established whether its filesystem round
  trip actually executed.
- Witness ranking needs a better discriminator than distinct-value count.
