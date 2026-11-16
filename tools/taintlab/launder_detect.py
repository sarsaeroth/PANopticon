#!/usr/bin/env python3
"""
Detect implicit-flow laundering blind, then undo it.

Background: a counting copy moves a value through control flow, so the
destination carries no label. taint2 tracks data flow only, so the copy is
invisible to it and the vPC signal disappears (see tools/vmtest/README.md).

The signature this looks for needs no knowledge of where the laundered value
lives:

    in one CPU state, an UNTAINTED location holds a value equal to the value in
    a TAINTED register.

"Location" means registers AND a window of the stack frame. Registers alone are
not enough: the counting accumulator lives in a stack slot and is loaded into a
register only in the same instruction that encodes it, so the register equality
exists mid-block and a block-entry scan never sees it. The stack slot, by
contrast, holds the laundered value at block entry.

An ordinary copy propagates the label, so equal values normally share taint
status. An untainted twin of a tainted value, recurring at a fixed program
point, is the laundering itself -- the equality is the entire purpose of the
transform, so it cannot be removed without breaking the copy.

Two modes:

  detect  rank the witnesses and report them. Nothing is told to the tool
          except which region was labelled and which function to watch; the
          address of the laundered slot is never supplied.

  defeat  the same, but re-apply the label to the untainted register at each
          witness, so propagation continues past the laundering point. Then
          check the vPC slot to see whether the signal came back.

          The slot address IS supplied in this mode. That is validation, not
          discovery: we already know the answer for vm_antitaint and are asking
          whether the repair works, not whether it can be found.

Two target shapes are supported:

  vm_antitaint    the hand-written VM. Labelled region is the bytecode; the
                  repair is validated against the vPC stack slot.
  anything in     the launder.c channel inventory and the Tigress at_* builds.
  symmap.json     Labelled region is seed[]; the repair is validated by asking
                  whether compute's return value regains its label.

The second shape is what makes this a channel inventory rather than a
Tigress-specific result -- the same detector is pointed at counting copies, bit
copies, table indexing, switch dispatch and kernel round trips without knowing
which is which.

Usage: run.sh launder_detect.py <target> [detect|defeat]
"""
import json
import os
import sys
from pandare import Panda

if len(sys.argv) > 1:
    TARGET = sys.argv[1]
else:
    TARGET = "vm_antitaint"
if len(sys.argv) > 2:
    MODE = sys.argv[2]
else:
    MODE = "detect"
if MODE not in ("detect", "defeat"):
    sys.exit("mode must be detect or defeat")

_SM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "symmap.json")
if os.path.exists(_SM):
    SYMS = json.load(open(_SM))
else:
    SYMS = {}

if TARGET == "vm_antitaint":
    SHAPE = "vm"
    LABEL_AT = 0x4018a0                     # run() entry
    RUN_LO = 0x4018a0
    RUN_HI = 0x4018a0 + 0x53a
    PROG = 0x487060
    PROG_LEN = 37
    DISPATCH = 0x4018f0
    SLOT_OFF = -0x6c
    RESULT_AT = None
elif TARGET in SYMS:
    S = SYMS[TARGET]
    SHAPE = "seed"
    LABEL_AT = S["main"]                    # not compute: see taint_seed.py
    # run window: symmap's count range, else compute() alone
    if "count_lo" in S:
        RUN_LO = S["count_lo"]
    else:
        RUN_LO = S["compute"]
    if "count_hi" in S:
        RUN_HI = S["count_hi"]
    elif "compute_size" in S:
        RUN_HI = S["compute"] + S["compute_size"]
    else:
        RUN_HI = S["compute"]
    PROG = S["seed"]
    PROG_LEN = S["seed_len"]
    DISPATCH = None
    SLOT_OFF = None
    RESULT_AT = S["post_call"]
else:
    sys.exit(f"unknown target {TARGET}; run symmap.py or use vm_antitaint")

LABEL = 1
REGS = ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP",
        "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"]
MAX_BLOCKS = 20000
# Stack window scanned for laundered values, relative to RSP, in 4-byte words.
STACK_LO = -0x90
STACK_HI = 0x10
# Values below this are dropped: 0/1/2 collide constantly between a loop
# counter and a small tainted operand and swamp the ranking with noise.
MIN_VALUE = 4

panda = Panda(generic="x86_64")
state = {"labelled": 0, "blocks": 0, "witnesses": {}, "relabels": 0,
         "slot_tainted": 0, "slot_checks": 0, "done": False, "log": [],
         "result": None}


@panda.hook(LABEL_AT, kernel=False)
def at_run(cpu, tb, h):
    if state["labelled"]:
        return
    if not panda.taint_enabled():
        panda.taint_enable()
    n = 0
    for off in range(PROG_LEN):
        try:
            pa = panda.virt_to_phys(cpu, PROG + off)
            if pa:
                panda.taint_label_ram(pa, LABEL)
                n += 1
        except Exception:
            pass
    state["labelled"] = n
    if SHAPE == "vm":
        region = "bytecode"
    else:
        region = "seed"
    state["log"].append(f"labelled {n}/{PROG_LEN} bytes at {PROG:#x} "
                        f"({region})")


@panda.cb_before_block_exec
def scan(cpu, tb):
    if not state["labelled"] or state["done"]:
        return
    if not (RUN_LO <= tb.pc and tb.pc < RUN_HI):
        return
    state["blocks"] += 1
    if state["blocks"] > MAX_BLOCKS:
        return

    tainted = {}
    clean = []
    for name in REGS:
        try:
            idx = panda.arch.registers[name]
            val = panda.arch.get_reg(cpu, name) & 0xffffffffffffffff
            if panda.taint_check_reg(idx):
                tainted[name] = val
            else:
                clean.append((name, None, val))
        except Exception:
            pass
    if not tainted:
        return

    # Stack window: this is where a counting accumulator actually lives.
    try:
        rsp = panda.arch.get_reg(cpu, "RSP")
        for off in range(STACK_LO, STACK_HI, 4):
            try:
                pa = panda.virt_to_phys(cpu, rsp + off)
                if not pa:
                    continue
                # skip slots with any tainted byte
                slot_tainted = False
                for byte_i in range(4):
                    if panda.taint_check_ram(pa + byte_i):
                        slot_tainted = True
                        break
                if slot_tainted:
                    continue
                val = int.from_bytes(panda.physical_memory_read(pa, 4), "little")
                clean.append((f"[rsp{off:+#x}]", pa, val))
            except Exception:
                pass
    except Exception:
        pass

    for cn, cpa, cv in clean:
        if cv < MIN_VALUE:
            continue
        for tn, tv in tainted.items():
            if cv != tv:
                continue
            key = (tb.pc, cn, tn)
            w = state["witnesses"].setdefault(key, {"count": 0, "vals": set()})
            w["count"] += 1
            if len(w["vals"]) < 16:
                w["vals"].add(cv)
            if SHAPE == "vm":
                plausible = cv < PROG_LEN
            else:
                plausible = True
            if MODE == "defeat" and plausible:
                # Plausible index into the labelled region: re-apply the label
                # so propagation continues past the laundering point.
                try:
                    if cpa is None:
                        panda.taint_label_reg(panda.arch.registers[cn], LABEL)
                    else:
                        for i in range(4):
                            panda.taint_label_ram(cpa + i, LABEL)
                    state["relabels"] += 1
                except Exception as e:
                    if len(state["log"]) < 40:
                        state["log"].append(f"relabel failed: {e}")
            break


if SHAPE == "vm":
  @panda.hook(DISPATCH, kernel=False)
  def at_dispatch(cpu, tb, h):
    """Validation: did the vPC slot regain its label?"""
    if not state["labelled"] or state["done"]:
        return
    state["slot_checks"] += 1
    try:
        pa = panda.virt_to_phys(cpu, panda.arch.get_reg(cpu, "RSP") + SLOT_OFF)
        if pa:
            slot_tainted = False
            for byte_i in range(4):
                if panda.taint_check_ram(pa + byte_i):
                    slot_tainted = True
                    break
            if slot_tainted:
                state["slot_tainted"] += 1
    except Exception:
        pass
    if state["slot_checks"] >= 24 and not state["done"]:
        state["done"] = True
        report()
        panda.end_analysis()
else:
  @panda.hook(RESULT_AT, kernel=False)
  def at_result(cpu, tb, h):
    """Validation: did compute's return value regain its label?"""
    if not state["labelled"] or state["done"]:
        return
    state["done"] = True
    val = panda.arch.get_reg(cpu, "RAX") & 0xffffffff
    try:
        hit = panda.taint_check_reg(panda.arch.registers["RAX"])
    except Exception:
        hit = None
    state["result"] = (val, bool(hit))
    report()
    panda.end_analysis()


def report():
    print(f"=== {TARGET} :: mode={MODE} ===")
    for line in state["log"]:
        print(" ", line)
    print(f"  scanned {state['blocks']} blocks inside run()")
    # Rank by how many DISTINCT values a site launders, not by hit count. A real
    # vPC cycles through several offsets; a coincidence between a loop counter
    # and a small operand pins one value and repeats it. Distinctness is the
    # discriminator that separates the signal from the noise.
    keyed = []
    for site, w in state["witnesses"].items():
        keyed.append(((-len(w["vals"]), -w["count"]), site, w))
    # sort on the rank key only (stable, so ties keep insertion order)
    keyed.sort(key=lambda entry: entry[0])
    ranked = []
    for rank_key, site, w in keyed:
        ranked.append((site, w))
    print(f"  equality witnesses (untainted location == tainted register): "
          f"{len(ranked)} distinct sites")
    for (pc, cn, tn), w in ranked[:10]:
        vals = sorted(w["vals"])
        idx = True
        for v in vals:
            if not (v < PROG_LEN):
                idx = False
                break
        shown = []
        for v in vals[:8]:
            shown.append(hex(v))
        if idx:
            idx_note = "  <- all index the labelled region"
        else:
            idx_note = ""
        print(f"    {pc:#x}  {cn:<12s} == {tn:<4s} x{w['count']:<4d} "
              f"distinct={len(vals):<2d} values={shown}"
              f"{idx_note}")
    if SHAPE == "vm":
        print(f"  vPC slot tainted at {state['slot_tainted']}/"
              f"{state['slot_checks']} dispatch checks")
        recovered = state["slot_tainted"] > 0
    else:
        if "result" in state:
            val, hit = state["result"]
        else:
            val = 0
            hit = False
        correct = val == 0x59d4c3ff
        if hit:
            hit_word = "YES"
        else:
            hit_word = "NO"
        print(f"  result value={val:#010x} correct={correct} "
              f"tainted={hit_word}")
        recovered = bool(hit)
    if recovered:
        recovered_word = "RECOVERED"
    else:
        recovered_word = "no"
    print(f"  MACHINE  {TARGET},{MODE},{len(state['witnesses'])},"
          f"{state['relabels']},{recovered_word}")
    if MODE == "defeat":
        print(f"  relabels applied: {state['relabels']}")
        if recovered:
            print("  VERDICT  the laundered value was re-labelled and the signal is back")
        else:
            print("  VERDICT  relabelling did not restore the signal")


@panda.queue_blocking
def driver():
    panda.revert_sync("root")
    panda.copy_to_guest("/work/tools/vmtest")
    panda.run_serial_cmd(f"chmod +x /root/vmtest/{TARGET}", timeout=60)
    print(f"--- running {TARGET} ({MODE}) ---")
    try:
        out = panda.run_serial_cmd(f"/root/vmtest/{TARGET}", timeout=2400)
        print(f"--- guest output ---\n{out}")
    except Exception as e:
        print(f"--- serial wait ended: {type(e).__name__} ---")
    if not state["done"]:
        report()
    panda.end_analysis()


panda.run()
