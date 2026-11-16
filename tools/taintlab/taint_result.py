#!/usr/bin/env python3
"""
Experiment 1: measure what AntiTaintAnalysis actually protects.

The previous attempt measured vPC taint against a target whose AntiTaintAnalysis
was applied to `r0,r1,r2,acc` -- the computation's variables, not the counter.
The vPC's dependence on the bytecode is created by Virtualize, which runs after,
so no effect was detectable and the measurement was void.

This measures the thing the transform was pointed at. The payload's constants
(7, 5, 10) live inside the labelled bytecode array, so in a plain virtualised
build the returned value is derived from labelled data and must carry the label.
If the counting-copy implicit flow works, the hardened build computes the same
value with no data dependency on those constants, and the label is lost.

The comparison is deliberately binary -- does the result carry a label -- because
that is insensitive to the confound that voided the last run: v333 and at_pc have
different bytecode sizes and handler counts, which changes dispatch counts but
cannot change whether a data dependency exists.

Internal control: taint at the dispatch block is also recorded. The fetched
opcode comes straight out of labelled memory, so it is tainted by construction in
any build where labelling worked. An untainted result is only interesting if the
dispatch site in the SAME run is tainted; otherwise the label never took and the
run says nothing.

Usage: run.sh taint_result.py [v333|at_pc]
"""
import sys
from pandare import Panda

TARGET = sys.argv[1] if len(sys.argv) > 1 else "v333"
# "all"    -- label the whole bytecode array.
# "consts" -- label only the 12 bytes holding the payload's 7, 5 and 10.
#
# "all" is the weaker measurement and the distinction matters. Labelling the
# whole array labels every opcode, immediate and jump target, so a tainted
# result may have inherited its label from the VM's own machinery rather than
# from the payload's data, and cannot show the transform failed. "consts"
# labels only the values AntiTaintAnalysis was pointed at, so a surviving label
# means that specific dependency survived.
MODE = sys.argv[2] if len(sys.argv) > 2 else "consts"

SYMS = {
    # Tigress 3.3.3, Virtualize alone -- the control.
    # const_offsets: where the payload's 7, 5 and 10 sit as 4-byte LE
    # immediates inside the bytecode. Each appears exactly once in each array,
    # so they can be labelled in isolation.
    "v333":  {"compute": 0x401845, "dispatch": 0x401904, "post_call": 0x4019fb,
              "prog": 0x4b00e0, "prog_len": 178,
              "const_offsets": [1, 13, 25]},
    # Tigress 3.3.3, AntiTaintAnalysis(vars=r0,r1,r2,acc, counter_int) then
    # Virtualize -- the adversarial target.
    # 6/310/614 rather than 1/13/25: ~304 bytes of virtualised code separate
    # each protected assignment here against 12 in the control. That gap is the
    # AntiTaintAnalysis machinery, swallowed into the bytecode because
    # Virtualize ran after it.
    "at_pc": {"compute": 0x401845, "dispatch": 0x40187b, "post_call": 0x401b1a,
              "prog": 0x4b10e0, "prog_len": 2514,
              "const_offsets": [6, 310, 614]},
}
if TARGET not in SYMS:
    sys.exit(f"no symbol map for {TARGET}")
S = SYMS[TARGET]

panda = Panda(generic="x86_64")

BYTECODE_LABEL = 1
MAX_DISPATCH_SAMPLES = 40
state = {"labelled": 0, "dispatch_seen": 0, "dispatch_tainted": 0,
         "result": None, "log": [], "done": False}


@panda.hook(S["compute"], kernel=False)
def at_compute_entry(cpu, tb, h):
    if state["labelled"]:
        return
    if not panda.taint_enabled():
        panda.taint_enable()
    if MODE == "consts":
        offs = []
        for b in S["const_offsets"]:
            for i in range(4):
                offs.append(b + i)
    else:
        offs = list(range(S["prog_len"]))
    n = 0
    for off in offs:
        try:
            pa = panda.virt_to_phys(cpu, S["prog"] + off)
            if pa:
                panda.taint_label_ram(pa, BYTECODE_LABEL)
                n += 1
        except Exception:
            pass
    state["labelled"] = n
    if MODE == "consts":
        offsets_note = f" (constants at offsets {S['const_offsets']})"
    else:
        offsets_note = ""
    state["log"].append(f"mode={MODE}: labelled {n}/{len(offs)} bytes at {S['prog']:#x}"
                        + offsets_note)


@panda.hook(S["dispatch"], kernel=False)
def at_dispatch(cpu, tb, h):
    """Control: is anything tainted at all in this run?"""
    if not state["labelled"] or state["dispatch_seen"] >= MAX_DISPATCH_SAMPLES:
        return
    state["dispatch_seen"] += 1
    for name in ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "R8", "R9"):
        try:
            if panda.taint_check_reg(panda.arch.registers[name]):
                state["dispatch_tainted"] += 1
                break
        except Exception:
            pass


@panda.hook(S["post_call"], kernel=False)
def at_result(cpu, tb, h):
    """The block the call to compute() returns into. RAX holds the result."""
    if state["done"] or not state["labelled"]:
        return
    state["done"] = True
    try:
        val = panda.arch.get_reg(cpu, "RAX") & 0xffffffff
        hit = panda.taint_check_reg(panda.arch.registers["RAX"])
        state["result"] = (val, hit)
    except Exception as e:
        state["log"].append(f"result read failed: {e}")

    print(f"=== {TARGET} (label mode: {MODE}) ===")
    for line in state["log"]:
        print(" ", line)
    print(f"  control: dispatch blocks sampled={state['dispatch_seen']}, "
          f"with a tainted register={state['dispatch_tainted']}")
    if state["result"]:
        val, hit = state["result"]
        if hit:
            hit_word = "YES"
        else:
            hit_word = "NO"
        print(f"  RESULT   value={val:#010x}  tainted={hit_word}")
        # In "all" mode the dispatch site is tainted by construction wherever
        # labelling worked, so it gates validity. In "consts" mode the opcodes
        # are NOT labelled, so an untainted dispatch site is expected and says
        # nothing -- there, v333 is the control: if the control's result
        # carries the label, the dependency is followable and at_pc losing it
        # is a real effect.
        if MODE == "all" and state["dispatch_tainted"] == 0:
            print("  VERDICT  inconclusive: nothing was tainted anywhere, "
                  "so the label never took")
        elif hit:
            print("  VERDICT  result carries the bytecode label -- dataflow intact")
        else:
            print("  VERDICT  result is UNTAINTED -- the data dependency on "
                  "the labelled bytes was broken")
            if MODE == "consts":
                print("           (valid only against a v333 run in the same "
                      "mode showing a tainted result)")
    panda.end_analysis()


@panda.queue_blocking
def driver():
    panda.revert_sync("root")
    panda.copy_to_guest("/work/tools/vmtest")
    panda.run_serial_cmd(f"chmod +x /root/vmtest/{TARGET}", timeout=60)
    print(f"--- running {TARGET} under taint, label mode {MODE} ---")
    try:
        out = panda.run_serial_cmd(f"/root/vmtest/{TARGET}", timeout=1800)
        print(f"--- guest output ---\n{out}")
    except Exception as e:
        print(f"--- serial wait ended: {type(e).__name__} ---")
    if not state["done"]:
        print(f"=== {TARGET}: post-call hook never fired ===")
        for line in state["log"]:
            print(" ", line)
    panda.end_analysis()


panda.run()
