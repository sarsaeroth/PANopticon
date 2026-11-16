#!/usr/bin/env python3
"""
Does taint find the virtual PC?

Method: label the bytecode array, run the interpreter, and inspect what carries
taint at the dispatch site.

The question is subtler than "is the vPC tainted", and worth stating precisely
because it decides what a positive result means:

  - The *opcode* fetched from prog[pc] is trivially tainted. It was loaded from
    labelled memory. That proves the plumbing works and nothing else.
  - The *counter* is NOT tainted by mere iteration -- it is an induction
    variable, computed from itself, never from the bytecode.
  - But a virtual branch takes its target FROM the bytecode. After the first
    OP_JNZ, the counter becomes derived from labelled data and stays that way.

So the signal for "this value is the vPC" is: a value that indexes the labelled
region AND becomes tainted only after a virtual branch executes. That is a
dataflow property with no structural analogue, which is exactly the thing being
tested. Our payload loops via OP_JNZ, so the transition should be observable.

Usage: run.sh taint_vpc.py [target]
"""
import sys
from pandare import Panda

TARGET = sys.argv[1] if len(sys.argv) > 1 else "vm_switch"

# From nm/objdump on the unstripped binary; the guest has ASLR and KASLR off and
# these are static no-pie binaries, so the addresses are stable.
SYMS = {
    # dispatch = start of the basic block that performs the fetch and indirect
    # jump. pypanda hooks fire at block entry, so a mid-block address is never
    # reached -- an earlier revision hooked the jmp itself and saw nothing.
    "vm_switch":   {"run": 0x401864, "prog": 0x486060, "prog_len": 37,
                    "dispatch": 0x4018bc, "stack_slot": None},
    # vm_hard keeps the counter obfuscated at -0x2c(%rsp), decoded per fetch by
    # `xor $0x5bf03a91` then `lea -0x1234`. %rdx holds the decoded value at the
    # dispatch block. The stack slot is the thing the structural rule cannot
    # find, so it is checked explicitly.
    "vm_hard_sym": {"run": 0x401890, "prog": 0x486060, "prog_len": 37,
                    "dispatch": 0x4018d0, "stack_slot": -0x2c},
    # vm_antitaint: vm_hard, but every store to the counter is routed through
    # a counting copy (implicit_copy in vm.c), so the counter has a control
    # dependency on its new value and no data dependency. This directly attacks
    # the vm_hard result below: if standard taint follows only dataflow, the
    # untainted->tainted-at-first-virtual-branch transition should not happen.
    # Same shape as vm_hard at the fetch block -- %rdx holds the decoded value,
    # same codec -- but rsp is adjusted by 0x10 on entry, hence the offset.
    # branch_watch is the follow-up question: implicit flow removes the
    # dataflow label, but the counting loop's trip count is still DECIDED by
    # labelled data. 0x401c20 is the loop body of the JNZ-taken handler and
    # %rdx holds the branch target loaded from the bytecode at 0x401bf1. If
    # %rdx is tainted there, the dependence is still observable -- just as
    # control flow rather than as a propagated label, which is what
    # PANDA's tainted_branch plugin is built to see.
    "vm_antitaint": {"run": 0x4018a0, "prog": 0x487060, "prog_len": 37,
                     "dispatch": 0x4018f0, "stack_slot": -0x6c,
                     "branch_watch": {"addr": 0x401c20, "regs": ["RDX"]}},
    # Tigress 3.3.3: Virtualize alone. Bytecode is _1_compute_$array.
    "v333":         {"run": 0x401845, "prog": 0x4b00e0, "prog_len": 178,
                     "dispatch": 0x401904, "stack_slot": None},
    # Tigress 3.3.3: AntiTaintAnalysis (counter_int implicit flow on the source
    # variables) THEN Virtualize. This is the adversarial target -- the
    # transform exists specifically to break the dataflow taint relies on, by
    # copying values through control flow instead.
    "at_pc":        {"run": 0x401845, "prog": 0x4b10e0, "prog_len": 2514,
                     "dispatch": 0x40187b, "stack_slot": None},
}
if TARGET not in SYMS:
    sys.exit(f"no symbol map for {TARGET}; add one from nm/objdump")
S = SYMS[TARGET]

panda = Panda(generic="x86_64")

state = {"labelled": False, "dispatches": 0, "log": [], "done": False,
         "branch_hits": 0}
BYTECODE_LABEL = 1
MAX_DISPATCHES = 24

# Registers worth checking. Checking all of them on every dispatch is too slow:
# taint2 instruments every instruction, so the hook body runs inside an already
# ~100x-slowed execution.
WATCH = ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R12", "R13"]


@panda.hook(S["run"], kernel=False)
def at_run_entry(cpu, tb, h):
    """Label the bytecode once, on first entry to run()."""
    if state["labelled"]:
        return
    if not panda.taint_enabled():
        panda.taint_enable()

    labelled = 0
    for off in range(S["prog_len"]):
        va = S["prog"] + off
        try:
            pa = panda.virt_to_phys(cpu, va)
            if pa:
                # One label for the whole array: we care whether a value derives
                # from the bytecode at all, not which byte it came from.
                panda.taint_label_ram(pa, BYTECODE_LABEL)
                labelled += 1
        except Exception as e:
            state["log"].append(f"label {va:#x} failed: {e}")
    state["labelled"] = True
    state["log"].append(f"labelled {labelled}/{S['prog_len']} bytecode bytes at {S['prog']:#x}")


@panda.hook(S["dispatch"], kernel=False)
def at_dispatch(cpu, tb, h):
    """At each dispatch, record which general registers carry bytecode taint."""
    if not state["labelled"] or state["dispatches"] >= 24:
        return
    state["dispatches"] += 1

    tainted = []
    for name in WATCH:
        try:
            idx = panda.arch.registers[name]
            if panda.taint_check_reg(idx):
                val = panda.arch.get_reg(cpu, name)
                tainted.append(f"{name}={val:#x}")
        except Exception:
            pass
    slot = ""
    off = S.get("stack_slot")
    if off is not None:
        try:
            rsp = panda.arch.get_reg(cpu, "RSP")
            va = rsp + off
            pa = panda.virt_to_phys(cpu, va)
            if pa:
                hit = False
                for i in range(4):
                    if panda.taint_check_ram(pa + i):
                        hit = True
                        break
                raw = panda.physical_memory_read(pa, 4)
                enc = int.from_bytes(raw, "little")
                dec = (enc ^ 0x5bf03a91) - 0x1234 & 0xffffffff
                if hit:
                    hit_word = "YES"
                else:
                    hit_word = "no"
                slot = (f"  |  slot[{off:#x}]={enc:#010x} decodes->{dec:#x} "
                        f"tainted={hit_word}")
        except Exception as e:
            slot = f"  |  slot read failed: {e}"

    if tainted:
        tainted_text = ", ".join(tainted)
    else:
        tainted_text = "(none)"
    state["log"].append(f"dispatch #{state['dispatches']:2d} tainted: "
                        + tainted_text + slot)

    # Stop as soon as we have enough. Waiting for the process to exit means
    # waiting for static glibc's printf and exit paths to run under taint, which
    # is far slower than the part we care about and tells us nothing.
    if state["dispatches"] >= MAX_DISPATCHES and not state["done"]:
        state["done"] = True
        for line in state["log"]:
            print(" ", line)
        print(f"--- collected {state['dispatches']} dispatches; ending ---")
        panda.end_analysis()


BW = S.get("branch_watch")
if BW:
    @panda.hook(BW["addr"], kernel=False)
    def at_branch_watch(cpu, tb, h):
        """Is the loop bound itself tainted, even though the result is not?"""
        if not state["labelled"] or state["branch_hits"] >= 4:
            return
        state["branch_hits"] += 1
        marks = []
        for name in BW["regs"]:
            try:
                t = panda.taint_check_reg(panda.arch.registers[name])
                v = panda.arch.get_reg(cpu, name)
                if t:
                    t_word = "YES"
                else:
                    t_word = "no"
                marks.append(f"{name}={v:#x} tainted={t_word}")
            except Exception as e:
                marks.append(f"{name}: {e}")
        state["log"].append(f"branch-watch @{BW['addr']:#x} hit "
                            f"#{state['branch_hits']}: " + ", ".join(marks))


@panda.queue_blocking
def driver():
    panda.revert_sync("root")
    panda.copy_to_guest("/work/tools/vmtest")
    panda.run_serial_cmd(f"chmod +x /root/vmtest/{TARGET}", timeout=60)
    print("--- running target under taint (hook ends the run) ---")
    try:
        # Long timeout: the hook is expected to end the analysis first. If this
        # returns normally the target finished before MAX_DISPATCHES, which is
        # itself a result worth seeing.
        out = panda.run_serial_cmd(f"/root/vmtest/{TARGET}", timeout=900)
        print(f"--- guest output ---\n{out}")
    except Exception as e:
        print(f"--- serial wait ended: {type(e).__name__} ---")
    for line in state["log"]:
        print(" ", line)
    panda.end_analysis()


panda.run()
