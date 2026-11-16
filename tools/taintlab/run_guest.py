#!/usr/bin/env python3
"""
Step 1 of the taint workflow: get a binary into the guest and run it.

Deliberately no taint yet. The plumbing -- boot, revert to snapshot, copy in,
execute, read stdout back -- is where the fiddly failures live, and mixing it
with the analysis makes both harder to debug. Once this reliably prints
result=0x59d4c3ff from inside the guest, taint gets layered on top.

Run inside the PANDA container; see run.sh.
"""
import sys
from pandare import Panda

TARGET = sys.argv[1] if len(sys.argv) > 1 else "vm_hard"
GUEST_DIR = "/root/vmtest"

panda = Panda(generic="x86_64")


@panda.queue_blocking
def driver():
    # Revert to the image's baseline snapshot, so every run starts identically.
    # This is the property the whole approach leans on: same start state, same
    # execution, so a second pass can be compared against the first.
    panda.revert_sync("root")

    panda.copy_to_guest("/work/tools/vmtest")

    out = panda.run_serial_cmd(f"ls -la {GUEST_DIR}")
    print("--- guest sees ---")
    print(out)

    out = panda.run_serial_cmd(f"chmod +x {GUEST_DIR}/{TARGET}; {GUEST_DIR}/{TARGET}")
    print(f"--- {TARGET} output ---")
    print(out)

    expect = "result=0x59d4c3ff"
    if expect in out:
        verdict = "PASS"
    else:
        verdict = "FAIL"
    print(f"--- {verdict} (expected {expect}) ---")

    panda.end_analysis()


panda.run()
