"""
Phase 0 smoke test (replay phase): replay the smoke recording with syscalls2
attached, count syscalls. Validates the record -> replay -> plugin pipeline.

Run inside the pandawan:latest container, after roundtrip_smoke.py:
    docker run --rm -v /home/pgclark/PANopticon:/work --entrypoint bash \\
        pandawan:latest -c "cd /work && python3 tools/roundtrip_replay.py"
"""
from pandare import Panda

panda = Panda(generic="i386_wheezy")
panda.load_plugin("syscalls2", {"load-info": True})

syscall_count = {"n": 0}

@panda.ppp("syscalls2", "on_all_sys_enter2")
def on_sys_enter(cpu, pc, call, rp):
    syscall_count["n"] += 1

panda.run_replay("/work/traces/smoke")
print(f"[+] replay complete, syscalls observed: {syscall_count['n']}")
assert syscall_count["n"] > 0, "syscalls2 saw nothing on replay -- pipeline broken"
print("[+] Phase 0 smoke OK")
