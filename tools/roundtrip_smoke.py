"""
Phase 0 smoke test (record phase): boot i386_wheezy, record a deterministic
command. Replay runs in a separate process — pypanda cannot reinitialise
Panda() twice in one process (QEMU exec_dir global).

Run inside the pandawan:latest container:
    docker run --rm -v /home/pgclark/PANopticon:/work --entrypoint bash \\
        pandawan:latest -c "cd /work && python3 tools/roundtrip_smoke.py"
"""
from pandare import Panda

panda = Panda(generic="i386_wheezy")

@panda.queue_blocking
def driver():
    panda.revert_sync("root")
    panda.record_cmd("uname -a; echo ROUNDTRIP_OK", recording_name="/work/traces/smoke")
    panda.end_analysis()

panda.run()
print("[+] recording complete -> /work/traces/smoke{-rr-nondet.log,-rr-snp}")
