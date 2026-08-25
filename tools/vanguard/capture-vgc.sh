#!/usr/bin/env bash
# Capture vgc.exe / vgm.exe plaintext from guest memory.
#
# Tier 3 of the corpus is unreachable statically: vgc.exe and vgm.exe ship
# .text, .data and .pdata -- and vgm's entire 14.9 MB .grfn1 -- as ciphertext,
# flat at H 7.94-7.97. The code is not in the file. The only way to read it is
# to let the process decrypt itself and take the plaintext out of memory.
#
# The invariant packing cannot avoid: plaintext must be resident to execute.
# That is the same defeat validated byte-exact against a ground-truth packer in
# tools/decomp/eval/packed/, applied to a real target.
#
# An earlier attempt to shortcut this failed honestly: the 4 GB post-failure
# dump was searched for both images by TimeDateStamp (0x6a72ae4c, 0x6a72af83)
# and neither was resident. vgc had already exited and its pages were reused.
# So the process must be running when the dump is taken.
#
# REQUIRES --confirm-run-vanguard. This starts Vanguard's USER-MODE client, not
# just the driver -- vgc is the network-facing component. Containment is the
# netlab namespace already used for every vgk run (loopback only, our own DNS
# and NCSI responders, no route out), but the decision to run it is deliberate
# and is not made by this script's default.
set -u
# tools/vanguard/ -> repo root is two levels up, not one. Getting this
# wrong made netlab.sh resolve to tools/tools/netlab/netlab.sh and the
# guest never booted, while the script slept 2400s waiting to dump it.
cd "$(dirname "$0")/../.."

CONFIRM=0
DUMP_AFTER=180
for arg in "$@"; do
  case "$arg" in
    --confirm-run-vanguard) CONFIRM=1 ;;
    --dump-after=*) DUMP_AFTER="${arg#*=}" ;;
  esac
done

if [[ $CONFIRM -ne 1 ]]; then
  cat <<'MSG'
refusing to start Vanguard's user-mode client without --confirm-run-vanguard.

What this would do:
  - boot the staged guest under TCG inside the netlab namespace
  - start vgc.exe (the Vanguard client), which loads and decrypts vgm/vgc code
  - after a delay, take a full guest memory dump over QMP
  - search the dump for the relocated vgc/vgm PE headers and carve .text

Containment is structural: an unprivileged user+net namespace with loopback
only, so there is no route out regardless of what the process attempts. That is
the same posture every vgk run has used.
MSG
  exit 2
fi

STATE="$PWD/harness/state/runs/vgc-capture"
ART="$PWD/harness/state/artifacts"
mkdir -p "$ART"
rm -rf "$STATE"; mkdir -p "$STATE"
export QEMU_BIN="$PWD/vendor/qemu/build-opt/qemu-system-x86_64"

echo "=== booting staged guest (TCG, netlab-contained) ==="
tools/netlab/netlab.sh exec -- ./harness/t1-qemu.sh \
  --state "$STATE" --cpu 'EPYC,-hypervisor' --accel tcg --smp 1 --mem 4096 \
  --disk harness/state/win10/disk-vanguard.qcow2 --net lab &
QPID=$!

echo "=== waiting ${DUMP_AFTER}s for boot + vgc start, then dumping ==="
sleep "$DUMP_AFTER"

OUT="$ART/vgc-runtime.elf"
python3 - "$STATE/qmp.sock" "$OUT" <<'PY'
import json, socket, sys, time
sock, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.settimeout(120); s.connect(sock)
f = s.makefile('rw'); f.readline()
def cmd(c, **a):
    f.write(json.dumps({"execute": c, **({"arguments": a} if a else {})}) + "\n")
    f.flush()
    while True:
        m = json.loads(f.readline())
        if 'event' not in m:
            return m
cmd("qmp_capabilities")
print("  dump start:", cmd("dump-guest-memory", paging=False,
                           protocol=f"file:{out}", detach=True))
for _ in range(240):
    time.sleep(5)
    q = cmd("query-dump").get('return', {})
    print(f"    {q.get('status')} {q.get('completed',0)/1e6:.0f}/"
          f"{q.get('total',0)/1e6:.0f} MB", flush=True)
    if q.get('status') in ('completed', 'failed'):
        break
PY

echo "=== searching the dump for unpacked vgc/vgm ==="
tools/decomp/.venv/bin/python tools/vanguard/find_unpacked.py "$OUT"

kill "$QPID" 2>/dev/null
echo "=== done; dump at $OUT ==="
