#!/usr/bin/env python3
"""Parse a TCG crypto-agile event log and replay it into PCR values.

Windows writes one of these per boot to C:\\Windows\\Logs\\MeasuredBoot\\*.log,
which makes a physical machine's measured boot directly comparable to the
harness guest's — the PLAN.md 8.1 T1 checkpoint asks for exactly that comparison.

Layout (TCG EFI Protocol Specification):
  event 0   TCG_PCR_EVENT      PCRIndex(4) EventType(4) SHA1Digest(20)
                               EventSize(4) Event(EventSize)   <- SpecID event
  event N   TCG_PCR_EVENT2     PCRIndex(4) EventType(4)
                               DigestCount(4) [AlgID(2) Digest(n)]*
                               EventSize(4) Event(EventSize)

Usage:
    tcglog.py LOGFILE [--bank sha256] [--max-pcr 7] [--events]
"""

import argparse
import hashlib
import sys
from pathlib import Path

ALGS = {
    0x0004: ("sha1", 20, hashlib.sha1),
    0x000B: ("sha256", 32, hashlib.sha256),
    0x000C: ("sha384", 48, hashlib.sha384),
    0x000D: ("sha512", 64, hashlib.sha512),
}

EVENT_TYPES = {
    0x00000000: "EV_PREBOOT_CERT", 0x00000001: "EV_POST_CODE",
    0x00000003: "EV_NO_ACTION", 0x00000004: "EV_SEPARATOR",
    0x00000005: "EV_ACTION", 0x00000006: "EV_EVENT_TAG",
    0x00000007: "EV_S_CRTM_CONTENTS", 0x00000008: "EV_S_CRTM_VERSION",
    0x00000009: "EV_CPU_MICROCODE", 0x0000000A: "EV_PLATFORM_CONFIG_FLAGS",
    0x0000000B: "EV_TABLE_OF_DEVICES", 0x0000000C: "EV_COMPACT_HASH",
    0x0000000D: "EV_IPL", 0x0000000E: "EV_IPL_PARTITION_DATA",
    0x00000010: "EV_OMIT_BOOT_DEVICE_EVENTS",
    0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
    0x80000002: "EV_EFI_VARIABLE_BOOT",
    0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
    0x80000004: "EV_EFI_BOOT_SERVICES_DRIVER",
    0x80000005: "EV_EFI_RUNTIME_SERVICES_DRIVER",
    0x80000006: "EV_EFI_GPT_EVENT", 0x80000007: "EV_EFI_ACTION",
    0x80000008: "EV_EFI_PLATFORM_FIRMWARE_BLOB",
    0x80000009: "EV_EFI_HANDOFF_TABLES",
    0x8000000A: "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
    0x8000000B: "EV_EFI_HANDOFF_TABLES2",
    0x8000000C: "EV_EFI_VARIABLE_BOOT2",
    0x80000010: "EV_EFI_HCRTM_EVENT",
    0x800000E0: "EV_EFI_VARIABLE_AUTHORITY",
    0x800000E1: "EV_EFI_SPDM_FIRMWARE_BLOB",
    0x800000E2: "EV_EFI_SPDM_FIRMWARE_CONFIG",
}


def u32(b, o):
    return int.from_bytes(b[o:o + 4], "little")


def parse(data: bytes):
    """Yield (pcr_index, event_type, {alg_id: digest}, event_data)."""
    o = 0
    # Event 0 is always the legacy-format SpecID event.
    if len(data) < 32:
        return
    pcr = u32(data, 0)
    etype = u32(data, 4)
    size = u32(data, 28)
    o = 32 + size
    yield pcr, etype, {0x0004: data[8:28]}, data[32:32 + size]

    while o + 12 <= len(data):
        pcr = u32(data, o)
        etype = u32(data, o + 4)
        count = u32(data, o + 8)
        o += 12
        digests = {}
        ok = True
        for _ in range(count):
            if o + 2 > len(data):
                ok = False
                break
            alg = int.from_bytes(data[o:o + 2], "little")
            o += 2
            if alg not in ALGS:
                ok = False
                break
            n = ALGS[alg][1]
            digests[alg] = data[o:o + n]
            o += n
        if not ok or o + 4 > len(data):
            break
        size = u32(data, o)
        o += 4
        ev = data[o:o + size]
        o += size
        yield pcr, etype, digests, ev


def main() -> int:
    bank_names = []
    for entry in ALGS.values():
        bank_names.append(entry[0])
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", type=Path)
    ap.add_argument("--bank", default="sha256", choices=bank_names)
    ap.add_argument("--max-pcr", type=int, default=7)
    ap.add_argument("--events", action="store_true")
    ap.add_argument("--data", action="store_true",
                    help="also show printable strings from the event data; "
                         "Windows encodes boot options and module names there")
    # NOTE: accepted but never applied (pre-existing behaviour, kept as-is)
    ap.add_argument("--grep", help="only show events whose data contains this "
                                   "string (case-insensitive)")
    args = ap.parse_args()

    # selected bank
    alg_id = None
    for k, v in ALGS.items():
        if v[0] == args.bank:
            alg_id = k
            break
    if alg_id is None:
        raise StopIteration
    name = ALGS[alg_id][0]
    dlen = ALGS[alg_id][1]
    ctor = ALGS[alg_id][2]

    # PCRs 17-22 reset to all-ones, the rest to zero
    pcrs = {}
    counts = {}
    for i in range(24):
        if 17 <= i and i <= 22:
            pcrs[i] = b"\xff" * dlen
        else:
            pcrs[i] = b"\x00" * dlen
        counts[i] = 0
    total = 0

    # replay every extend
    for pcr, etype, digests, ev in parse(args.log.read_bytes()):
        total += 1
        # EV_NO_ACTION is informational and never extended.
        if etype == 0x00000003 or pcr > 23:
            continue
        if alg_id not in digests:
            continue
        d = digests[alg_id]
        pcrs[pcr] = ctor(pcrs[pcr] + d).digest()
        counts[pcr] += 1
        if args.events and pcr <= args.max_pcr:
            extra = ""
            if args.data and ev:
                # readable text from the event blob: Windows writes boot options
                # and module paths as UTF-16LE, so try that, then ASCII runs
                out = []
                try:
                    u = ev.decode("utf-16-le", "ignore")
                    run = ""
                    for c in u:
                        if 32 <= ord(c) and ord(c) < 127:
                            run += c
                        else:
                            run += " "
                    for w in run.split():
                        if len(w) >= 4:
                            out.append(w)
                except Exception:
                    pass
                ascii_run = []
                cur = ""
                for by in ev:
                    if 32 <= by and by < 127:
                        cur += chr(by)
                    else:
                        if len(cur) >= 4:
                            ascii_run.append(cur)
                        cur = ""
                if len(cur) >= 4:
                    ascii_run.append(cur)
                for w in ascii_run:
                    out.append(w)
                seen = set()
                uniq = []
                for w in out:
                    if w.lower() not in seen:
                        seen.add(w.lower())
                        uniq.append(w)
                extra = "  " + " ".join(uniq)[:160]
            if etype in EVENT_TYPES:
                type_name = EVENT_TYPES[etype]
            else:
                type_name = hex(etype)
            print(f"  PCR{pcr:<2} {type_name:<34} "
                  f"{d.hex()[:32]}…{extra}")

    # summary
    print(f"log:    {args.log.name}")
    print(f"events: {total}   bank: {name}\n")
    print(f"{'PCR':<5}{'extends':>8}  value")
    for i in range(args.max_pcr + 1):
        if counts[i]:
            mark = ""
        else:
            mark = "   (never extended)"
        print(f"{i:<5}{counts[i]:>8}  {pcrs[i].hex()}{mark}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
