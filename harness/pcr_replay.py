#!/usr/bin/env python3
"""Reconstruct PCR values by replaying the TPM command stream from a swtpm log.

Why derive rather than ask the guest: the analysis guest has no network by
design, so there is no channel to run tpm2_pcrread over. More importantly, this
is the T1 journaling problem in miniature. Every TPM command crossing the swtpm
socket is a non-deterministic input that rr2 would have to record; parsing that
same stream and deriving the resulting state proves the stream carries enough
information to reconstruct the TPM's contribution to guest state. If PCRs can be
rebuilt from the log alone, they can be rebuilt from a journal.

PCR extension is defined as  PCR_new = H(PCR_old || digest)  per bank, with all
PCRs starting at zero (locality 0 PCRs 0-15 reset to 0x00.. on TPM2_Startup).

Usage:
    pcr_replay.py SWTPM_LOG [--bank sha256] [--max-pcr 7] [--events]
"""

import argparse
import hashlib
import re
import sys
from pathlib import Path

# TPM_ALG_ID -> (name, digest length, hashlib constructor)
ALGS = {
    0x0004: ("sha1", 20, hashlib.sha1),
    0x000B: ("sha256", 32, hashlib.sha256),
    0x000C: ("sha384", 48, hashlib.sha384),
    0x000D: ("sha512", 64, hashlib.sha512),
}

CC_PCR_EXTEND = 0x00000182
CC_PCR_READ = 0x0000017E
CC_PCR_EVENT = 0x0000013C
CC_STARTUP = 0x00000144

HEXLINE = re.compile(r"^\s*((?:[0-9A-Fa-f]{2}\s+)+)$")
IOREAD = re.compile(r"SWTPM_IO_Read:\s+length\s+(\d+)")


def parse_commands(log: Path):
    """Yield raw command buffers the host sent to the TPM."""
    buf, want, collecting = bytearray(), 0, False
    for line in log.read_text(errors="replace").splitlines():
        m = IOREAD.search(line)
        if m:
            if collecting and buf:
                yield bytes(buf)
            buf, want, collecting = bytearray(), int(m.group(1)), True
            continue
        if not collecting:
            continue
        h = HEXLINE.match(line)
        if h:
            buf.extend(bytes.fromhex(h.group(1).replace(" ", "")))
            if len(buf) >= want:
                yield bytes(buf[:want])
                buf, collecting = bytearray(), False
        else:
            if buf:
                yield bytes(buf)
            buf, collecting = bytearray(), False
    if collecting and buf:
        yield bytes(buf)


def parse_exchanges(log: Path):
    """Yield (command, response) pairs in order.

    swtpm logs the host->TPM buffer as SWTPM_IO_Read and the TPM->host buffer as
    SWTPM_IO_Write, so a command and its reply are adjacent in the file.
    """
    lines = log.read_text(errors="replace").splitlines()
    i, n = 0, len(lines)

    def grab(j):
        out = bytearray()
        while j < n:
            h = HEXLINE.match(lines[j])
            if not h:
                break
            out.extend(bytes.fromhex(h.group(1).replace(" ", "")))
            j += 1
        return bytes(out), j

    while i < n:
        if "SWTPM_IO_Read" in lines[i]:
            cmd, j = grab(i + 1)
            while j < n and "SWTPM_IO_Write" not in lines[j]:
                if "SWTPM_IO_Read" in lines[j]:
                    break
                j += 1
            resp = b""
            if j < n and "SWTPM_IO_Write" in lines[j]:
                resp, j = grab(j + 1)
            yield cmd, resp
            i = j
            continue
        i += 1


def parse_pcr_read_response(resp: bytes):
    """(alg_id, digest) list from a TPM2_PCR_Read response, in selection order."""
    if len(resp) < 10 or u32(resp, 6) != 0:
        return []
    o = 10 + 4                                  # skip pcrUpdateCounter
    sel_count = u32(resp, o); o += 4
    algs = []
    for _ in range(sel_count):
        if o + 3 > len(resp):
            return []
        alg = u16(resp, o); o += 2
        size_of_select = resp[o]; o += 1
        select = resp[o:o + size_of_select]; o += size_of_select
        idx = [b * 8 + bit for b, byte in enumerate(select) for bit in range(8)
               if byte & (1 << bit)]
        algs.append((alg, idx))
    if o + 4 > len(resp):
        return []
    val_count = u32(resp, o); o += 4
    values = []
    for _ in range(val_count):
        if o + 2 > len(resp):
            break
        size = u16(resp, o); o += 2
        values.append(resp[o:o + size]); o += size
    out = []
    vi = 0
    for alg, idx in algs:
        for pcr in idx:
            if vi < len(values):
                out.append((alg, pcr, values[vi])); vi += 1
    return out


def u16(b, o):
    return int.from_bytes(b[o:o + 2], "big")


def u32(b, o):
    return int.from_bytes(b[o:o + 4], "big")


def parse_extend(cmd: bytes):
    """(pcr_index, [(alg_id, digest), ...]) for a TPM2_PCR_Extend, else None."""
    if len(cmd) < 10 or u32(cmd, 6) != CC_PCR_EXTEND:
        return None
    pcr = u32(cmd, 10)
    auth_size = u32(cmd, 14)
    o = 18 + auth_size                      # skip the authorization area
    if o + 4 > len(cmd):
        return None
    count = u32(cmd, o)
    o += 4
    digests = []
    for _ in range(count):
        if o + 2 > len(cmd):
            break
        alg = u16(cmd, o)
        o += 2
        if alg not in ALGS:
            break                            # unknown bank: cannot size it, stop
        n = ALGS[alg][1]
        digests.append((alg, cmd[o:o + n]))
        o += n
    return pcr, digests


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", type=Path)
    ap.add_argument("--bank", default="sha256", choices=[a[0] for a in ALGS.values()])
    ap.add_argument("--max-pcr", type=int, default=7)
    ap.add_argument("--events", action="store_true",
                    help="list every extend in order, not just final values")
    args = ap.parse_args()

    alg_id = next(k for k, v in ALGS.items() if v[0] == args.bank)
    name, dlen, ctor = ALGS[alg_id]

    # PC Client Platform TPM Profile reset values: PCRs 0-16 and 23 reset to
    # zero; 17-22 reset to 0xFF because only a locality-4 DRTM event may reset
    # them, and a static-root-of-trust boot never touches them.
    def reset_value(i: int) -> bytes:
        return (b"\xff" if 17 <= i <= 22 else b"\x00") * dlen

    pcrs = {i: reset_value(i) for i in range(24)}
    counts = {i: 0 for i in range(24)}
    startups = 0
    total_cmds = extends = 0

    checked = mismatched = 0
    for cmd, resp in parse_exchanges(args.log):
        total_cmds += 1
        if len(cmd) >= 10 and u32(cmd, 6) == CC_PCR_READ and resp:
            # Independent check: compare our replayed state against what the TPM
            # itself reported, at the moment it reported it.
            for a, pcr, val in parse_pcr_read_response(resp):
                if a != alg_id or pcr > 23:
                    continue
                checked += 1
                if val != pcrs[pcr]:
                    mismatched += 1
                    if mismatched <= 5:
                        print(f"  MISMATCH PCR{pcr}: tpm={val.hex()} replay={pcrs[pcr].hex()}")
            continue
        if len(cmd) >= 10 and u32(cmd, 6) == CC_STARTUP:
            startups += 1
            # TPM2_Startup(CLEAR) resets PCRs 0-16 to zero. A boot cycle in the
            # log is exactly this: without honouring it, extends from an earlier
            # boot leak into the next one and every value after the first reboot
            # is wrong. TPM_SU_CLEAR = 0x0000, TPM_SU_STATE = 0x0001.
            su = u16(cmd, 10) if len(cmd) >= 12 else 0
            if su == 0x0000:
                for i in range(24):
                    pcrs[i] = reset_value(i)
                    counts[i] = 0
            continue
        p = parse_extend(cmd)
        if not p:
            continue
        extends += 1
        pcr, digests = p
        for a, d in digests:
            if a != alg_id or pcr > 23:
                continue
            pcrs[pcr] = ctor(pcrs[pcr] + d).digest()
            counts[pcr] += 1
            if args.events:
                print(f"  PCR{pcr:<2} += {d.hex()}  -> {pcrs[pcr].hex()}")

    if checked:
        status = "ALL MATCH" if not mismatched else f"{mismatched} MISMATCHED"
        print(f"verification: {checked} PCR_Read values cross-checked against "
              f"the TPM's own responses -> {status}\n")
    print(f"log:      {args.log}")
    print(f"commands: {total_cmds}   extends: {extends}   startups: {startups}")
    print(f"bank:     {name}\n")
    print(f"{'PCR':<5}{'extends':>8}  value")
    for i in range(args.max_pcr + 1):
        mark = "" if counts[i] else "   (never extended)"
        print(f"{i:<5}{counts[i]:>8}  {pcrs[i].hex()}{mark}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
