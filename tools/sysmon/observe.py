#!/usr/bin/env python3
r"""
What each process was told by the machine, from a sysmon log with buffers
(SYSMON_BUFS), and how two runs differ.

    observe.py RUN.log                 list observations
    observe.py RUN_A.log RUN_B.log     diff: what changed between the runs

An observation is one buffered call that returned STATUS_SUCCESS (socket
IOCTLs to \Device\Afd excluded):
  key   = process image, syscall number, IOCTL/FSCTL code or information
          class, and the request (input buffer; for NtQuerySystemInformation
          class 0x4c only its 16-byte header, since the rest of the input is
          the caller's uninitialised output buffer)
  value = the output buffer

Calls with the same key are numbered in order (#1, #2, ...). In a diff each
changed observation is printed with the byte ranges that differ, so one run
per changed knob shows exactly which reads that knob reaches.

Syscall numbers are the 19045 ones by default (SYSMON_NR_IOCTL etc. are not
needed for that build): 7 NtDeviceIoControlFile, 0x39 NtFsControlFile,
0x36 NtQuerySystemInformation, 0x162 NtQuerySystemInformationEx.
"""
import sys

NR_DEVICE_IOCTL = 0x7
NR_FS_CONTROL = 0x39
NR_QSI = 0x36
NR_QSI_EX = 0x162
FIRMWARE_TABLE_CLASS = 0x4c
AFD_DEVICE_TYPE = 0x12           # \Device\Afd codes: FSCTL_AFD_BASE << 12


def observations(path):
    procs = {}
    seen = {}
    result = {}
    cur = None
    for line in open(path, errors='replace'):
        p = line.split()
        if not p:
            continue
        if p[0] == 'P':
            procs[p[1]] = line.split(None, 2)[2].strip().split('\\')[-1].lower()
            continue
        if p[0] == 'C':
            cur = {'pid': p[1], 'tid': p[2], 'nr': int(p[3], 16), 'args': p[4:], 'in': '', 'out': None, 'ok': False}
            continue
        if cur is None:
            continue
        if p[0] == 'R':
            if p[1] == cur['pid'] and p[2] == cur['tid'] and p[4] == '00000000':
                cur['ok'] = True
            continue
        if p[0] != 'B' or len(p) < 4:
            continue
        if p[1] == 'in':
            cur['in'] = p[3]
            continue
        if p[1] != 'out' or not cur['ok']:
            continue
        nr = cur['nr']
        if nr == NR_DEVICE_IOCTL or nr == NR_FS_CONTROL:
            code = int(cur['args'][5], 16) & 0xffffffff
            if code >> 12 == AFD_DEVICE_TYPE:
                cur = None          # socket traffic, not machine state
                continue
            what = 'ioctl %x' % code
            request = cur['in']
        elif nr == NR_QSI or nr == NR_QSI_EX:
            cls = int(cur['args'][0], 16)
            what = 'class %x' % cls
            request = cur['in']
            if cls == FIRMWARE_TABLE_CLASS:
                request = cur['in'][:32]
        else:
            what = 'nr %x' % nr
            request = cur['in']
        base = '%s %s in=%s' % (procs.get(cur['pid'], cur['pid']), what, request[:96])
        n = seen.get(base, 0) + 1
        seen[base] = n
        result['%s #%d' % (base, n)] = p[3]
        cur = None
    return result


def ranges(a, b):
    """Byte ranges (start, end) where hex strings a and b differ."""
    ba = bytes.fromhex(a)
    bb = bytes.fromhex(b)
    out = []
    n = max(len(ba), len(bb))
    i = 0
    while i < n:
        x = ba[i] if i < len(ba) else None
        y = bb[i] if i < len(bb) else None
        if x == y:
            i = i + 1
            continue
        j = i
        while j < n:
            x = ba[j] if j < len(ba) else None
            y = bb[j] if j < len(bb) else None
            if x == y:
                break
            j = j + 1
        out.append((i, j))
        i = j
    return out


def main():
    if len(sys.argv) == 2:
        obs = observations(sys.argv[1])
        for k in sorted(obs):
            print('%s -> %d bytes %s' % (k, len(obs[k]) // 2, obs[k][:96]))
        return
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    a = observations(sys.argv[1])
    b = observations(sys.argv[2])
    same = 0
    for k in sorted(set(a) | set(b)):
        if k not in a:
            print('only B: %s' % k)
            continue
        if k not in b:
            print('only A: %s' % k)
            continue
        if a[k] == b[k]:
            same = same + 1
            continue
        print('changed: %s' % k)
        ba = bytes.fromhex(a[k])
        bb = bytes.fromhex(b[k])
        for start, end in ranges(a[k], b[k]):
            print('    [%#x:%#x] %s -> %s' % (start, end, ba[start:end].hex(), bb[start:end].hex()))
    print('%d observations identical' % same)


if __name__ == '__main__':
    main()
