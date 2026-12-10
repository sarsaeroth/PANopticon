#!/usr/bin/env python3
r"""
What each process was told by the machine, from a sysmon log with buffers
(SYSMON_BUFS), and how two runs differ.

    observe.py RUN                     list observations
    observe.py RUN_A RUN_B             diff: what changed between the runs
    observe.py RUN_A RUN_B IDENT_A.env IDENT_B.env
                                       diff, and attribute every change to
                                       the identity knobs that differ

RUN is a sysmon log (SYSMON_BUFS), a vgksteer kmon.txt (VGKSTEER_KMON), or
an artifact directory holding either or both.

An observation is one buffered call that returned STATUS_SUCCESS (socket
IOCTLs to \Device\Afd excluded):
  key   = process image, syscall number, IOCTL/FSCTL code or information
          class, and the request: the input buffer for IOCTLs/FSCTLs and
          NtQuerySystemInformationEx; nothing for NtQuerySystemInformation
          (its logged "input" is the caller's uninitialised output buffer),
          except class 0x4c, keyed on its 16-byte firmware-table header
  value = the output buffer

A byte whose output equals its input in both runs was never written by the
kernel (struct padding, unused tail of the caller's buffer): it holds the
caller's stack, ASLR'd pointers included, and is ignored by the diff.

Sources that differ on every boot whatever the machine (VOLATILE: the
kernel RNG, the process list, clocks and counters) are reported as one
count in a diff rather than byte by byte.

For kmon.txt (calls vgk makes to kernel exports) the process is "vgk.sys" and
the key is the function name plus: the class for ZwQuerySystemInformation
(and the firmware-table header for class 0x4c), the code and input for
ZwDeviceIoControlFile, otherwise the decoded string arguments (variable,
value or file names) and the input buffer. kmon records no status, so every
call that returned is an observation.

Calls with the same key are numbered in order (#1, #2, ...). In a diff each
changed observation is printed with the byte ranges that differ, so one run
per changed knob shows exactly which reads that knob reaches.

With the two runs' identity.env files, every knob whose value differs is
searched for in each changed observation, in every encoding it may take
(ASCII, UTF-16LE, ATA byte-swapped ASCII; UUIDs/GUIDs raw and mixed-endian;
MACs as bytes and text). Old values in A and new values in B are replaced by
one token per knob; an observation that is then identical is "explained" by
those knobs, and anything left over is printed as UNEXPLAINED.

Syscall numbers are the 19045 ones by default (SYSMON_NR_IOCTL etc. are not
needed for that build): 7 NtDeviceIoControlFile, 0x39 NtFsControlFile,
0x36 NtQuerySystemInformation, 0x162 NtQuerySystemInformationEx.
"""
import os
import re
import struct
import sys
import uuid

NR_DEVICE_IOCTL = 0x7
NR_FS_CONTROL = 0x39
NR_QSI = 0x36
NR_QSI_EX = 0x162
# Syscalls whose buffers SYSMON_BUFS may add (19045 numbers). Keyed by the
# name they pass (value, license value) or their information class.
NR_QUERY_VALUE_KEY = 0x17
NR_ENUM_VALUE_KEY = 0x13
NR_QUERY_LICENSE = 0x154
NR_QUERY_VOLUME = 0x49
NR_QUERY_FILE = 0x11
NR_SET_VALUE_KEY = 0x60
NR_WRITE_FILE = 0x8
SYSCALL_NAMES = {
    NR_QUERY_VALUE_KEY: 'NtQueryValueKey',
    NR_ENUM_VALUE_KEY: 'NtEnumerateValueKey',
    NR_QUERY_LICENSE: 'NtQueryLicenseValue',
    NR_QUERY_VOLUME: 'NtQueryVolumeInformationFile',
    NR_QUERY_FILE: 'NtQueryInformationFile',
    NR_SET_VALUE_KEY: 'NtSetValueKey',
    NR_WRITE_FILE: 'NtWriteFile',
}
# Only an input buffer: what the process writes. Recorded when the call succeeds.
IN_ONLY = {NR_SET_VALUE_KEY, NR_WRITE_FILE}
FIRMWARE_TABLE_CLASS = 0x4c
AFD_DEVICE_TYPE = 0x12           # \Device\Afd codes: FSCTL_AFD_BASE << 12

# what (as in the key) -> why it changes on every boot
VOLATILE = {
    'ioctl 390008': 'KSecDD IOCTL_KSEC_RNG, random bytes',
    'class 2': 'SystemPerformanceInformation, counters',
    'class 3': 'SystemTimeOfDayInformation, clock',
    'class 5': 'SystemProcessInformation, process list',
    'class 8': 'SystemProcessorPerformanceInformation, counters',
    'class 17': 'SystemInterruptInformation, counters',
    'class 3e': 'SystemExtendedHandleInformation / per-boot state',
    'class 6b': 'SystemLogicalProcessorAndGroupInformation buffer probing',
    'class 94': 'SystemProcessorIdleCycleTimeInformation, counters',
    'class b6': 'SystemMemoryUsageInformation, available/committed counters',
    'RDMSR c0000082': 'LSTAR, the kernel syscall entry (kernel ASLR)',
}
# Data a process wrote (logs, telemetry, settings): outputs, not reads, so a
# difference is reported apart from the fingerprint comparison.
WRITES = {
    'NtWriteFile', 'NtSetValueKey', 'ZwWriteFile', 'ZwSetValueKey',
}


# What t1-qemu.sh uses when identity.env leaves a knob out. Type 3/4
# manufacturer and version default, in QEMU (platform patch, fw_cfg.c
# smbios_set_defaults), to the literal "System manufacturer"/"System Version".
KNOB_DEFAULTS = {
    'BIOS_VENDOR': 'American Megatrends Inc.',
    'BIOS_VERSION': '5.17',
    'BIOS_DATE': '04/12/2024',
    'SYS_MANUFACTURER': 'System manufacturer',
    'SYS_PRODUCT': 'System Product Name',
    'SYS_VERSION': 'System Version',
    'SYS_SKU': 'SKU',
    'SYS_FAMILY': 'To be filled by O.E.M.',
    'BOARD_MANUFACTURER': '',
    'BOARD_PRODUCT': '',
    'BOARD_VERSION': '',
    'BOARD_SERIAL': '',
    'BOARD_ASSET': '',
    'CHASSIS_MANUFACTURER': 'System manufacturer',
    'CHASSIS_VERSION': 'System Version',
    'CHASSIS_SERIAL': '',
    'CHASSIS_ASSET': '',
    'CHASSIS_SKU': '',
    'PROC_MANUFACTURER': 'System manufacturer',
    'PROC_VERSION': 'System Version',
    'PROC_SOCKET': 'CPU',
    # -cpu EPYC's own CPUID values (QEMU target/i386/cpu.c).
    'CPU_MODEL_ID': 'AMD EPYC Processor',
    'CPU_FMS': '23/1/2',
    # Install-state knobs: the base image's own values (disk-vanguard-vgc3).
    'MACHINE_GUID': '2951d01b-ec57-4ebd-8145-ea965bba1242',
    'COMPUTER_NAME': 'W-',
}


def read_identity(path):
    knobs = dict(KNOB_DEFAULTS)
    for line in open(path):
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        name, value = line.split('=', 1)
        knobs[name] = value.strip('"').strip("'")
    if 'GPT_PART_GUIDS' in knobs:
        parts = knobs.pop('GPT_PART_GUIDS').split(',')
        for i in range(len(parts)):
            if parts[i]:
                knobs['GPT_PART_GUID%d' % (i + 1)] = parts[i]
    return knobs


def text_forms(text):
    forms = [text.encode('latin1'), text.encode('utf-16-le')]
    raw = text.encode('latin1')
    if len(raw) % 2 == 0:
        swapped = bytearray(raw)
        swapped[0::2] = raw[1::2]
        swapped[1::2] = raw[0::2]
        forms.append(bytes(swapped))
    return forms


def encodings(name, value):
    """Every byte string under which knob `name` = `value` may appear."""
    texts = [value]
    out = []
    if name == 'SMBIOS_UUID' or name.startswith('GPT_'):
        u = uuid.UUID(value)
        out.append(u.bytes)
        out.append(u.bytes_le)
        texts = [str(u), str(u).upper(), '{%s}' % str(u).upper()]
    elif name == 'CPU_FMS':
        family, model, stepping = [int(x) for x in value.split('/')]
        # CPUID leaf 1 EAX, as cpu_x86_cpuid builds it.
        eax = stepping | ((model & 0xf) << 4) | ((model >> 4) << 16)
        if family > 0xf:
            eax = eax | (0xf << 8) | ((family - 0xf) << 20)
        else:
            eax = eax | (family << 8)
        out.append(struct.pack('<I', eax))
        # SYSTEM_PROCESSOR_INFORMATION ProcessorLevel, ProcessorRevision.
        out.append(struct.pack('<HH', family, (model << 8) | stepping))
        texts = ['Family %d Model %d Stepping %d' % (family, model, stepping)]
    elif name == 'MAC_ADDR':
        octets = value.split(':')
        out.append(bytes.fromhex(''.join(octets)))
        texts = [value, value.upper(), '-'.join(octets).upper(), ''.join(octets).upper()]
    for t in texts:
        out.extend(text_forms(t))
    # Longest first, so a value is replaced whole before any shorter form.
    out.sort(key=len, reverse=True)
    return out


def substitute(data, knob_values):
    """Replace every encoding of every knob by a token naming the knob.

    Matches are found in the original bytes, never inside a token placed for
    an earlier knob (a value such as "CPU" would otherwise match inside
    "<CPU_MODEL_ID>"). Earlier knobs, and within a knob longer forms, win
    where matches overlap.
    """
    used = set()
    taken = bytearray(len(data))
    matches = []
    for name, forms in knob_values:
        token = ('<%s>' % name).encode()
        for form in forms:
            if len(form) < 3:
                continue
            start = data.find(form)
            while start >= 0:
                end = start + len(form)
                if not any(taken[start:end]):
                    for i in range(start, end):
                        taken[i] = 1
                    matches.append((start, end, token))
                    used.add(name)
                start = data.find(form, start + 1)
    matches.sort()
    out = b''
    pos = 0
    for start, end, token in matches:
        out = out + data[pos:start] + token
        pos = end
    out = out + data[pos:]
    return out, used


def key_value_info(info_class, value_hex):
    """KEY_VALUE_*_INFORMATION reduced to type, name and data.

    The buffer sysmon dumps is the caller's whole buffer: past the data the
    bytes are whatever was there before, and the length fields follow the
    data's length. What the registry returned is the type, the name (full and
    basic classes) and the data.
    """
    if 'unreadable' in value_hex:
        return value_hex
    try:
        b = bytes.fromhex(value_hex)
    except ValueError:
        return value_hex
    out = None
    if info_class == 0 and len(b) >= 12:
        # Basic: TitleIndex, Type, NameLength, Name
        vtype, name_len = struct.unpack_from('<II', b, 4)
        out = struct.pack('<I', vtype) + b[12:12 + name_len]
    elif info_class == 1 and len(b) >= 20:
        # Full: TitleIndex, Type, DataOffset, DataLength, NameLength, Name, ..., Data
        vtype, data_off, data_len, name_len = struct.unpack_from('<IIII', b, 4)
        out = struct.pack('<I', vtype) + b[20:20 + name_len] + b[data_off:data_off + data_len]
    elif info_class == 2 and len(b) >= 12:
        # Partial: TitleIndex, Type, DataLength, Data
        vtype, data_len = struct.unpack_from('<II', b, 4)
        out = struct.pack('<I', vtype) + b[12:12 + data_len]
    if out is None:
        return value_hex
    return out.hex()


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
            cur = {'pid': p[1], 'tid': p[2], 'nr': int(p[3], 16), 'args': p[4:], 'in': '', 'out': None,
                   'ok': False, 'strings': []}
            continue
        if cur is None:
            continue
        if p[0] in ('a1', 'a2', 'a3') and len(p) >= 3 and p[1] in ('US', 'OA'):
            cur['strings'].append(line.split(None, 2)[2].strip().replace(' ', '_'))
            continue
        if p[0] == 'R':
            if p[1] == cur['pid'] and p[2] == cur['tid'] and p[4] == '00000000':
                cur['ok'] = True
            if cur['ok'] and cur['nr'] in IN_ONLY and cur['in']:
                what = SYSCALL_NAMES[cur['nr']]
                if cur['nr'] == NR_SET_VALUE_KEY:
                    what = '%s %s' % (what, ' '.join(cur['strings']))
                base = '%s %s' % (procs.get(cur['pid'], cur['pid']), what)
                n = seen.get(base, 0) + 1
                seen[base] = n
                result['%s #%d' % (base, n)] = (cur['in'], '')
                cur = None
            continue
        if p[0] != 'B' or len(p) < 4:
            continue
        if p[1] == 'in':
            cur['in'] = p[3]
            continue
        if p[1] != 'out' or not cur['ok']:
            continue
        nr = cur['nr']
        if nr == NR_QUERY_VALUE_KEY or nr == NR_ENUM_VALUE_KEY:
            # KeyValueInformationClass is the third argument of both.
            value_hex = key_value_info(int(cur['args'][2], 16), p[3])
        else:
            value_hex = p[3]
        # FileBasicInformation (class 4): LastAccessTime (bytes 8-15) is the
        # guest clock when something last read the file during this boot.
        if nr == NR_QUERY_FILE and int(cur['args'][4], 16) & 0xffffffff == 4 and len(value_hex) >= 32:
            value_hex = value_hex[:16] + '0' * 16 + value_hex[32:]
        if nr == NR_QUERY_VALUE_KEY or nr == NR_QUERY_LICENSE:
            what = '%s %s' % (SYSCALL_NAMES[nr], ' '.join(cur['strings']))
            request = ''
        elif nr == NR_ENUM_VALUE_KEY:
            what = '%s index %s' % (SYSCALL_NAMES[nr], cur['args'][1])
            request = ''
        elif nr == NR_QUERY_VOLUME or nr == NR_QUERY_FILE:
            what = '%s class %x' % (SYSCALL_NAMES[nr], int(cur['args'][4], 16) & 0xffffffff)
            request = ''
        elif nr == NR_DEVICE_IOCTL or nr == NR_FS_CONTROL:
            code = int(cur['args'][5], 16) & 0xffffffff
            if code >> 12 == AFD_DEVICE_TYPE:
                cur = None          # socket traffic, not machine state
                continue
            what = 'ioctl %x' % code
            request = cur['in']
        elif nr == NR_QSI:
            cls = int(cur['args'][0], 16)
            what = 'class %x' % cls
            request = ''
            if cls == FIRMWARE_TABLE_CLASS:
                request = cur['in'][:32]
        elif nr == NR_QSI_EX:
            what = 'classex %x' % int(cur['args'][0], 16)
            request = cur['in']
        else:
            what = 'nr %x' % nr
            request = cur['in']
        base = '%s %s in=%s' % (procs.get(cur['pid'], cur['pid']), what, request[:96])
        if 'unreadable' in request:
            base = '%s %s in=?' % (procs.get(cur['pid'], cur['pid']), what)
        n = seen.get(base, 0) + 1
        seen[base] = n
        result['%s #%d' % (base, n)] = (value_hex, cur['in'])
        cur = None
    return result


def byte_at(data, i):
    if i < len(data):
        return data[i]
    return None


def differs(ba, bb, ia, ib, i):
    """Byte i differs between the runs and the kernel wrote it in at least one."""
    x = byte_at(ba, i)
    y = byte_at(bb, i)
    if x == y:
        return False
    if x == byte_at(ia, i) and y == byte_at(ib, i):
        return False
    return True


# Argument counts of the kmon functions: the plugin logs ten, and the slots
# past a function's own arguments are its caller's stack.
KMON_ARITY = {
    'ExGetFirmwareEnvironmentVariable': 5,
    'ZwQueryValueKey': 6,
    'ZwOpenKey': 3,
    'ZwCreateFile': 11,
    'IoCreateFileEx': 10,
    'ZwReadFile': 9,
    'ZwDeviceIoControlFile': 10,
    'ZwQuerySystemInformation': 4,
    'RtlStringFromGUID': 2,
    'BCryptHashData': 4,
    'BCryptFinishHash': 4,
    'MmGetPhysicalMemoryRanges': 0,
    'KeQueryActiveProcessorCountEx': 1,
    'ZwOpenSection': 3,
    'ZwMapViewOfSection': 10,
    'ZwQueryInformationFile': 5,
    'ZwSetValueKey': 6,
    'ZwWriteFile': 9,
    'MmGetPhysicalAddress': 1,
}
# Functions whose arguments name what is read (a key, file or variable).
# Others take data pointers that may happen to decode as text (vgk hashes
# buffers that start with printable bytes); those never become keys.
KMON_NAMED = {
    'ZwOpenSection',
    'ZwSetValueKey',
    'ExGetFirmwareEnvironmentVariable',
    'ZwQueryValueKey',
    'ZwOpenKey',
    'ZwCreateFile',
    'IoCreateFileEx',
}


# CPUID leaves whose results depend on ECX (Intel SDM / AMD APM).
CPUID_SUBLEAF_LEAVES = {4, 7, 0xb, 0xd, 0xf, 0x10, 0x12, 0x14, 0x17, 0x18, 0x1f,
                        0x8000001d, 0x80000020, 0x80000026}


HW_MAX_DISTINCT = 8


def kmon_observations(path):
    result = {}
    seen = {}
    calls = {}
    returned = []
    cur = None
    cpuid = {}
    hw = {}
    for line in open(path, errors='replace'):
        p = line.split()
        if not p:
            continue
        # C rva leaf subleaf -> eax ebx ecx edx: a CPUID in vgk's image.
        if p[0] == 'C' and len(p) == 9:
            regs = b''
            for r in p[5:9]:
                regs = regs + struct.pack('<I', int(r, 16))
            leaf = int(p[2], 16)
            sub = int(p[3], 16)
            # ECX is whatever the caller left there unless the leaf has subleaves.
            if leaf not in CPUID_SUBLEAF_LEAVES:
                sub = 0
            values = cpuid.setdefault((leaf, sub), [])
            if regs not in values:
                values.append(regs)
            continue
        # M rva msr -> edx:eax, I rva port size -> v, O rva port size <- v
        if p[0] == 'M' and len(p) == 5:
            hw.setdefault('RDMSR %s' % p[2], set()).add(p[4])
            continue
        if p[0] in ('I', 'O') and len(p) == 6:
            direction = 'IN'
            if p[0] == 'O':
                direction = 'OUT'
            hw.setdefault('%s port %s size %s' % (direction, p[2], p[3]), set()).add(p[5])
            continue
        if p[0] == 'K' and len(p) >= 4:
            args = []
            for a in p[4:]:
                args.append(int(a, 16))
            cur = {'name': p[2], 'args': args, 'strings': [], 'in': '', 'out': None}
            calls[p[1]] = cur
            continue
        if p[0] == 'R' and len(p) >= 3:
            cur = calls.pop(p[1], None)
            if cur is not None:
                cur['returned'] = True
                returned.append(cur)
            continue
        if cur is None:
            continue
        if p[0].startswith('a') and len(p) >= 3 and p[1] == '->':
            text = line.split('->', 1)[1].strip()
            arity = KMON_ARITY.get(cur['name'], 10)
            if int(p[0][1:]) > arity:
                continue
            if cur['name'] not in KMON_NAMED:
                continue
            if '"' in text:
                cur['strings'].append('%s=%s' % (p[0], text.replace(' ', '_')))
            continue
        if p[0] != 'B' or len(p) < 3:
            continue
        data = ''
        if len(p) >= 4:
            data = p[3]
        if p[1] == 'in':
            cur['in'] = data
            continue
        if p[1] == 'out' and cur.get('returned'):
            cur['out'] = data
            cur = None
    # Value: the output buffer; for calls with only an input (data vgk
    # hashes) the input; for calls with neither (opens) nothing, the key
    # holding the name.
    for call in returned:
        name = call['name']
        mask_in = ''
        value = call['out']
        request = call['in']
        if value is None:
            value = call['in']
            request = ''
        if name == 'ZwQuerySystemInformation':
            cls = call['args'][0] & 0xffffffff
            what = '%s class %x' % (name, cls)
            request = ''
            if cls == FIRMWARE_TABLE_CLASS:
                request = call['in'][:32]
            mask_in = call['in']
            if cls == MODULE_INFO_EX_CLASS and value and is_hex(value):
                value, mask_in = zero_image_bases(value, mask_in)
        elif name == 'ZwDeviceIoControlFile':
            what = '%s ioctl %x' % (name, call['args'][5] & 0xffffffff)
        else:
            what = '%s %s' % (name, ' '.join(call['strings']))
        base = 'vgk.sys %s in=%s' % (what, request[:96])
        n = seen.get(base, 0) + 1
        seen[base] = n
        if request.startswith(RSMB_REQUEST) and len(value) > 2 * RSMB_TABLE:
            smbios_observations(result, 'vgk.sys %s RSMB #%d' % (what, n), value)
            continue
        result['%s #%d' % (base, n)] = (value, mask_in)
    # CPUID: each leaf/subleaf's distinct results. The brand string spans
    # leaves 0x80000002-4, so when all three were read it is one value, up to
    # its NUL padding, in place of the three leaves.
    # RDMSR/IN/OUT: the set of distinct values; a counter (TSC, APERF)
    # takes a new value each time and is reported as such.
    for name in sorted(hw):
        values = sorted(hw[name])
        value = ' '.join(values)
        if len(values) > HW_MAX_DISTINCT:
            value = 'counter'
        result['vgk.sys %s' % name] = (value.encode().hex(), '')
    brand_leaves = (0x80000002, 0x80000003, 0x80000004)
    brand = b''
    for leaf in brand_leaves:
        values = cpuid.get((leaf, 0), [])
        if len(values) == 1:
            brand = brand + values[0]
    if len(brand) == 48:
        result['vgk.sys CPUID brand'] = (brand.rstrip(b'\0').hex(), '')
    for leaf, sub in sorted(cpuid):
        if len(brand) == 48 and leaf in brand_leaves:
            continue
        values = sorted(cpuid[(leaf, sub)])
        for i in range(len(values)):
            key = 'vgk.sys CPUID %08x/%08x #%d' % (leaf, sub, i + 1)
            result[key] = (values[i].hex(), '')
    return result


# SystemModuleInformationEx: RTL_PROCESS_MODULE_INFORMATION_EX entries
# chained by NextOffset (+0), each with ImageBase at +0x18 and the load/init
# order indexes at +0x28. Kernel ASLR moves every image base each boot; the
# rest of the entry (path, size, flags, timestamp, checksum) is compared.
MODULE_INFO_EX_CLASS = 0x4d


def zero_image_bases(value, mask):
    """Image bases zeroed and entries sorted: drivers that load in parallel
    swap places from boot to boot, so the list is compared as a set.

    mask (the caller's buffer before the call, hex) is cut at the same
    entry boundaries and put in the same order, so it still lines up with
    the value byte for byte. Returns (value, mask), both hex.
    """
    data = bytearray(bytes.fromhex(value))
    mask_data = b''
    if 'unreadable' not in mask:
        mask_data = bytes.fromhex(mask)
    entries = []
    o = 0
    while o + 0x20 <= len(data):
        step = struct.unpack_from('<H', data, o)[0]
        size = step
        if step == 0:
            size = len(data) - o
        entry = bytearray(data[o:o + size])
        entry[0x18:0x20] = bytes(8)
        # LoadOrderIndex and InitOrderIndex: positions in that same order.
        entry[0x28:0x2c] = bytes(4)
        entries.append((bytes(entry), mask_data[o:o + size]))
        if step == 0:
            break
        o = o + step
    entries.sort()
    out_value = b''
    out_mask = b''
    for entry, entry_mask in entries:
        out_value = out_value + entry
        out_mask = out_mask + entry_mask
    if not mask_data:
        return out_value.hex(), mask
    return out_value.hex(), out_mask.hex()


# SYSTEM_FIRMWARE_TABLE_INFORMATION (16 bytes: provider 'RSMB', action, id,
# buffer length) then RawSMBIOSData (8 bytes; table length at +4), then the
# structures.
RSMB_REQUEST = '424d5352'
RSMB_TABLE = 0x18


# Offsets, within each structure's formatted area, of the bytes that hold
# string numbers. A string is keyed by the field that names it, so adding a
# string (a serial that was empty) does not renumber the others, and these
# bytes are blanked in the formatted area: the strings carry their content.
# Type 3's SKU field sits after the contained elements (0x15 + n * m).
SMBIOS_STRING_FIELDS = {
    0: [0x4, 0x5, 0x8],
    1: [0x4, 0x5, 0x6, 0x7, 0x19, 0x1a],
    2: [0x4, 0x5, 0x6, 0x7, 0x8, 0xa],
    3: [0x4, 0x6, 0x7, 0x8],
    4: [0x4, 0x7, 0x10, 0x20, 0x21, 0x22],
    17: [0x10, 0x11, 0x17, 0x18, 0x19, 0x1a],
}


def smbios_observations(result, base, value):
    """One observation per SMBIOS structure's formatted area and per string.

    Diffing the table as one buffer makes every byte after a changed string
    shift; the two length fields in the headers only follow from the strings,
    so they are left out.
    """
    data = bytes.fromhex(value)
    table_len = struct.unpack_from('<I', data, 0x14)[0]
    end = min(len(data), RSMB_TABLE + table_len)
    o = RSMB_TABLE
    seen = {}
    while o + 4 <= end:
        stype = data[o]
        slen = data[o + 1]
        if slen < 4:
            break
        n = seen.get(stype, 0) + 1
        seen[stype] = n
        key = '%s type %d #%d' % (base, stype, n)
        formatted = bytearray(data[o:o + slen])
        fields = list(SMBIOS_STRING_FIELDS.get(stype, []))
        if stype == 3 and slen > 0x15:
            fields.append(0x15 + formatted[0x13] * formatted[0x14])
        names = {}
        for f in fields:
            if f < slen and formatted[f] != 0:
                names[formatted[f]] = 'field %#x' % f
                formatted[f] = 0
        # The handle is the formatted area's bytes 2-3; kept, it is part of
        # what vgk reads.
        result[key] = (bytes(formatted).hex(), '')
        s = o + slen
        index = 1
        if data[s:s + 2] == b'\0\0':
            s = s + 2
        else:
            while s < end:
                z = data.find(b'\0', s, end)
                if z < 0:
                    z = end
                name = names.get(index, 'string %d' % index)
                result['%s %s' % (key, name)] = (data[s:z].hex(), '')
                index = index + 1
                s = z + 1
                if s < end and data[s] == 0:
                    s = s + 1
                    break
        if stype == 127:
            break
        o = s


def run_observations(path):
    """All observations of a run: a log file, or an artifact directory."""
    if not os.path.isdir(path):
        first = ''
        for line in open(path, errors='replace'):
            if line.strip():
                first = line.split()[0]
                break
        if first == 'K':
            return kmon_observations(path)
        return observations(path)
    result = {}
    sysmon = os.path.join(path, 'sysmon.log')
    kmon = os.path.join(path, 'kmon.txt')
    if os.path.exists(sysmon):
        result.update(observations(sysmon))
    if os.path.exists(kmon):
        result.update(kmon_observations(kmon))
    return result


def is_hex(text):
    """A complete hex dump: not 'unreadable', not cut off mid-byte."""
    if text is None or len(text) % 2 != 0:
        return False
    try:
        bytes.fromhex(text)
    except ValueError:
        return False
    return True


def ranges_masked(a, b, i):
    """Byte i differs only as caller stack the kernel wrote in neither run."""
    ba = bytes.fromhex(a[0])
    bb = bytes.fromhex(b[0])
    ia = b''
    ib = b''
    if is_hex(a[1]):
        ia = bytes.fromhex(a[1])
    if is_hex(b[1]):
        ib = bytes.fromhex(b[1])
    return not differs(ba, bb, ia, ib, i)


def ranges(a, b):
    """Byte ranges (start, end) where observations a and b differ."""
    ba = bytes.fromhex(a[0])
    bb = bytes.fromhex(b[0])
    ia = b''
    ib = b''
    if is_hex(a[1]):
        ia = bytes.fromhex(a[1])
    if is_hex(b[1]):
        ib = bytes.fromhex(b[1])
    out = []
    n = max(len(ba), len(bb))
    i = 0
    while i < n:
        if not differs(ba, bb, ia, ib, i):
            i = i + 1
            continue
        j = i
        while j < n and differs(ba, bb, ia, ib, j):
            j = j + 1
        out.append((i, j))
        i = j
    return out


def shared_value_tokens(knobs, values):
    """(name, forms) pairs merged per value: one entry per distinct value,
    named after every knob that holds it on this side."""
    by_value = {}
    order = []
    for name, forms in knobs:
        value = values.get(name)
        if value not in by_value:
            by_value[value] = [[], forms]
            order.append(value)
        by_value[value][0].append(name)
    result = []
    for value in order:
        names, forms = by_value[value]
        result.append(('|'.join(sorted(names)), forms))
    return result


TOKEN = re.compile(rb'<([A-Z0-9_|]+)>')


def tokens_match(sa, sb):
    """The knobs that explain sa -> sb, or None.

    Both must be the same once each token is set aside, and each pair of
    tokens at the same place must share a knob; the shared knobs are the
    explanation.
    """
    pieces_a = TOKEN.split(sa)
    pieces_b = TOKEN.split(sb)
    if len(pieces_a) != len(pieces_b):
        return None
    explained = set()
    for i in range(len(pieces_a)):
        if i % 2 == 0:
            if pieces_a[i] != pieces_b[i]:
                return None
            continue
        knobs_a = set(pieces_a[i].decode().split('|'))
        knobs_b = set(pieces_b[i].decode().split('|'))
        common = knobs_a & knobs_b
        if not common:
            return None
        explained = explained | common
    return explained


def pair_by_content(a, b):
    """Renumber repeated calls so equal contents share a key.

    vgk reads and hashes the loaded drivers one after another, and the
    driver load order varies between boots: the same buffers arrive under
    other call numbers. Within each call (the key without its #N), values
    present in both runs are matched first; the rest keep their order and
    are compared positionally. Returns how many keys moved.
    """
    groups_a = {}
    groups_b = {}
    for obs, groups in ((a, groups_a), (b, groups_b)):
        for k in obs:
            base, hash_sign, n = k.rpartition(' #')
            if not hash_sign or not n.isdigit():
                continue
            groups.setdefault(base, []).append((int(n), k))
    moved = 0
    for base in groups_a:
        if base not in groups_b:
            continue
        ka = sorted(groups_a[base])
        kb = sorted(groups_b[base])
        unmatched_b = {}
        for n, k in kb:
            unmatched_b.setdefault(b[k][0], []).append(k)
        pairs = []
        rest_a = []
        for n, k in ka:
            candidates = unmatched_b.get(a[k][0])
            if candidates:
                pairs.append((k, candidates.pop(0)))
            else:
                rest_a.append(k)
        paired_b = set()
        for ka_key, kb_key in pairs:
            paired_b.add(kb_key)
        rest_b = []
        for n, k in kb:
            if k not in paired_b:
                rest_b.append(k)
        # New keys: matched pairs first, then the leftovers in call order.
        values_a = {}
        values_b = {}
        index = 0
        for ka_key, kb_key in pairs:
            index = index + 1
            key = '%s #%d' % (base, index)
            if ka_key != kb_key:
                moved = moved + 1
            values_a[key] = a.pop(ka_key)
            values_b[key] = b.pop(kb_key)
        for i in range(max(len(rest_a), len(rest_b))):
            index = index + 1
            key = '%s #%d' % (base, index)
            if i < len(rest_a):
                values_a[key] = a.pop(rest_a[i])
            if i < len(rest_b):
                values_b[key] = b.pop(rest_b[i])
        a.update(values_a)
        b.update(values_b)
    return moved


def main():
    argv = sys.argv
    old_knobs = []
    new_knobs = []
    if len(argv) == 5:
        ka = read_identity(argv[3])
        kb = read_identity(argv[4])
        for name in sorted(set(ka) | set(kb)):
            if ka.get(name) == kb.get(name):
                continue
            if name not in ka or name not in kb:
                print('warning: %s is set in only one identity; its old value cannot be matched' % name)
            if name in ka:
                old_knobs.append((name, encodings(name, ka[name])))
            if name in kb:
                new_knobs.append((name, encodings(name, kb[name])))
        names = set()
        for name, forms in old_knobs + new_knobs:
            names.add(name)
        print('knobs changed: %s' % ' '.join(sorted(names)))
        # Knobs that hold the same value on one side (board, chassis and
        # system manufacturer are often one string) cannot be told apart
        # there: that side substitutes the value once, under a token naming
        # all of them. A changed field is then attributed to the knobs its
        # old and new tokens have in common (tokens_match).
        old_knobs = shared_value_tokens(old_knobs, ka)
        new_knobs = shared_value_tokens(new_knobs, kb)
        argv = argv[:3]
    if len(argv) == 2:
        obs = run_observations(argv[1])
        for k in sorted(obs):
            print('%s -> %d bytes %s' % (k, len(obs[k][0]) // 2, obs[k][0][:96]))
        return
    if len(argv) != 3:
        sys.exit(__doc__)
    a = run_observations(argv[1])
    b = run_observations(argv[2])
    reordered = pair_by_content(a, b)
    same = 0
    untouched = 0
    volatile = {}
    written = {}
    unreadable = 0
    for k in sorted(set(a) | set(b)):
        if k not in a or k not in b:
            side = 'B'
            obs = b
            knobs = new_knobs
            if k not in b:
                side = 'A'
                obs = a
                knobs = old_knobs
            held = ''
            if knobs:
                try:
                    data = bytes.fromhex(obs[k][0])
                except ValueError:
                    # A log still being written ends mid-line.
                    data = b''
                rest, used = substitute(data, knobs)
                if used:
                    held = ' (holds %s)' % ' '.join(sorted(used))
            print('only %s: %s%s' % (side, k, held))
            continue
        if a[k][0] == b[k][0]:
            same = same + 1
            continue
        words = k.split()
        if words[1] in WRITES:
            written[words[1]] = written.get(words[1], 0) + 1
            continue
        what = ' '.join(words[1:3])
        if words[1] == 'ZwQuerySystemInformation' or words[1] == 'ZwDeviceIoControlFile':
            what = ' '.join(words[2:4])
        if what in VOLATILE:
            volatile[what] = volatile.get(what, 0) + 1
            continue
        if not is_hex(a[k][0]) or not is_hex(b[k][0]):
            # sysmon could not read the buffer in one run, or the log ends
            # mid-line: there are no bytes to compare.
            print('unreadable: %s (%s -> %s)' % (k, a[k][0][:40], b[k][0][:40]))
            unreadable = unreadable + 1
            continue
        changed = ranges(a[k], b[k])
        if not changed:
            untouched = untouched + 1
            continue
        ba = bytes.fromhex(a[k][0])
        bb = bytes.fromhex(b[k][0])
        if old_knobs or new_knobs:
            # Blank the bytes the kernel wrote in neither run, then
            # substitute the knob values and see what is left.
            ma = bytearray(ba)
            mb = bytearray(bb)
            for i in range(max(len(ba), len(bb))):
                if i < len(ba) and i < len(bb) and not differs(ba, bb, b'', b'', i):
                    continue
                if i < len(ba) and i < len(bb) and ranges_masked(a[k], b[k], i):
                    ma[i] = 0
                    mb[i] = 0
            sa, used_a = substitute(bytes(ma), old_knobs)
            sb, used_b = substitute(bytes(mb), new_knobs)
            used = sorted(used_a | used_b)
            common = tokens_match(sa, sb)
            if common:
                print('explained: %s by %s' % (k, ' '.join(sorted(common))))
                continue
            print('UNEXPLAINED: %s (knobs found: %s)' % (k, ' '.join(used) or 'none'))
            for start, end in ranges((sa.hex(), ''), (sb.hex(), '')):
                print('    [%#x:%#x] %s -> %s' % (start, end, sa[start:end].hex(), sb[start:end].hex()))
            continue
        print('changed: %s' % k)
        for start, end in changed:
            print('    [%#x:%#x] %s -> %s' % (start, end, ba[start:end].hex(), bb[start:end].hex()))
    for what in sorted(volatile):
        print('volatile: %s changed %d times (%s)' % (what, volatile[what], VOLATILE[what]))
    for name in sorted(written):
        print('written: %s data differs in %d calls (what the process wrote, not a read)' % (name, written[name]))
    if unreadable:
        print('%d observations could not be compared (unreadable in one run)' % unreadable)
    print('%d observations differ only in order (same contents at other call numbers)' % reordered)
    print('%d observations differ only in bytes the kernel did not write' % untouched)
    print('%d observations identical' % same)


if __name__ == '__main__':
    main()
