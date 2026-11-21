#!/usr/bin/env python3
"""
Syscall number -> name table from a guest's ntdll.dll and win32u.dll.

    sysnames.py ntdll.dll [win32u.dll ...] > sysnames.tsv

Each exported Nt*/NtUser*/NtGdi* stub starts `mov r10, rcx; mov eax, N`
(4c 8b d1 b8 N N 00 00), so the number is read straight from the code.
Copy the DLLs out of the guest's System32 with tools/qcow2_ntfs_get.py: the
numbers change with every Windows build.
"""
import struct
import sys


def exports(data):
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    optsz = struct.unpack_from('<H', data, pe + 20)[0]
    sections = []
    for i in range(nsec):
        o = pe + 24 + optsz + 40 * i
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', data, o + 8)
        sections.append((va, max(vsize, rawsize), rawptr))

    def off(rva):
        for va, size, rawptr in sections:
            if va <= rva < va + size:
                return rva - va + rawptr
        return None

    exp_rva = struct.unpack_from('<I', data, pe + 24 + 112)[0]
    e = off(exp_rva)
    nfun, nname, afun, aname, aord = struct.unpack_from('<IIIII', data, e + 20)
    result = []
    for i in range(nname):
        name_rva = struct.unpack_from('<I', data, off(aname) + 4 * i)[0]
        no = off(name_rva)
        name = data[no:data.find(b'\0', no)].decode('latin1')
        ordinal = struct.unpack_from('<H', data, off(aord) + 2 * i)[0]
        fun_rva = struct.unpack_from('<I', data, off(afun) + 4 * ordinal)[0]
        result.append((name, off(fun_rva)))
    return result


def main():
    table = {}
    for path in sys.argv[1:]:
        data = open(path, 'rb').read()
        for name, fo in exports(data):
            if fo is None or not name.startswith('Nt'):
                continue
            stub = data[fo:fo + 8]
            if stub[:4] != b'\x4c\x8b\xd1\xb8':
                continue
            nr = struct.unpack_from('<I', stub, 4)[0]
            table[nr] = name
    for nr in sorted(table):
        print('%x\t%s' % (nr, table[nr]))


if __name__ == '__main__':
    main()
