#!/usr/bin/env python3
"""Rebuild a PE in memory layout, with pages taken from runtime image dumps.

    memlayout_pe.py BASE.sys -o OUT.sys [--overlay DUMP.bin ...] [--take SEC ...] [--exec SEC ...]

A driver can execute code it writes at runtime into sections that are data on
disk -- often into the uninitialised tail of a section, past SizeOfRawData,
where the file has no bytes to patch. So the output is laid out like the mapped
image: every section's PointerToRawData equals its VirtualAddress and
SizeOfRawData covers its whole VirtualSize. Static tools (angr, capstone,
pefile) then see exactly what was in memory.

Each DUMP is an RVA-indexed image (offset 0 = image base, length SizeOfImage),
such as a guest image dump taken at a chosen moment. Overlays are applied in
order, page by page: a 4 KB page is replaced only when the dump's page is not
all zero, so unmapped pages in a dump never erase bytes we already have.
--take limits overlays to the named sections (default: every section).
--exec marks the named sections executable code.

Absolute addresses in dumped pages carry the runtime base, not ImageBase; this
tool does not undo relocations.
"""
import argparse
import sys

import pefile

PAGE = 0x1000
SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('base')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--overlay', action='append', default=[])
    ap.add_argument('--take', action='append', default=[])
    ap.add_argument('--exec', dest='exec_sections', action='append', default=[])
    a = ap.parse_args()

    pe = pefile.PE(a.base)
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
    section_alignment = pe.OPTIONAL_HEADER.SectionAlignment

    # the base image as mapped, padded to SizeOfImage
    image = bytearray(pe.get_memory_mapped_image())
    if len(image) < size_of_image:
        image.extend(bytes(size_of_image - len(image)))
    del image[size_of_image:]

    # section extents in RVA space, for --take, --exec and the report. The end is
    # rounded up to SectionAlignment: the slack past VirtualSize is mapped memory,
    # and code written at runtime can run there too.
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('latin1')
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if hi % section_alignment:
            hi += section_alignment - hi % section_alignment
        if hi > size_of_image:
            hi = size_of_image
        sections.append((name, lo, hi, s))
    known = set()
    for name, _lo, _hi, _s in sections:
        known.add(name)
    for name in a.take + a.exec_sections:
        if name not in known:
            sys.exit(f'no section named {name!r} in {a.base}')

    # overlay the dumps, page by page
    base_image = bytes(image)
    for dump_path in a.overlay:
        with open(dump_path, 'rb') as f:
            dump = f.read()
        if len(dump) != size_of_image:
            print(f'warning: {dump_path} is {len(dump):#x} bytes, SizeOfImage is {size_of_image:#x}',
                  file=sys.stderr)
        taken_per_section = {}
        for name, lo, hi, _s in sections:
            if a.take and name not in a.take:
                continue
            taken = 0
            page = lo - (lo % PAGE)
            while page < hi and page < len(dump):
                end = min(page + PAGE, hi, len(dump), size_of_image)
                start = max(page, lo)
                chunk = dump[start:end]
                if chunk.count(0) != len(chunk):
                    image[start:end] = chunk
                    taken += 1
                page += PAGE
            taken_per_section[name] = taken
        print(f'{dump_path}:')
        for name, lo, hi, _s in sections:
            if name in taken_per_section:
                total_pages = (hi - lo + PAGE - 1) // PAGE
                print(f'  {name or "(unnamed)":9s} {taken_per_section[name]:6d}/{total_pages:<6d} pages taken')

    # A data directory (exports, exceptions, IAT, ...) whose bytes an overlay
    # changed no longer describes what is there -- a driver can reuse that
    # memory for code once loaded -- and loaders choke on the garbage sizes.
    # Drop such entries rather than hand static tools a corrupt table.
    for index, entry in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if entry.VirtualAddress == 0 or entry.Size == 0:
            continue
        lo = entry.VirtualAddress
        hi = lo + entry.Size
        if hi > size_of_image:
            continue
        if image[lo:hi] == base_image[lo:hi]:
            continue
        print(f'  dropped data directory {index} ({entry.name}) at {lo:#x}+{entry.Size:#x}: '
              f'overlay changed its bytes')
        entry.VirtualAddress = 0
        entry.Size = 0

    # headers: file layout = memory layout
    pe.OPTIONAL_HEADER.FileAlignment = section_alignment
    for name, lo, hi, s in sections:
        s.PointerToRawData = lo
        raw = s.Misc_VirtualSize
        if raw % section_alignment:
            raw += section_alignment - raw % section_alignment
        if lo + raw > size_of_image:
            raw = size_of_image - lo
        s.SizeOfRawData = raw
        if name in a.exec_sections:
            s.Characteristics = s.Characteristics | SCN_CNT_CODE | SCN_MEM_EXECUTE
    header_bytes = pe.write()[:pe.OPTIONAL_HEADER.SizeOfHeaders]
    image[:len(header_bytes)] = header_bytes

    with open(a.out, 'wb') as f:
        f.write(image)
    print(f'wrote {a.out} ({len(image):#x} bytes, memory layout)')


if __name__ == '__main__':
    main()
