#!/usr/bin/env python3
"""
Find unpacked vgc/vgm images in a guest memory dump and carve their plaintext.

The on-disk sections are ciphertext (flat H 7.94-7.97), so the test for success
is not "did we find the image" but "does what we found differ from the file".
A carve that matches the file byte for byte has recovered nothing.

    find_unpacked.py vgc-runtime.elf
"""
import argparse, mmap, os, struct, sys

import pefile

TARGETS = {
    'vgc.exe': 0x6a72ae4c,
    'vgm.exe': 0x6a72af83,
    'vgk.sys': 0x6a72aebb,
}
CORPUS = 'vanguard/binaries/2026-08-04'


def headers(mm, ts):
    """Every PE header in the dump whose TimeDateStamp matches."""
    needle = struct.pack('<I', ts)
    out, pos = [], 0
    while True:
        i = mm.find(needle, pos)
        if i < 0:
            return out
        pos = i + 1
        h = i - 8
        if h >= 0 and mm[h:h + 4] == b'PE\x00\x00':
            out.append(h)


def parse(mm, h):
    opt = h + 24
    magic = struct.unpack('<H', mm[opt:opt + 2])[0]
    if magic != 0x20b:
        return None
    nsec = struct.unpack('<H', mm[h + 6:h + 8])[0]
    optsz = struct.unpack('<H', mm[h + 20:h + 22])[0]
    ib = struct.unpack('<Q', mm[opt + 24:opt + 32])[0]
    soi = struct.unpack('<I', mm[opt + 56:opt + 60])[0]
    secs = []
    base = opt + optsz
    for i in range(nsec):
        e = base + i * 40
        nm = mm[e:e + 8].rstrip(b'\x00').decode('latin1', 'replace')
        vs, va, rs, rp = struct.unpack('<IIII', mm[e + 8:e + 24])
        secs.append((nm, va, vs))
    return {'imagebase': ib, 'sizeofimage': soi, 'sections': secs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dump')
    ap.add_argument('--out', default='harness/state/artifacts/unpacked')
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    f = open(a.dump, 'rb')
    mm = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
    print(f'{a.dump}: {os.path.getsize(a.dump):,} bytes')
    print('  (header detection only -- carving section content requires '
          'page-table\n   translation, e.g. Volatility on this dump)')

    for name, ts in TARGETS.items():
        hs = headers(mm, ts)
        print(f'\n{name}: {len(hs)} PE header(s) with ts {ts:#x}')
        if not hs:
            continue
        try:
            disk = pefile.PE(os.path.join(CORPUS, name), fast_load=True)
            on_disk = {s.Name.rstrip(b'\x00').decode('latin1'): s.get_data()
                       for s in disk.sections}
        except Exception:
            on_disk = {}
        for h in hs[:6]:
            info = parse(mm, h)
            if not info:
                continue
            print(f'  @{h:#x} ImageBase={info["imagebase"]:#x} '
                  f'SizeOfImage={info["sizeofimage"]:#x}')
            # Report the section table only. Do NOT compare mm[h+va] against
            # the file: physical memory is not contiguous with virtual, so that
            # offset does not point at the section content, and any "differs
            # from file" it produced would be an artifact of reading unrelated
            # physical pages -- not evidence of unpacking.
            #
            # Carving the real content needs page-table translation. Volatility
            # reads these dumps natively (Elf64Layer) and is the right tool for
            # it; this script's job is to establish that the image is RESIDENT
            # and where its header sits.
            for nm, va, vs in info['sections']:
                if nm in ('.text', '.grfn1', '.data', '.pdata'):
                    print(f'      {nm:8s} rva={va:#x} vsize={vs:#x}')
    mm.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
