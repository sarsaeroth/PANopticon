#!/usr/bin/env python3
"""Scan a large memory image for expanded AES key schedules.

Why this exists in addition to findaes.py: that one walked byte offsets in pure
Python, which is fine for a 91 MB PE and hopeless for a 3-4 GB guest dump. And
the dump is exactly where the answer has to be -- an AES key schedule is built
at runtime and lives on the heap, so scanning only the carved image (which
found zero, correctly) never had a chance of finding it.

The search is sound rather than heuristic. AES key expansion is
self-verifying: for AES-128, w[i] is a fixed function of w[i-1] and w[i-4], so
a random 176-byte window satisfies even one round with probability ~2^-32. Two
consecutive rounds is proof.

Vectorised with numpy: the first-round relation is checked for EVERY offset at
once, which rejects essentially everything, and only survivors pay for a full
Python verification.

    findaes_fast.py dump.elf [--min-rounds 4]
"""
import argparse
import sys
import numpy as np

SBOX = np.frombuffer(bytes.fromhex(
    '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16'),
    dtype=np.uint8)
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d]


def rotword(w):  return w[1:] + w[:1]
def subword(w):  return bytes(int(SBOX[b]) for b in w)


def verify128(buf, off):
    """Full AES-128 expansion check. Returns number of valid round keys."""
    w = [bytes(buf[off + 4*i: off + 4*i + 4]) for i in range(4)]
    good = 0
    for i in range(4, 44):
        t = w[i-1]
        if i % 4 == 0:
            t = bytes(a ^ b for a, b in zip(subword(rotword(t)),
                                            bytes([RCON[i//4 - 1], 0, 0, 0])))
        exp = bytes(a ^ b for a, b in zip(w[i-4], t))
        act = bytes(buf[off + 4*i: off + 4*i + 4])
        if len(act) < 4 or act != exp:
            break
        w.append(act)
        good = (i - 3) // 4
    return good


def verify256(buf, off):
    w = [bytes(buf[off + 4*i: off + 4*i + 4]) for i in range(8)]
    good = 0
    for i in range(8, 60):
        t = w[i-1]
        if i % 8 == 0:
            t = bytes(a ^ b for a, b in zip(subword(rotword(t)),
                                            bytes([RCON[i//8 - 1], 0, 0, 0])))
        elif i % 8 == 4:
            t = subword(t)
        exp = bytes(a ^ b for a, b in zip(w[i-8], t))
        act = bytes(buf[off + 4*i: off + 4*i + 4])
        if len(act) < 4 or act != exp:
            break
        w.append(act)
        good = (i - 7) // 8
    return good


def candidates_128(a):
    """Offsets where w[4] == w[0] ^ SubWord(RotWord(w[3])) ^ Rcon1 holds."""
    n = a.size - 20
    if n <= 0:
        return np.empty(0, dtype=np.int64)
    # w3 = bytes [12:16], rotword -> [13,14,15,12], subword via SBOX
    t0 = SBOX[a[13:13+n]] ^ 0x01
    t1 = SBOX[a[14:14+n]]
    t2 = SBOX[a[15:15+n]]
    t3 = SBOX[a[12:12+n]]
    ok = (a[16:16+n] == (a[0:n]     ^ t0))
    ok &= (a[17:17+n] == (a[1:1+n]  ^ t1))
    ok &= (a[18:18+n] == (a[2:2+n]  ^ t2))
    ok &= (a[19:19+n] == (a[3:3+n]  ^ t3))
    return np.nonzero(ok)[0]


def candidates_256(a):
    """AES-256: w[8] = w[0] ^ SubWord(RotWord(w[7])) ^ Rcon1."""
    n = a.size - 36
    if n <= 0:
        return np.empty(0, dtype=np.int64)
    t0 = SBOX[a[29:29+n]] ^ 0x01
    t1 = SBOX[a[30:30+n]]
    t2 = SBOX[a[31:31+n]]
    t3 = SBOX[a[28:28+n]]
    ok = (a[32:32+n] == (a[0:n]    ^ t0))
    ok &= (a[33:33+n] == (a[1:1+n] ^ t1))
    ok &= (a[34:34+n] == (a[2:2+n] ^ t2))
    ok &= (a[35:35+n] == (a[3:3+n] ^ t3))
    return np.nonzero(ok)[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--min-rounds', type=int, default=4,
                    help='consecutive valid round keys required to report')
    ap.add_argument('--chunk', type=int, default=64 << 20)
    ap.add_argument('--out')
    a = ap.parse_args()

    import os
    size = os.path.getsize(a.image)
    print(f'{a.image}: {size:,} bytes', flush=True)
    found = []
    overlap = 256
    with open(a.image, 'rb') as f:
        base = 0
        prev = b''
        while True:
            blk = f.read(a.chunk)
            if not blk:
                break
            buf = prev + blk
            arr = np.frombuffer(buf, dtype=np.uint8)
            for bits, cand, verify, klen in ((128, candidates_128, verify128, 16),
                                             (256, candidates_256, verify256, 32)):
                for off in cand(arr):
                    off = int(off)
                    r = verify(buf, off)
                    if bits == 128:
                        need = a.min_rounds
                    else:
                        need = max(a.min_rounds // 2, 3)
                    if r >= need:
                        key = buf[off:off+klen]
                        pos = base - len(prev) + off
                        found.append((pos, bits, r, key))
                        print(f'  AES-{bits} schedule @ {pos:#x}  {r} round keys  '
                              f'key={key.hex()}', flush=True)
            base += len(blk)
            prev = blk[-overlap:] if len(blk) >= overlap else blk
            if (base // a.chunk) % 8 == 0:
                print(f'    ... {base/1e9:.2f} GB scanned, {len(found)} found',
                      flush=True)
    print(f'\n{len(found)} schedule(s) found')
    if a.out and found:
        with open(a.out, 'w') as fh:
            for pos, bits, r, key in found:
                fh.write(f'{pos:#x} AES-{bits} rounds={r} {key.hex()}\n')
        print(f'wrote {a.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
