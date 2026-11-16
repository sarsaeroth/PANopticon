#!/usr/bin/env python3
"""Locate AES key schedules in a memory image by verifying the expansion.

Vanguard's log files are AES-ECB encrypted -- identified from block structure,
not strings: at a 16-byte block size the carved vgc log has 169 distinct blocks
in 275, with two blocks repeating 10 times each. Identical plaintext encrypting
to identical ciphertext is the ECB signature.

An expanded AES key is self-verifying, which is what makes this search sound
rather than heuristic. For AES-128 the schedule is 11 round keys of 16 bytes;
each word w[i] is derived from w[i-1] and w[i-4] by a fixed rule. A random
176-byte window satisfies that rule with probability around 2^-32 per word, so
a full match is the real thing.

    findaes.py image.bin [--min-rounds 10]
"""
import argparse
import sys

SBOX = bytes.fromhex(
    '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16')
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d]


def rotword(w):  return w[1:] + w[:1]
def subword(w):  return bytes(SBOX[b] for b in w)


def check128(buf, off):
    """Return number of consecutive valid AES-128 round keys at off."""
    w = [buf[off + 4*i: off + 4*i + 4] for i in range(4)]
    good = 0
    for i in range(4, 44):
        t = w[i-1]
        if i % 4 == 0:
            t = bytes(a ^ b for a, b in zip(subword(rotword(t)),
                                            bytes([RCON[i//4 - 1], 0, 0, 0])))
        exp = bytes(a ^ b for a, b in zip(w[i-4], t))
        act = buf[off + 4*i: off + 4*i + 4]
        if len(act) < 4 or act != exp:
            break
        w.append(act)
        good = (i - 3) // 4
    return good


def check256(buf, off):
    w = [buf[off + 4*i: off + 4*i + 4] for i in range(8)]
    good = 0
    for i in range(8, 60):
        t = w[i-1]
        if i % 8 == 0:
            t = bytes(a ^ b for a, b in zip(subword(rotword(t)),
                                            bytes([RCON[i//8 - 1], 0, 0, 0])))
        elif i % 8 == 4:
            t = subword(t)
        exp = bytes(a ^ b for a, b in zip(w[i-8], t))
        act = buf[off + 4*i: off + 4*i + 4]
        if len(act) < 4 or act != exp:
            break
        w.append(act)
        good = (i - 7) // 8
    return good


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--min-rounds', type=int, default=8,
                    help='consecutive valid round keys required to report')
    a = ap.parse_args()
    buf = open(a.image, 'rb').read()
    print(f'{a.image}: {len(buf):,} bytes')
    hits = 0
    for off in range(0, len(buf) - 240):
        n = check128(buf, off)
        if n >= a.min_rounds:
            print(f'  AES-128 schedule @ {off:#x}  ({n} round keys)  '
                  f'key={buf[off:off+16].hex()}')
            hits += 1
            continue
        n = check256(buf, off)
        if n >= max(a.min_rounds // 2, 4):
            print(f'  AES-256 schedule @ {off:#x}  ({n} round keys)  '
                  f'key={buf[off:off+32].hex()}')
            hits += 1
    print(f'  {hits} schedule(s) found')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
