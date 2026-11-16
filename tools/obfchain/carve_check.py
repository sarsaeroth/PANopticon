#!/usr/bin/env python3
"""Score a capture-and-carve against a packer manifest.

The carve loop used on vgc -- run it, dump memory, find the plaintext -- had no
way to be wrong loudly. A carve returning plausible bytes and one returning the
truth looked the same, because there was no target whose answer we knew.

This provides one. It runs a packed binary, waits for the lazy decryption, reads
the plaintext back out of the live process, and compares it to the sha256 the
packer recorded when it built the thing. Pass or fail, not "looks like code".

    carve_check.py ./packed_prog manifest.json
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import time


def main():
    prog = sys.argv[1]
    mpath = sys.argv[2]
    man = json.load(open(mpath))
    want = man['plaintext_sha256']
    size = man['size']

    p = subprocess.Popen([prog], stdout=subprocess.PIPE, text=True, bufsize=1)
    addr = None
    for line in p.stdout:
        m = re.match(r'ADDR ([0-9a-fx]+)', line.strip())
        if m:
            addr = int(m.group(1), 16)
            break
    if addr is None:
        print('FAIL: program never reported the unpacked address')
        p.kill()
        return 2

    # read the plaintext back out of the live process, the way a carve would
    try:
        with open(f'/proc/{p.pid}/mem', 'rb') as mem:
            mem.seek(addr)
            got = mem.read(size)
    except Exception as e:
        print(f'FAIL: could not read /proc/{p.pid}/mem: {e}')
        p.kill()
        return 3
    p.kill()
    p.wait()

    have = hashlib.sha256(got).hexdigest()
    print(f'  unpacked at   0x{addr:x}')
    print(f'  expected      {want}')
    print(f'  carved        {have}')
    if have == want:
        print(f'  PASS -- carved {size} bytes match the packer manifest exactly')
        return 0
    print('  FAIL -- carved bytes differ from ground truth')
    return 1


if __name__ == '__main__':
    sys.exit(main())
