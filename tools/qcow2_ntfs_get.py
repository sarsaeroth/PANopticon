#!/usr/bin/env python3
"""Copy files out of an NTFS volume inside a qcow2 chain, without root.

    qcow2_ntfs_get.py DISK.qcow2 -o OUTDIR GUESTPATH [GUESTPATH ...]
    qcow2_ntfs_get.py DISK.qcow2 --locate GUESTPATH

--locate prints where a file's data lies on the raw disk instead of copying
it: "size N", then one "extent DISK_OFFSET LENGTH" line per data run (in
bytes), or "resident" when the data lives inside the MFT record. Together
with `qemu-io -c "write -s FILE OFFSET LEN"` on an overlay, this replaces a
file's contents in place when the new contents have exactly the same size.

GUESTPATH is relative to the volume root with '/' separators, e.g.
'Windows/System32/config/SYSTEM'. A trailing '/*' copies every file in that
directory. The backing chain is taken from `qemu-img info --backing-chain`
(QEMU_IMG, default qemu-img) and opened bottom-up, so absolute backing paths
work. Every partition that holds NTFS is tried, in order.

Needs the dissect.hypervisor, dissect.volume and dissect.ntfs packages
(pure Python). The disk must not be open for writing by a running QEMU.
"""
import argparse
import json
import os
import subprocess
from pathlib import Path

from dissect.hypervisor.disk.qcow2 import QCow2
from dissect.ntfs import NTFS
from dissect.volume.disk import Disk


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('disk')
    ap.add_argument('-o', '--out')
    ap.add_argument('--locate', action='store_true')
    ap.add_argument('paths', nargs='+')
    a = ap.parse_args()

    qemu_img = os.environ.get('QEMU_IMG', 'qemu-img')
    info = subprocess.run([qemu_img, 'info', '--backing-chain', '--output=json', a.disk],
                          capture_output=True, text=True, check=True)
    chain = []
    for layer in json.loads(info.stdout):
        chain.append(layer['filename'])

    # open the chain from the bottom layer up
    stream = None
    for path in reversed(chain):
        if stream is None:
            layer = QCow2(Path(path), allow_no_backing_file=True)
        else:
            layer = QCow2(Path(path), backing_file=stream)
        stream = layer.open()

    if not a.locate and not a.out:
        ap.error('-o OUTDIR is required unless --locate is given')
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    disk = Disk(stream)
    for part in disk.partitions:
        try:
            fs = NTFS(part.open())
        except Exception:
            continue
        print(f'partition {part.number}: NTFS at {part.offset:#x}')
        if a.locate:
            for guest_path in a.paths:
                try:
                    record = fs.mft.get(guest_path)
                except Exception as e:
                    print(f'  {guest_path}: {e}')
                    continue
                attr = record.attributes[0x80][0]
                print(f'size {attr.header.size}')
                if attr.header.resident:
                    print('resident')
                    continue
                for lcn, count in attr.dataruns():
                    print(f'extent {part.offset + lcn * fs.cluster_size} {count * fs.cluster_size}')
            continue
        for guest_path in a.paths:
            wanted = []
            if guest_path.endswith('/*'):
                directory = guest_path[:-2]
                try:
                    entries = fs.mft.get(directory).listdir()
                except Exception as e:
                    print(f'  {directory}: {e}')
                    continue
                for name in sorted(entries.keys()):
                    wanted.append(directory + '/' + name)
            else:
                wanted.append(guest_path)
            for path in wanted:
                try:
                    record = fs.mft.get(path)
                    if record.is_dir():
                        continue
                    data = record.open().read()
                except Exception as e:
                    print(f'  {path}: {e}')
                    continue
                target = os.path.join(a.out, path.rsplit('/', 1)[-1])
                with open(target, 'wb') as f:
                    f.write(data)
                print(f'  {path} -> {target} ({len(data)} bytes)')


if __name__ == '__main__':
    main()
