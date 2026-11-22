#!/usr/bin/env python3
"""
Give a Windows disk new GPT GUIDs (disk and partitions), consistently, so a
run's disk identity can come from identity.env instead of from the base image.

    gpt_reguid.py RUN.qcow2 --nvram OVMF_VARS.fd \
        --disk-guid GUID --part-guids GUID1,GUID2,... [--dry-run]

Partition GUIDs are taken in partition-table order; extra ones are unused.

Every clone of a base image otherwise shares its GPT GUIDs, and software reads
them (IOCTL_DISK_GET_DRIVE_LAYOUT_EX gives the disk GUID and every partition
GUID). Windows refers to them in binary form in:

  - the GPT itself: primary and backup headers and entry arrays, with CRC32s;
  - the ESP: the BCD store and its logs (boot and OS device elements);
  - NVRAM: the Boot#### device path names the ESP's partition GUID;
  - the SYSTEM hive (MountedDevices, Partmgr PartitionTableCache, ReadyBoot)
    and its transaction logs. The logs are replayed at boot when the hive is
    dirty, so their entries are patched too and their Marvin32 hashes redone.

Each old GUID is replaced by the new one with the same index, byte for byte, so
no structure changes size. Text forms of the volume GUID (Search, Defender and
defrag caches in SOFTWARE) are left alone: renaming registry keys in place would
break the hive's name hashes, and those caches are rebuilt by Windows.

RUN.qcow2 must be an overlay no QEMU has open; writes go through qemu-io
(QEMU_IO, default qemu-io). NVRAM is patched in place. Running it again with
the same GUIDs changes nothing. Needs dissect.hypervisor, dissect.volume and
dissect.ntfs (harness/state/dissect-venv).
"""
import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path

from dissect.hypervisor.disk.qcow2 import QCow2
from dissect.ntfs import NTFS
from dissect.volume.disk import Disk

SECTOR = 512
ESP_TYPE = uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
HIVE_FILES = [
    'Windows/System32/config/SYSTEM',
    'Windows/System32/config/SYSTEM.LOG1',
    'Windows/System32/config/SYSTEM.LOG2',
]
MARVIN_SEED = 0x82EF4D887A4E55C5


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


def marvin32(data):
    """Marvin32 with the default seed, as Windows uses for registry log entries."""
    p0 = MARVIN_SEED & 0xffffffff
    p1 = MARVIN_SEED >> 32
    full = len(data) - len(data) % 4
    for i in range(0, full, 4):
        p0 = (p0 + struct.unpack_from('<I', data, i)[0]) & 0xffffffff
        p1 ^= p0
        p0 = (rotl(p0, 20) + p1) & 0xffffffff
        p1 = rotl(p1, 9) ^ p0
        p0 = (rotl(p0, 27) + p1) & 0xffffffff
        p1 = rotl(p1, 19)
    rest = data[full:]
    final = 0x80
    if len(rest) == 1:
        final = 0x8000 | rest[0]
    elif len(rest) == 2:
        final = 0x800000 | rest[0] | (rest[1] << 8)
    elif len(rest) == 3:
        final = 0x80000000 | rest[0] | (rest[1] << 8) | (rest[2] << 16)
    p0 = (p0 + final) & 0xffffffff
    for _ in range(2):
        p1 ^= p0
        p0 = (rotl(p0, 20) + p1) & 0xffffffff
        p1 = rotl(p1, 9) ^ p0
        p0 = (rotl(p0, 27) + p1) & 0xffffffff
        p1 = rotl(p1, 19)
    return (p1 << 32) | p0


def rehash_log(orig, buf):
    """Redo Hash-1 and Hash-2 of the HvLE entries whose hashes were valid in orig.

    Entries left over from earlier log cycles fail their hashes already;
    Windows ignores them, so they stay as they are. Returns (entries, valid).
    """
    off = SECTOR
    entries = 0
    valid = 0
    while off + 40 <= len(orig) and orig[off:off + 4] == b'HvLE':
        size = struct.unpack_from('<I', orig, off + 4)[0]
        if size < 40 or off + size > len(orig):
            break
        entries = entries + 1
        old1, old2 = struct.unpack_from('<QQ', orig, off + 24)
        ok1 = marvin32(orig[off + 40:off + size]) == old1
        ok2 = marvin32(orig[off:off + 32]) == old2
        if not (ok1 and ok2):
            off = off + size
            continue
        valid = valid + 1
        h1 = marvin32(bytes(buf[off + 40:off + size]))
        struct.pack_into('<Q', buf, off + 24, h1)
        h2 = marvin32(bytes(buf[off:off + 32]))
        struct.pack_into('<Q', buf, off + 32, h2)
        off = off + size
    return entries, valid


def replace_all(buf, mapping):
    """Replace every old GUID with its new one in place; return the offsets replaced."""
    hits = []
    for old, new in mapping:
        start = 0
        while True:
            j = buf.find(old, start)
            if j < 0:
                break
            buf[j:j + 16] = new
            hits.append(j)
            start = j + 16
    return hits


def changed_runs(old, new):
    runs = []
    i = 0
    n = len(old)
    while i < n:
        if old[i] == new[i]:
            i = i + 1
            continue
        j = i
        while j < n and old[j] != new[j]:
            j = j + 1
        runs.append((i, bytes(new[i:j])))
        i = j
    return runs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('disk')
    ap.add_argument('--nvram', required=True)
    ap.add_argument('--disk-guid', required=True)
    ap.add_argument('--part-guids', required=True)
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()

    new_disk = uuid.UUID(a.disk_guid).bytes_le
    new_parts = []
    for g in a.part_guids.split(','):
        new_parts.append(uuid.UUID(g.strip()).bytes_le)

    # open the qcow2 chain read-only, bottom layer up
    qemu_img = os.environ.get('QEMU_IMG', 'qemu-img')
    info = subprocess.run([qemu_img, 'info', '--backing-chain', '--output=json', a.disk],
                          capture_output=True, text=True, check=True)
    chain = []
    for layer in json.loads(info.stdout):
        chain.append(layer['filename'])
    stream = None
    for path in reversed(chain):
        if stream is None:
            layer = QCow2(Path(path), allow_no_backing_file=True)
        else:
            layer = QCow2(Path(path), backing_file=stream)
        stream = layer.open()

    # GPT: primary header and entries, then the backup pair it points at
    stream.seek(SECTOR)
    primary = bytearray(stream.read(SECTOR))
    if primary[:8] != b'EFI PART':
        sys.exit('%s: no GPT header at LBA 1' % a.disk)
    hdr_size = struct.unpack_from('<I', primary, 12)[0]
    alt_lba = struct.unpack_from('<Q', primary, 32)[0]
    ent_lba, nent, entsz = struct.unpack_from('<QII', primary, 72)
    stream.seek(ent_lba * SECTOR)
    entries = bytearray(stream.read(nent * entsz))
    stream.seek(alt_lba * SECTOR)
    backup = bytearray(stream.read(SECTOR))
    if backup[:8] != b'EFI PART':
        sys.exit('%s: no backup GPT header at LBA %d' % (a.disk, alt_lba))
    alt_ent_lba = struct.unpack_from('<Q', backup, 72)[0]

    old_disk = bytes(primary[56:72])
    used = []
    for i in range(nent):
        if entries[i * entsz:i * entsz + 16] != b'\0' * 16:
            used.append(i)
    # identity.env carries spare GUIDs, since it is made before the disk is seen
    if len(new_parts) < len(used):
        sys.exit('disk has %d partitions, --part-guids gives only %d' % (len(used), len(new_parts)))
    mapping = []
    if old_disk != new_disk:
        mapping.append((old_disk, new_disk))
    esp = None
    for k, i in enumerate(used):
        e = i * entsz
        old = bytes(entries[e + 16:e + 32])
        print('partition %d: %s -> %s' % (i + 1, uuid.UUID(bytes_le=old), uuid.UUID(bytes_le=new_parts[k])))
        if old != new_parts[k]:
            mapping.append((old, new_parts[k]))
        if uuid.UUID(bytes_le=bytes(entries[e:e + 16])) == ESP_TYPE:
            first, last = struct.unpack_from('<QQ', entries, e + 32)
            esp = (first * SECTOR, (last - first + 1) * SECTOR)
    print('disk: %s -> %s' % (uuid.UUID(bytes_le=old_disk), uuid.UUID(bytes_le=new_disk)))
    if not mapping:
        print('GUIDs already as requested; nothing to do')
        return

    patches = []      # (disk offset, bytes)

    new_entries = bytearray(entries)
    replace_all(new_entries, mapping)
    ent_crc = zlib.crc32(new_entries) & 0xffffffff
    for hdr, lba, elba in ((primary, 1, ent_lba), (backup, alt_lba, alt_ent_lba)):
        h = bytearray(hdr)
        h[56:72] = new_disk
        struct.pack_into('<I', h, 88, ent_crc)
        struct.pack_into('<I', h, 16, 0)
        struct.pack_into('<I', h, 16, zlib.crc32(h[:hdr_size]) & 0xffffffff)
        for off, data in changed_runs(hdr, h):
            patches.append((lba * SECTOR + off, data))
        for off, data in changed_runs(entries, new_entries):
            patches.append((elba * SECTOR + off, data))
    print('gpt: %d patches' % len(patches))

    # ESP, raw: BCD and its logs sit in FAT clusters
    if esp is None:
        sys.exit('no EFI system partition')
    stream.seek(esp[0])
    raw = stream.read(esp[1])
    new_raw = bytearray(raw)
    hits = replace_all(new_raw, mapping)
    for off in hits:
        patches.append((esp[0] + off, bytes(new_raw[off:off + 16])))
    print('esp: %d GUIDs replaced' % len(hits))

    # SYSTEM hive and its logs, through NTFS so a GUID across extents is found
    stream.seek(0)
    disk = Disk(stream)
    fs = None
    fs_offset = 0
    for part in disk.partitions:
        try:
            candidate = NTFS(part.open())
            candidate.mft.get('Windows/System32/config')
        except Exception:
            continue
        fs = candidate
        fs_offset = part.offset
        break
    if fs is None:
        sys.exit('no NTFS volume with Windows/System32/config')
    for guest_path in HIVE_FILES:
        try:
            record = fs.mft.get(guest_path)
        except Exception:
            print('%s: absent' % guest_path)
            continue
        attr = record.attributes[0x80][0]
        data = record.open().read()
        new_data = bytearray(data)
        hits = replace_all(new_data, mapping)
        n = len(hits)
        if n == 0:
            print('%s: no GUIDs' % guest_path)
            continue
        if guest_path.endswith('.LOG1') or guest_path.endswith('.LOG2'):
            entries_n, valid = rehash_log(data, new_data)
            print('%s: %d of %d HvLE entries valid, rehashed' % (guest_path, valid, entries_n))
        if attr.header.resident:
            sys.exit('%s: resident data is not supported' % guest_path)
        # file offset -> disk offset, by data run
        runs = []
        file_off = 0
        for lcn, count in attr.dataruns():
            length = count * fs.cluster_size
            if lcn is not None:
                runs.append((file_off, fs_offset + lcn * fs.cluster_size, length))
            file_off = file_off + length
        changes = []
        if guest_path.endswith('.LOG1') or guest_path.endswith('.LOG2'):
            changes = changed_runs(data, new_data)
        else:
            for off in hits:
                changes.append((off, bytes(new_data[off:off + 16])))
        for off, chunk in changes:
            pos = 0
            while pos < len(chunk):
                placed = False
                for fstart, dstart, length in runs:
                    if fstart <= off + pos < fstart + length:
                        take = min(len(chunk) - pos, fstart + length - (off + pos))
                        patches.append((dstart + off + pos - fstart, chunk[pos:pos + take]))
                        pos = pos + take
                        placed = True
                        break
                if not placed:
                    sys.exit('%s: offset %#x is in a sparse run' % (guest_path, off + pos))
        print('%s: %d GUIDs replaced' % (guest_path, n))

    # NVRAM (Boot#### device paths): a plain file
    nv = open(a.nvram, 'rb').read()
    new_nv = bytearray(nv)
    nv_hits = replace_all(new_nv, mapping)
    print('nvram: %d GUIDs replaced' % len(nv_hits))

    print('%d disk patches, %d bytes' % (len(patches), sum(len(p[1]) for p in patches)))
    if a.dry_run:
        return

    qemu_io = os.environ.get('QEMU_IO', 'qemu-io')
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [qemu_io, '-f', 'qcow2']
        for k, (off, data) in enumerate(patches):
            name = os.path.join(tmp, 'p%d' % k)
            with open(name, 'wb') as f:
                f.write(data)
            cmd = cmd + ['-c', 'write -s %s %d %d' % (name, off, len(data))]
        cmd.append(a.disk)
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    with open(a.nvram, 'wb') as f:
        f.write(new_nv)
    print('written')


if __name__ == '__main__':
    main()
