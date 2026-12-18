#!/usr/bin/env python3
"""
Set values in the registry hives of a Windows disk, in place, before boot,
so install-state identity (MachineGuid, ComputerName) can come from
identity.env instead of from the base image, and so a base image's boot
configuration can be changed without booting it.

    hive_set.py RUN.qcow2 --set 'HIVE|KEY|VALUE|DATA' [--set ...] [--dry-run]

    e.g. --set 'Windows/System32/config/SOFTWARE|Microsoft\\Cryptography|MachineGuid|<guid>'
         --set 'Windows/System32/config/SYSTEM|ControlSet001\\Control\\DeviceGuard|EnableVirtualizationBasedSecurity|0'
         --set 'EFI/Microsoft/Boot/BCD|Objects\\{guid}\\Elements\\250000f0|Element|0000000000000000'

HIVE is the hive file's path on the volume: paths under EFI/ are on the FAT
EFI system partition, the rest on the NTFS volume holding
Windows/System32/config. KEY is relative to the hive root (ControlSet001, not
CurrentControlSet). The value must exist; its type says how DATA is read:
  REG_SZ, REG_EXPAND_SZ
             a string. The data must be in a cell of its own (not inline, not
             big data) and the new string must fit that cell. The vk cell's
             DataLength is updated when the length changes.
  REG_DWORD  a number (0x.. for hex), stored inline in the vk cell.
  REG_BINARY hex bytes, exactly as many as the value holds now.

A hive that was not shut down cleanly (base block sequence numbers differ) is
brought up to date at boot from its transaction logs, page by page. The value
is located in the hive as that replay leaves it. Each valid HvLE entry whose
dirty pages cover a patched byte gets the same patch in its page copy, and its
Marvin32 hashes are redone (gpt_reguid.py does the same for GUIDs), so the
replay writes the new value rather than the old one; the patched files are
replayed again to check.

RUN.qcow2 must be an overlay no QEMU has open; writes go through qemu-io
(QEMU_IO, default qemu-io). Running it again with the same values changes
nothing. Needs dissect.hypervisor, dissect.volume, dissect.ntfs,
dissect.fat and dissect.regf (harness/state/dissect-venv).
"""
import argparse
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from dissect.fat.fat import FATFS
from dissect.hypervisor.disk.qcow2 import QCow2
from dissect.ntfs import NTFS
from dissect.regf import RegistryHive
from dissect.volume.disk import Disk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gpt_reguid import changed_runs, marvin32  # noqa: E402

SECTOR = 512
BINS = 0x1000          # hive bins start after the base block
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4


def file_patches_to_disk(fs, fs_offset, record, patches, what):
    """(file offset, bytes) -> (disk offset, bytes), split at data-run edges.
    fs is an NTFS or a FATFS; record the file's MFT record or directory entry."""
    runs = []
    file_off = 0
    if isinstance(fs, FATFS):
        # FAT runs count clusters from the start of the data area
        data_start = fs_offset + fs.first_data_sector * fs.sector_size
        for index, count in record.dataruns():
            length = count * fs.cluster_size
            runs.append((file_off, data_start + index * fs.cluster_size, length))
            file_off = file_off + length
    else:
        attr = record.attributes[0x80][0]
        if attr.header.resident:
            sys.exit('%s: resident data is not supported' % what)
        for lcn, count in attr.dataruns():
            length = count * fs.cluster_size
            if lcn is not None:
                runs.append((file_off, fs_offset + lcn * fs.cluster_size, length))
            file_off = file_off + length
    out = []
    for off, chunk in patches:
        pos = 0
        while pos < len(chunk):
            placed = False
            for fstart, dstart, length in runs:
                if fstart <= off + pos < fstart + length:
                    take = min(len(chunk) - pos, fstart + length - (off + pos))
                    out.append((dstart + off + pos - fstart, chunk[pos:pos + take]))
                    pos = pos + take
                    placed = True
                    break
            if not placed:
                sys.exit('%s: offset %#x is in a sparse run' % (what, off + pos))
    return out


def vk_offset(hive_bytes, key, value_name):
    """Offset from BINS of the vk cell content ('vk' ...) for value_name, found
    through the key's value list (a byte search can also hit freed copies)."""
    count = key.cell.ValueList.Count
    list_off = key.cell.ValueList.List
    found = []
    for k in range(count):
        off = struct.unpack_from('<I', hive_bytes, BINS + list_off + 4 + 4 * k)[0]
        cell = BINS + off + 4
        if hive_bytes[cell:cell + 2] != b'vk':
            continue
        name_len, data_len, data, vtype, flags = struct.unpack_from('<HIIIH', hive_bytes, cell + 2)
        raw = bytes(hive_bytes[cell + 20:cell + 20 + name_len])
        if flags & 1:
            name = raw.decode('latin1')
        else:
            name = raw.decode('utf-16-le')
        if name.lower() == value_name.lower():
            found.append(off + 4)
    if len(found) != 1:
        return None
    return found[0]


def log_entries(log):
    """Valid HvLE entries: (offset, size, sequence, [(page offset, size, data offset)])."""
    out = []
    off = SECTOR
    while off + 40 <= len(log) and log[off:off + 4] == b'HvLE':
        size = struct.unpack_from('<I', log, off + 4)[0]
        if size < 40 or off + size > len(log):
            break
        old1, old2 = struct.unpack_from('<QQ', log, off + 24)
        ok1 = marvin32(log[off + 40:off + size]) == old1
        ok2 = marvin32(log[off:off + 32]) == old2
        if ok1 and ok2:
            seq = struct.unpack_from('<I', log, off + 12)[0]
            npages = struct.unpack_from('<I', log, off + 20)[0]
            pdata = off + 40 + 8 * npages
            pages = []
            for p in range(npages):
                poff, psize = struct.unpack_from('<II', log, off + 40 + 8 * p)
                pages.append((poff, psize, pdata))
                pdata = pdata + psize
            out.append((off, size, seq, pages))
        off = off + size
    return out


def replay(data, logs):
    """The hive as Windows recovers it when the base block's sequence numbers
    differ. Each log file starts a cycle at its own base block's sequence
    number and may still hold entries of older cycles after the current ones.
    Recovery starts at the earliest cycle that is not older than the hive's
    secondary sequence number and applies consecutive entries, across both
    logs, until the first gap."""
    out = bytearray(data)
    seq1, seq2 = struct.unpack_from('<II', data, 4)
    if seq1 == seq2:
        return out, 0
    by_seq = {}
    start = None
    for suffix in sorted(logs):
        log = logs[suffix]
        log_seq = struct.unpack_from('<I', log, 4)[0]
        if log_seq < seq2:
            continue
        if start is None or log_seq < start:
            start = log_seq
        for off, size, seq, pages in log_entries(log):
            if seq >= log_seq:
                by_seq[seq] = (log, off, pages)
    applied = 0
    seq = start
    while seq is not None and seq in by_seq:
        log, off, pages = by_seq[seq]
        bins_size = struct.unpack_from('<I', log, off + 16)[0]
        if len(out) < BINS + bins_size:
            out.extend(bytes(BINS + bins_size - len(out)))
        for poff, psize, pdata in pages:
            out[BINS + poff:BINS + poff + psize] = log[pdata:pdata + psize]
        applied = applied + 1
        seq = seq + 1
    return out, applied


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('disk')
    ap.add_argument('--set', action='append', required=True, dest='sets')
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()

    # HIVE -> [(key, value, data)]
    wanted = {}
    for item in a.sets:
        parts = item.split('|')
        if len(parts) != 4:
            sys.exit('bad --set %r (HIVE|KEY|VALUE|DATA)' % item)
        wanted.setdefault(parts[0], []).append((parts[1], parts[2], parts[3]))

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
    disk = Disk(stream)
    ntfs = None
    ntfs_offset = 0
    esp = None
    esp_offset = 0
    for part in disk.partitions:
        if ntfs is None:
            try:
                candidate = NTFS(part.open())
                candidate.mft.get('Windows/System32/config')
                ntfs = candidate
                ntfs_offset = part.offset
                continue
            except Exception:
                pass
        if esp is None:
            try:
                candidate = FATFS(part.open())
                candidate.get('EFI')
                esp = candidate
                esp_offset = part.offset
            except Exception:
                pass

    disk_patches = []
    for hive_path in sorted(wanted):
        if hive_path.startswith('EFI/'):
            if esp is None:
                sys.exit('no FAT volume with EFI/ for %s' % hive_path)
            fs = esp
            fs_offset = esp_offset
            record = fs.get(hive_path)
        else:
            if ntfs is None:
                sys.exit('no NTFS volume with Windows/System32/config')
            fs = ntfs
            fs_offset = ntfs_offset
            record = fs.mft.get(hive_path)
        data = record.open().read()
        logs = {}
        log_records = {}
        for suffix in ('.LOG1', '.LOG2'):
            try:
                if fs is esp:
                    log_records[suffix] = fs.get(hive_path + suffix)
                else:
                    log_records[suffix] = fs.mft.get(hive_path + suffix)
            except Exception:
                print('%s%s: absent' % (hive_path, suffix))
                continue
            log = log_records[suffix].open().read()
            # A log shorter than its base block holds no entries (Windows
            # leaves a fresh install's logs empty) and recovery ignores it.
            if len(log) < 512:
                print('%s%s: empty, ignored' % (hive_path, suffix))
                del log_records[suffix]
                continue
            logs[suffix] = log
        # What Windows will see: the hive after its logs are replayed.
        replayed, applied = replay(data, logs)
        print('%s: %d log entries replay at boot' % (hive_path, applied))
        hive = RegistryHive(io.BytesIO(bytes(replayed)))
        patches = []        # (offset from BINS, bytes)
        expected = []       # (key, value, what replay must give)
        for key_path, value_name, new_text in wanted[hive_path]:
            what = '%s\\%s\\%s' % (hive_path, key_path, value_name)
            key = hive.open(key_path)
            value = key.value(value_name)
            vk = value.cell
            # the vk cell: 'vk', NameLength, DataLength, Data, Type, Flags, Spare, name
            vk_at = vk_offset(replayed, key, value_name)
            if vk_at is None:
                sys.exit('%s: vk cell not found in the key\'s value list' % what)
            if vk.Type == REG_DWORD or vk.Type == REG_BINARY:
                if vk.Type == REG_DWORD:
                    new_value = int(new_text, 0)
                    new_data = struct.pack('<I', new_value)
                else:
                    new_value = bytes.fromhex(new_text)
                    new_data = new_value
                old_value = value.value
                print('%s: %r -> %r' % (what, old_value, new_value))
                expected.append((key_path, value_name, new_value))
                if old_value == new_value:
                    continue
                inline = (vk.DataLength & 0x80000000) != 0
                length = vk.DataLength & 0x7fffffff
                if len(new_data) != length:
                    sys.exit('%s: %d bytes given, the value holds %d' % (what, len(new_data), length))
                if inline:
                    patches.append((vk_at + 8, new_data))
                else:
                    if value.is_big_value:
                        sys.exit('%s: big data is not supported' % what)
                    patches.append((vk.Data + 4, new_data))
                continue
            if vk.Type != REG_SZ and vk.Type != REG_EXPAND_SZ:
                sys.exit('%s: type %d, not REG_SZ, REG_EXPAND_SZ, REG_DWORD or REG_BINARY' % (what, vk.Type))
            expected.append((key_path, value_name, new_text))
            if vk.DataLength & 0x80000000 or value.is_big_value:
                sys.exit('%s: data is inline or big data' % what)
            old_text = value.value
            new_data = new_text.encode('utf-16-le') + b'\0\0'
            print('%s: %r -> %r' % (what, old_text, new_text))
            if old_text == new_text:
                continue
            if len(new_data) <= 4:
                sys.exit('%s: %r would be inline data; use 2 or more characters' % (what, new_text))
            cell_off = vk.Data
            cell_size = -struct.unpack_from('<i', replayed, BINS + cell_off)[0]
            if cell_size <= 0:
                sys.exit('%s: data cell at %#x is not allocated' % (what, cell_off))
            if len(new_data) > cell_size - 4:
                sys.exit('%s: %d bytes do not fit the %d-byte data cell' % (what, len(new_data), cell_size - 4))
            patches.append((cell_off + 4, new_data))
            if len(new_data) != vk.DataLength:
                patches.append((vk_at + 4, struct.pack('<I', len(new_data))))
        if not patches:
            continue

        # The hive file itself, where those offsets lie inside it.
        new_data_file = bytearray(data)
        for off, chunk in patches:
            if BINS + off + len(chunk) <= len(data):
                new_data_file[BINS + off:BINS + off + len(chunk)] = chunk
        disk_patches.extend(file_patches_to_disk(fs, fs_offset, record,
                                                 changed_runs(data, new_data_file), hive_path))
        # The logs: the same patches inside valid entries' page copies.
        new_logs = {}
        for suffix in sorted(logs):
            log = logs[suffix]
            new_log = bytearray(log)
            entries = 0
            touched = 0
            for off, size, seq, pages in log_entries(log):
                entries = entries + 1
                hit = False
                for poff, psize, pdata in pages:
                    for target, chunk in patches:
                        for k in range(len(chunk)):
                            t = target + k
                            if poff <= t < poff + psize:
                                new_log[pdata + t - poff] = chunk[k]
                                hit = True
                if hit:
                    touched = touched + 1
                    h1 = marvin32(bytes(new_log[off + 40:off + size]))
                    struct.pack_into('<Q', new_log, off + 24, h1)
                    h2 = marvin32(bytes(new_log[off:off + 32]))
                    struct.pack_into('<Q', new_log, off + 32, h2)
            print('%s%s: %d valid entries, %d patched and rehashed' % (hive_path, suffix, entries, touched))
            new_logs[suffix] = bytes(new_log)
            disk_patches.extend(file_patches_to_disk(fs, fs_offset, log_records[suffix],
                                                     changed_runs(log, new_log), hive_path + suffix))
        # Check: replaying the patched files gives the new values.
        check, _ = replay(bytes(new_data_file), new_logs)
        check_hive = RegistryHive(io.BytesIO(bytes(check)))
        for key_path, value_name, new_text in expected:
            got = check_hive.open(key_path).value(value_name).value
            if got != new_text:
                sys.exit('%s\\%s\\%s: replay check gives %r' % (hive_path, key_path, value_name, got))
        print('%s: replay check ok' % hive_path)

    print('%d disk patches, %d bytes' % (len(disk_patches), sum(len(p[1]) for p in disk_patches)))
    if a.dry_run or not disk_patches:
        return
    qemu_io = os.environ.get('QEMU_IO', 'qemu-io')
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [qemu_io, '-f', 'qcow2']
        for k, (off, chunk) in enumerate(disk_patches):
            name = os.path.join(tmp, 'p%d' % k)
            with open(name, 'wb') as f:
                f.write(chunk)
            cmd = cmd + ['-c', 'write -s %s %d %d' % (name, off, len(chunk))]
        cmd.append(a.disk)
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print('written')


if __name__ == '__main__':
    main()
