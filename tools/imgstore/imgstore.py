#!/usr/bin/env python3
# Store module images (a driver dumped from guest memory, a kernel carved from a
# dump) as a page diff against a base image of the same module.
#
# Dumps of one module from different boots differ only in relocated pointers and
# runtime globals: two 71 MB vgk images from different boots differ in ~10 KB
# over 23 pages. Keeping each dump whole stores the same module again and again.
#
#   imgstore.py store FILE [--name NAME] [--store DIR]
#     Diffs FILE page by page against every base of NAME of the same size, picks
#     the closest, writes FILE.pdiff and removes FILE. When no base is close
#     (more than a quarter of the pages differ), FILE becomes a new base and its
#     .pdiff holds no pages. NAME defaults to FILE's name.
#   imgstore.py restore FILE.pdiff [OUT] [--store DIR]
#     Rebuilds the image (default OUT: FILE.pdiff without .pdiff) and checks its
#     SHA-256.
#
# A .pdiff is one JSON line (name, base SHA-256, size, image SHA-256, page size,
# the differing page numbers) followed by those pages' bytes. Bases live in
# DIR/NAME/<sha256>.bin; DIR defaults to harness/state/imgstore.
import hashlib
import json
import os
import shutil
import sys

PAGE = 4096
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_STORE = os.path.join(REPO, 'harness', 'state', 'imgstore')


def usage():
    sys.stderr.write('usage: imgstore.py store FILE [--name NAME] [--store DIR]\n'
                     '       imgstore.py restore FILE.pdiff [OUT] [--store DIR]\n')
    sys.exit(2)


# Parse: a command, positional paths, and --name/--store options.
args = sys.argv[1:]
if len(args) < 2:
    usage()
cmd = args[0]
positional = []
name = None
store = DEFAULT_STORE
i = 1
while i < len(args):
    a = args[i]
    if a == '--name' and i + 1 < len(args):
        name = args[i + 1]
        i = i + 2
        continue
    if a == '--store' and i + 1 < len(args):
        store = args[i + 1]
        i = i + 2
        continue
    positional.append(a)
    i = i + 1

if cmd == 'store':
    if len(positional) != 1:
        usage()
    path = positional[0]
    if name is None:
        name = os.path.basename(path)
    with open(path, 'rb') as f:
        data = f.read()
    size = len(data)
    npages = (size + PAGE - 1) // PAGE
    image_sha = hashlib.sha256(data).hexdigest()
    base_dir = os.path.join(store, name)
    os.makedirs(base_dir, exist_ok=True)

    # Find the base of the same size with the fewest differing pages.
    best_sha = None
    best_pages = None
    for entry in sorted(os.listdir(base_dir)):
        if not entry.endswith('.bin'):
            continue
        base_path = os.path.join(base_dir, entry)
        if os.path.getsize(base_path) != size:
            continue
        with open(base_path, 'rb') as f:
            base = f.read()
        differing = []
        for p in range(npages):
            lo = p * PAGE
            hi = lo + PAGE
            if data[lo:hi] != base[lo:hi]:
                differing.append(p)
        if best_pages is None or len(differing) < len(best_pages):
            best_sha = entry[:-4]
            best_pages = differing

    # Nothing close enough: this image becomes a base of its own.
    if best_pages is None or len(best_pages) * 4 > npages:
        new_base = os.path.join(base_dir, image_sha + '.bin')
        if not os.path.exists(new_base):
            tmp = new_base + '.tmp'
            shutil.copyfile(path, tmp)
            os.chmod(tmp, 0o444)
            os.rename(tmp, new_base)
        best_sha = image_sha
        best_pages = []

    header = {'name': name, 'base': best_sha, 'size': size, 'sha256': image_sha,
              'page': PAGE, 'pages': best_pages}
    out = path + '.pdiff'
    tmp = out + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(json.dumps(header).encode() + b'\n')
        for p in best_pages:
            f.write(data[p * PAGE:(p + 1) * PAGE])
    os.rename(tmp, out)
    os.remove(path)
    print('%s: %s base %s, %d of %d pages differ, %d bytes'
          % (out, name, best_sha[:12], len(best_pages), npages, os.path.getsize(out)))
    sys.exit(0)

if cmd == 'restore':
    if len(positional) < 1 or len(positional) > 2:
        usage()
    src = positional[0]
    if len(positional) == 2:
        out = positional[1]
    elif src.endswith('.pdiff'):
        out = src[:-len('.pdiff')]
    else:
        usage()
    with open(src, 'rb') as f:
        header = json.loads(f.readline())
        page = header['page']
        base_path = os.path.join(store, header['name'], header['base'] + '.bin')
        with open(base_path, 'rb') as b:
            data = bytearray(b.read())
        for p in header['pages']:
            chunk = f.read(page)
            lo = p * page
            data[lo:lo + len(chunk)] = chunk
    del data[header['size']:]
    got = hashlib.sha256(data).hexdigest()
    if got != header['sha256']:
        sys.stderr.write('%s: rebuilt image has SHA-256 %s, expected %s\n' % (src, got, header['sha256']))
        sys.exit(1)
    tmp = out + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(data)
    os.rename(tmp, out)
    print('%s: %d bytes, SHA-256 ok' % (out, len(data)))
    sys.exit(0)

usage()
