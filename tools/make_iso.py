#!/usr/bin/env python3
"""
Pack the files of one directory into an ISO 9660 image with Joliet names,
for handing files to a guest as a CD-ROM (`t1-qemu.sh --cdrom`).

    make_iso.py SRCDIR OUT.iso [--label LABEL]

No genisoimage, mkisofs or xorriso is installed here, so this uses pycdlib
(pure Python; harness/state/iso-venv). Windows reads the Joliet names, so
long and mixed-case file names survive; the ISO 9660 names are generated
8.3 forms. Flat only: a subdirectory in SRCDIR is an error.
"""
import argparse
import os
import sys

import pycdlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src')
    ap.add_argument('out')
    ap.add_argument('--label', default='PANOXFER')
    a = ap.parse_args()

    names = sorted(os.listdir(a.src))
    for name in names:
        if not os.path.isfile(os.path.join(a.src, name)):
            sys.exit('%s: only plain files are supported, not %s' % (a.src, name))

    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident=a.label)
    counter = 0
    for name in names:
        counter = counter + 1
        ext = os.path.splitext(name)[1][1:4].upper()
        iso_path = '/F%06d.%s;1' % (counter, ext)
        iso.add_file(os.path.join(a.src, name), iso_path=iso_path, joliet_path='/' + name)
        print('%s -> %s' % (name, iso_path))
    iso.write(a.out)
    iso.close()
    print('wrote %s' % a.out)


if __name__ == '__main__':
    main()
