#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack one device tree overlay into an Android dtbo image.
usage: mkdtboimg.py OVERLAY.dtbo OUT.img"""
import struct
import sys

HEADER = 32
ENTRY = 32

overlay = open(sys.argv[1], 'rb').read()
offset = HEADER + ENTRY
# magic, total size, header size, entry size, entries, entries offset, page size, version
table = struct.pack('>8I', 0xD7B7AB1E, offset + len(overlay), HEADER, ENTRY, 1, HEADER, 4096, 0)
# size and offset of the overlay, the rest (id, rev, custom) is not used by the boot loader
table += struct.pack('>8I', len(overlay), offset, 0, 0, 0, 0, 0, 0)
with open(sys.argv[2], 'wb') as out:
    out.write(table + overlay)
