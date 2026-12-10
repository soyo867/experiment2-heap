#!/usr/bin/env python3
"""Generate the gdb input script and the gdb command file used for the
heap/tcache inspection figure (assets/run_gdb.log)."""
import os
import struct

CMD = []


def create(idx, size, content):
    CMD.append(b"1\n%d\n%d\n" % (idx, size) + content)


def delete(idx):
    CMD.append(b"4\n%d\n" % idx)


def show(idx):
    CMD.append(b"3\n%d\n" % idx)


create(0, 0x4F0, b"A" * 0x4F0)
create(1, 0x18, b"B" * 0x18)
create(2, 0x18, b"C" * 0x18)
create(3, 0x18, b"D" * 0x18)
delete(0)
delete(2)
delete(3)
show(2)
CMD.append(b"0\n")

with open("/tmp/cloudnote_gdb_input.bin", "wb") as f:
    f.write(b"".join(CMD))

print("input written: %d bytes" % os.path.getsize("/tmp/cloudnote_gdb_input.bin"))
