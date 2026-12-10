#!/bin/bash
LIB=/lib/x86_64-linux-gnu/libc.so.6
echo "===== string offsets ====="
strings -tx "$LIB" | grep -E "unaligned tcache chunk|unaligned chunk detected in tcache|unaligned tcache"
echo
echo "===== code references to the malloc-path string ====="
ADDR=$(strings -tx "$LIB" | grep "malloc(): unaligned tcache chunk detected" | awk '{print $1}')
echo "string file/vaddr = 0x$ADDR"
# show which instruction references it (objdump resolves rip-relative targets)
objdump -d "$LIB" 2>/dev/null | grep -E "# *${ADDR} " | head -10
echo
echo "===== around the reference ====="
objdump -d "$LIB" 2>/dev/null | grep -B6 -A6 -E "# *${ADDR} " | head -40
