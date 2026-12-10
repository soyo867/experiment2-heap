#!/bin/bash
set -e
cd /mnt/f/软件系统与安全/_exp2_work/2b_extra/src/challenge
gcc -O0 -g -no-pie -fno-stack-protector -z noexecstack -o fastpad fastpad.c
echo BUILD_OK
cp /lib/x86_64-linux-gnu/libc.so.6 ./libc.so.6
python3 probe.py
nm -n fastpad | grep -E ' (notes|sizes)$'
