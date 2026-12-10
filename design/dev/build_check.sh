#!/bin/bash
set -e
cd "/mnt/f/软件系统与安全/_exp2_work/2b_design/src/challenge"
make clean
make
file cloudnote
echo "=========== checksec ==========="
python3 - <<'PY'
from pwn import *
e = ELF('./cloudnote', checksec=False)
print(e.checksec())
print('plt:', {k: hex(v) for k, v in e.plt.items()})
print('got:', {k: hex(v) for k, v in e.got.items()})
print('notes:', hex(e.sym['notes']))
PY
echo "=========== relocations ==========="
readelf -r cloudnote | sed -n '1,60p'
echo "=========== symbols ==========="
nm cloudnote | grep -E "notes|free|atol|malloc|show_note|delete_note|create_note|main"
