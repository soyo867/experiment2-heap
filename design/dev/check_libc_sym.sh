#!/bin/bash
cd "/mnt/f/软件系统与安全/_exp2_work/2b_design/dev"
python3 - <<'PY'
from pwn import *
e = ELF('/lib/x86_64-linux-gnu/libc.so.6', checksec=False)
print('main_arena symbol:', e.symbols.get('main_arena'))
print('system symbol    :', hex(e.symbols['system']))
print('free symbol      :', hex(e.symbols['free']))
try:
    print('has symtab:', e.get_section_by_name('.symtab') is not None)
except Exception as exc:
    print('symtab check failed:', exc)
PY
echo '--- nm -D ---'
nm -D /lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | grep -i main_arena || echo 'no main_arena in .dynsym'
echo '--- readelf sections ---'
readelf -S /lib/x86_64-linux-gnu/libc.so.6 | grep -E 'symtab|dynsym'
echo '--- objdump main_arena references ---'
objdump -d /lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | grep -c '21ac80 <main_arena>'
objdump -d /lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | grep '21ac80 <main_arena>' | head -5
