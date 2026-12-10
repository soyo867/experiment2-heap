#!/bin/bash
# Regenerate every evidence log under assets/.  Every log is a real terminal
# capture: each "run" block prints the command that is then executed.
set -u
BASE="/mnt/f/软件系统与安全/_exp2_work/2b_design"
CH="$BASE/src/challenge"
EX="$BASE/src/exp"
A="$BASE/assets"
mkdir -p "$A"
export PYTHONWARNINGS="ignore::BytesWarning"
cd "$CH" || exit 1

# ------------------------------------------------------------------ env ----
{
  echo '$ uname -srmo'
  uname -srmo
  echo '$ lsb_release -ds'
  lsb_release -ds
  echo '$ gcc --version | head -1'
  gcc --version | head -1
  echo '$ ldd --version | head -1'
  ldd --version | head -1
  echo '$ python3 -c "import pwnlib; print(pwnlib.__version__)"'
  python3 -c "import pwnlib; print(pwnlib.__version__)" 2>/dev/null || python3 -c "import pwn; print(pwn.__file__)"
} > "$A/run_env.log" 2>&1

# ------------------------------------------------------- double free 2.35 --
{
  echo '$ bash double_free_demo.sh   # glibc tcache double-free detection'
  cd "$BASE/dev" && bash double_free_demo.sh
} > "$A/run_doublefree.log" 2>&1

# ---------------------------------------------------------------- build ----
cd "$CH" || exit 1
{
  echo '$ cd _exp2_work/2b_design/src/challenge'
  echo '$ make clean && make'
  make clean && make
  echo
  echo '$ file cloudnote'
  file cloudnote
  echo
  echo "\$ python3 -c 'from pwn import *; e=ELF(\"./cloudnote\",checksec=False); print(e.checksec())'"
  python3 - <<'PY'
from pwn import *
e = ELF('./cloudnote', checksec=False)
print(e.checksec())
PY
  echo
  echo '$ readelf -r cloudnote | sed -n "/rela.plt/,$p"'
  readelf -r cloudnote | sed -n '/rela.plt/,$p'
  echo
  echo '$ readelf -S cloudnote | grep -A1 -E "got.plt|.data|.bss"'
  readelf -S cloudnote | grep -A1 -E 'got.plt|\.data|\.bss'
  echo
  echo '$ dpkg -l libc6 | tail -1 ; md5sum /lib/x86_64-linux-gnu/libc.so.6'
  dpkg -l libc6 | tail -1
  md5sum /lib/x86_64-linux-gnu/libc.so.6
} > "$A/run_build.log" 2>&1

# ---------------------------------------------------------------- probe ----
{
  echo '$ cd _exp2_work/2b_design/src/exp'
  echo '$ python3 probe_offsets.py'
  cd "$EX" && python3 probe_offsets.py
} > "$A/run_probe.log" 2>&1

# ------------------------------------------------------------------ gdb ----
cd "$BASE/dev" || exit 1
{
  echo '$ python3 make_gdb_input.py'
  python3 make_gdb_input.py
  echo
  echo '$ gdb -q -batch -x notes.gdb ../src/challenge/cloudnote'
  gdb -q -batch -x notes.gdb "$CH/cloudnote"
} > "$A/run_gdb.log" 2>&1

# -------------------------------------------------- tcache fast path asm ----
{
  echo '$ objdump -d --start-address=0xa51c0 --stop-address=0xa51fd /lib/x86_64-linux-gnu/libc.so.6'
  objdump -d --start-address=0xa51c0 --stop-address=0xa51fd /lib/x86_64-linux-gnu/libc.so.6
  echo
  echo '$ objdump -d /lib/x86_64-linux-gnu/libc.so.6 | grep "21ac80 <main_arena>" | head -3'
  objdump -d /lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | grep '21ac80 <main_arena>' | head -3
  echo
  echo '# interpretation:'
  echo '#   a51d3  rax = tcache->entries[tc_idx]'
  echo '#   a51d7  test $0xf,%al  -> fake chunk must be 16-byte aligned'
  echo '#   a51e5  shr $0xc,%rsi ; a51e9 xor (%rax),%rsi  -> safe-linking decode'
  echo '#   a51f5  movq $0x0,0x8(%rax) -> tcache key cleared on pop'
  echo '#   21ac80 <main_arena> -> main_arena lives at libc_base + 0x21ac80,'
  echo '#                         so the unsorted-bin fd (main_arena+0x60) is at libc_base + 0x21ace0'
} > "$A/run_tcache_asm.log" 2>&1

# ------------------------------------------------------- unaligned test ----
{
  echo '$ python3 test_unaligned.py   # negative test: aim at free@got directly'
  cd "$BASE/dev" && python3 test_unaligned.py
} > "$A/run_unaligned.log" 2>&1

# ------------------------------------------------------------------ exp ----
{
  echo '$ cd _exp2_work/2b_design/src/exp'
  echo '$ ./run.sh'
  cd "$EX" && ./run.sh
} > "$A/run_exp.log" 2>&1

# ------------------------------------------------------------ stability ----
{
  echo '$ cd _exp2_work/2b_design/src/exp'
  echo '$ for i in $(seq 1 20); do python3 exp.py; done   # extract flag, count successes'
  cd "$EX" || exit 1
  pass=0
  for i in $(seq 1 20); do
    out=$(python3 exp.py 2>&1)
    flag=$(echo "$out" | grep -o 'flag{[^}]*}' | head -1)
    if [ -n "$flag" ]; then
      pass=$((pass + 1))
      echo "run $i: PASS  $flag"
    else
      echo "run $i: FAIL"
      echo "$out"
    fi
  done
  echo
  echo "RESULT: $pass/20 runs captured the flag"
} > "$A/run_stability.log" 2>&1

echo "done"
ls -l "$A"
