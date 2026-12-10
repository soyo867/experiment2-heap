#!/bin/bash
# build_and_run.sh —— 原版 how2heap large_bin_attack.c 在旧版 glibc 2.23 上的
# 可重复构建 / 运行脚本。
#
# 目录结构（本脚本所在目录，路径均相对）：
#   large_bin_attack_original.c   原版源码（来自 CTF-Wiki 引用的 how2heap 旧版）
#   libc223/                      从 Ubuntu 16.04 xenial deb 提取的 glibc 2.23
#        libc.so.6  ld-2.23.so  crt1.o  crti.o  crtn.o  libc_nonshared.a  libc.so
#   downloads/                    原始 deb（若 libc223/ 缺失才会用到）
#
# 构建思路：
#   1) 用现代 gcc（Ubuntu 22.04 / glibc 2.35）只把源码编译成 .o，
#      避免链接时引入 __libc_start_main@GLIBC_2.34 等新符号版本需求；
#   2) 用旧版 crt1.o/crti.o/crtn.o + libc_nonshared.a + libc.so.6 由 ld 链接，
#      .interp 指向 ./libc223/ld-2.23.so，并写 rpath=$ORIGIN/libc223；
#   3) 运行时显式用 ld-2.23.so 作为 loader，并通过 --library-path 指定 libc223/，
#      保证进程用的是旧 libc，而不是系统的 glibc 2.35。
#
# 用法：bash build_and_run.sh
set -e
cd "$(dirname "$0")"

SRC=large_bin_attack_original.c
OBJ=large_bin_attack_original.o
BIN=large_bin_attack_original

echo "=== [0] 环境 ==="
echo "PWD=$(pwd)"
gcc --version | head -n 1
ld --version | head -n 1
uname -m

echo
echo "=== [1] 若 libc223/ 缺失则先解包 ==="
if [ ! -f libc223/libc.so.6 ]; then
  bash extract_oldglibc.sh
else
  echo "libc223/ 已存在，跳过解包："
  ls -l libc223
fi

echo
echo "=== [2] 用现代 gcc 只编译为 .o（不链接，避免 GLIBC_2.34 符号版本需求）==="
set -x
gcc -O0 -g -fno-stack-protector -no-pie -c "$SRC" -o "$OBJ"
set +x

echo
echo "=== [3] 用旧版 crt + 旧版 libc 链接（.interp=./libc223/ld-2.23.so，rpath=\$ORIGIN/libc223）==="
cd libc223
set -x
ld -o "../$BIN" \
   -dynamic-linker ./libc223/ld-2.23.so \
   -rpath '$ORIGIN/libc223' \
   crt1.o crti.o "../$OBJ" \
   --start-group libc_nonshared.a -L. -lc --end-group \
   crtn.o
set +x
cd ..

echo
echo "=== [4] 产物检查 ==="
file "$BIN"
echo "--- .interp ---"
readelf -l "$BIN" | grep -A1 'INTERP' || true
echo "--- NEEDED / RUNPATH ---"
readelf -d "$BIN" | grep -E 'NEEDED|RUNPATH|RPATH' || true
echo "--- 二进制里引用的 GLIBC 符号版本（应只有 GLIBC_2.2.5 等旧版本）---"
objdump -T "$BIN" 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sort -u || true

echo
echo "=== [5] 旧 libc 版本确认 ==="
strings libc223/libc.so.6 | grep -m1 'GNU C Library'
strings libc223/ld-2.23.so | grep -m1 'GNU C Library' || true

echo
echo "=== [6] 显式用旧 loader 运行原版 PoC ==="
set +e
set -x
./libc223/ld-2.23.so --library-path libc223 ./"$BIN"
RC=$?
set +x
set -e
echo "[退出码] $RC"
if [ "$RC" -ne 0 ]; then
  echo "运行失败！" >&2
  exit 1
fi

echo
echo "=== [7] 附加证据：loader 实际加载的 libc 是本地旧版 ==="
echo '--- 旧 loader --list（--library-path libc223）---'
./libc223/ld-2.23.so --list --library-path libc223 ./"$BIN" 2>&1 | head -n 5 || true
echo '--- LD_DEBUG=libs 关键行 ---'
LD_DEBUG=libs ./libc223/ld-2.23.so --library-path libc223 ./"$BIN" 2>&1 >/dev/null \
  | grep -E 'find library=libc|trying file=libc223/libc\.so\.6|calling init: libc223/libc\.so\.6' | head -n 6 || true

echo
echo "=== [8] 运行结束 ==="
