#!/bin/bash
# 对照实验：把同一份原版源码放到现代 glibc 2.35 环境直接编译运行，观察效果。
# 目的：说明为什么原版复现必须隔离到旧版 glibc（供 section 6.4 引用）。
cd "$(dirname "$0")"
BIN=/tmp/lba_modern

echo "=== [0] 现代 gcc 默认链接原版源码（要求 glibc 2.35 运行时）==="
echo '$ gcc -O0 -g -fno-stack-protector -no-pie -Wno-unused-result large_bin_attack_original.c -o /tmp/lba_modern'
gcc -O0 -g -fno-stack-protector -no-pie -Wno-unused-result large_bin_attack_original.c -o "$BIN" 2>&1 || true
echo
echo '$ objdump -T /tmp/lba_modern | grep __libc_start_main'
objdump -T "$BIN" | grep __libc_start_main || true
echo
echo '$ objdump -T large_bin_attack_original | grep __libc_start_main'
objdump -T large_bin_attack_original | grep __libc_start_main || true
echo

echo "=== [1] 对照 1：在现代 glibc 2.35 上直接运行原版示例（tcache 生效）==="
echo '$ /tmp/lba_modern'
"$BIN" 2>&1
echo "[退出码] $?"
echo

echo "=== [2] 对照 2：现代 glibc 2.35，但用 GLIBC_TUNABLES 关闭 tcache（迫使 chunk 走 bins 路径）==="
echo '$ GLIBC_TUNABLES=glibc.malloc.tcache_count=0 /tmp/lba_modern'
GLIBC_TUNABLES=glibc.malloc.tcache_count=0 "$BIN" 2>&1
echo "[退出码] $?"
echo

echo "=== [3] 对照 3：用旧 loader 加载现代 gcc 默认链接产物（应因 GLIBC_2.34 符号版本失败）==="
echo '$ ./libc223/ld-2.23.so --library-path libc223 /tmp/lba_modern'
./libc223/ld-2.23.so --library-path libc223 "$BIN" 2>&1
echo "[退出码] $?"
