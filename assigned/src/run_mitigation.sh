#!/usr/bin/env bash
# 复现 A 第三步：演示 glibc >= 2.30 新增的两条 large bin 完整性检查
# 期望结果：两次运行都以 SIGABRT 结束，并打印出对应的 malloc_printerr 信息
# 用法：bash src/run_mitigation.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ASSETS="$ROOT/assets"
mkdir -p "$ASSETS"
cd "$HERE/poc" || exit 1

run() { echo "\$ $*"; "$@"; }

{
  echo "################ 复现 A 附加：glibc 2.35 的两条 large bin 检查 ################"
  echo
  echo "### 0. 先确认本机 glibc 2.35 中确实存在这两条检查信息"
  run bash -c "strings /lib/x86_64-linux-gnu/libc.so.6 | grep 'largebin double linked list corrupted'"
  echo
  echo "### 1. 编译"
  run make large_bin_attack_mitigation
  echo
  echo "### 2. mode 1：篡改 bk_nextsize，进入常规分支 -> 触发 (nextsize) 检查"
  run ./large_bin_attack_mitigation 1
  echo "[exit code: $?]"
  echo
  echo "### 3. mode 2：篡改 bk，通过 nextsize 检查后 -> 触发 (bk) 检查"
  run ./large_bin_attack_mitigation 2
  echo "[exit code: $?]"
} 2>&1 | tee "$ASSETS/run_poc_mitigation.log"

echo
echo "日志已写入: $ASSETS/run_poc_mitigation.log"
