#!/usr/bin/env bash
# 复现 A 第一步：编译并运行 how2heap 2.35 large bin attack PoC
# 用法：bash src/run_poc.sh   （在任意目录执行均可，脚本用绝对路径定位）
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ASSETS="$ROOT/assets"
mkdir -p "$ASSETS"
cd "$HERE/poc" || exit 1

run() { echo "\$ $*"; "$@"; }

{
  echo "################ 复现 A：how2heap glibc 2.35 Large Bin Attack ################"
  echo
  echo "### 0. 环境"
  run bash -c 'ldd --version | head -1'
  run bash -c 'gcc --version | head -1'
  echo
  echo "### 1. 编译（-g -O0，便于 gdb 观察）"
  run make clean
  run make
  echo
  echo "### 2. 运行 PoC"
  run ./large_bin_attack
  rc=$?
  echo "[exit code: $rc]"
} 2>&1 | tee "$ASSETS/run_poc.log"

echo
echo "日志已写入: $ASSETS/run_poc.log"
