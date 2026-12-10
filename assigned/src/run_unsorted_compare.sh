#!/usr/bin/env bash
# 对照实验：验证 glibc 2.35 中 unsorted bin attack 已被检查拦截（预期 abort）
# 用法：bash src/run_unsorted_compare.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ASSETS="$ROOT/assets"
mkdir -p "$ASSETS"
cd "$HERE/poc" || exit 1

run() { echo "\$ $*"; "$@"; }

{
  echo "################ 对照实验：glibc 2.35 的 unsorted bin attack 已被拦截 ################"
  echo
  run bash -c 'ldd --version | head -1'
  echo
  echo "### 编译"
  run make unsorted_bin_attack_blocked
  echo
  echo "### 运行"
  run ./unsorted_bin_attack_blocked
  echo "[exit code: $?]"
} 2>&1 | tee "$ASSETS/run_unsorted_compare.log"

echo
echo "日志已写入: $ASSETS/run_unsorted_compare.log"
