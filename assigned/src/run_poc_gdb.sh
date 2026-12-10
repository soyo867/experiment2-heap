#!/usr/bin/env bash
# 复现 A 第二步：gdb 观察 large bin 链表与插入过程
# 用法：bash src/run_poc_gdb.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ASSETS="$ROOT/assets"
mkdir -p "$ASSETS"
cd "$HERE/poc" || exit 1

run() { echo "\$ $*"; "$@"; }

{
  echo "################ 复现 A：gdb 观察 large bin 链表与插入过程 ################"
  echo
  run bash -c 'gdb --version | head -1'
  echo
  echo "### gdb -q -batch -x gdb/largebin_poc.gdb ./large_bin_attack"
  gdb -q -batch -x "$ROOT/gdb/largebin_poc.gdb" ./large_bin_attack
  rc=$?
  echo "[exit code: $rc]"
} 2>&1 | tee "$ASSETS/run_gdb_largebin.log"

echo
echo "日志已写入: $ASSETS/run_gdb_largebin.log"
