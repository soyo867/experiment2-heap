#!/usr/bin/env bash
# 一键复现 2B 指定题（Large Bin Attack）全部实验内容
#   bash src/run_all.sh
# 依赖：WSL Ubuntu 22.04 / glibc 2.35 / gcc / gdb / pwntools
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

bash "$HERE/run_poc.sh"            || echo "[!] run_poc.sh 失败"
bash "$HERE/run_mitigation.sh"     || echo "[!] run_mitigation.sh 失败"
bash "$HERE/run_poc_gdb.sh"        || echo "[!] run_poc_gdb.sh 失败"
bash "$HERE/run_unsorted_compare.sh" || echo "[!] run_unsorted_compare.sh 失败"
bash "$HERE/run_challenge.sh"      || echo "[!] run_challenge.sh 失败"

echo
echo "全部日志位于 $(cd "$HERE/.." && pwd)/assets/"
