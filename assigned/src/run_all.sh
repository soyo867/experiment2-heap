#!/usr/bin/env bash
# 一键复现 2B 指定题（Large Bin Attack）全部实验内容
#   bash src/run_all.sh
# 依赖：WSL Ubuntu 22.04 / glibc 2.35 / gcc / gdb / pwntools
# 退出码：0 表示全部子项通过；非 0 表示存在失败子项。
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

fail=0
run_step() {
    local script="$1"
    echo "===== ${script} ====="
    if ! bash "$HERE/$script"; then
        echo "[!] ${script} 失败" >&2
        fail=1
    fi
}

run_step run_poc.sh
run_step run_mitigation.sh
run_step run_poc_gdb.sh
run_step run_unsorted_compare.sh
run_step run_challenge.sh

echo
echo "全部日志位于 $(cd "$HERE/.." && pwd)/assets/"
if [ "$fail" -ne 0 ]; then
    echo "[!] 存在失败子项，run_all.sh 返回非 0" >&2
    exit 1
fi
echo "[+] 全部子项通过"
exit 0
