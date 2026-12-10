#!/bin/bash
# extract_oldglibc.sh —— 从 Ubuntu 16.04 (xenial) 的 libc6 / libc6-dev deb 中
# 提取旧版 glibc 2.23 的运行时与链接所需文件，保存到 libc223/。
#
# 用法：bash extract_oldglibc.sh
set -e
cd "$(dirname "$0")"

DL=downloads
OUT=libc223
LIBC6_DEB="$DL/libc6_2.23-0ubuntu11.3_amd64.deb"
LIBC6DEV_DEB="$DL/libc6-dev_2.23-0ubuntu11.3_amd64.deb"

echo "=== [1] 检查 deb 文件 ==="
ls -l "$LIBC6_DEB" "$LIBC6DEV_DEB"
echo "--- sha256 ---"
sha256sum "$LIBC6_DEB" "$LIBC6DEV_DEB"

echo
echo "=== [2] 解包 libc6 ==="
rm -rf tmp_libc6 tmp_libc6-dev
mkdir -p tmp_libc6
(
  cd tmp_libc6
  ar x "../$LIBC6_DEB"
  ls -l
  if [ -f data.tar.xz ]; then tar xf data.tar.xz; else tar xf data.tar.*; fi
)
find tmp_libc6 -name 'libc*' -o -name 'ld-*' | sort

echo
echo "=== [3] 解包 libc6-dev ==="
mkdir -p tmp_libc6-dev
(
  cd tmp_libc6-dev
  ar x "../$LIBC6DEV_DEB"
  ls -l
  if [ -f data.tar.xz ]; then tar xf data.tar.xz; else tar xf data.tar.*; fi
)
find tmp_libc6-dev -name 'crt*.o' -o -name 'libc_nonshared.a' -o -name 'libc.so' | sort

echo
echo "=== [4] 拷贝必要文件到 $OUT/ ==="
rm -rf "$OUT"
mkdir -p "$OUT"

# libc6 包：运行时
cp -L tmp_libc6/lib/x86_64-linux-gnu/libc-2.23.so "$OUT/libc.so.6"
cp -L tmp_libc6/lib/x86_64-linux-gnu/ld-2.23.so   "$OUT/ld-2.23.so"
chmod +x "$OUT/ld-2.23.so"

# libc6-dev 包：链接所需
cp -L tmp_libc6-dev/usr/lib/x86_64-linux-gnu/crt1.o          "$OUT/crt1.o"
cp -L tmp_libc6-dev/usr/lib/x86_64-linux-gnu/crti.o          "$OUT/crti.o"
cp -L tmp_libc6-dev/usr/lib/x86_64-linux-gnu/crtn.o          "$OUT/crtn.o"
cp -L tmp_libc6-dev/usr/lib/x86_64-linux-gnu/libc_nonshared.a "$OUT/libc_nonshared.a"
cp -L tmp_libc6-dev/usr/lib/x86_64-linux-gnu/libc.so          "$OUT/libc.so"

echo
echo "=== [5] 结果 ==="
ls -l "$OUT"
echo
echo "--- libc.so 内容（原版链接脚本，含绝对路径，仅作参考）---"
cat "$OUT/libc.so" || true
echo
echo "--- 生成适配本目录的 libc.so（链接脚本，相对路径）---"
cat > "$OUT/libc.so" <<'EOF'
OUTPUT_FORMAT(elf64-x86-64)
GROUP ( ./libc.so.6 ./libc_nonshared.a  AS_NEEDED ( ./ld-2.23.so ) )
EOF
cat "$OUT/libc.so"
echo
echo "--- 版本与符号检查 ---"
strings "$OUT/libc.so.6" | grep -m1 'GNU C Library' || true
readelf -h "$OUT/ld-2.23.so" | grep -E 'Class:|Machine:|Type:'
file "$OUT/libc.so.6" "$OUT/ld-2.23.so" 2>/dev/null || true
echo
echo "--- crt1.o 中与 csu 相关的符号（确认是否需要额外 crtbegin）---"
nm "$OUT/crt1.o" | grep -E '__libc_csu|__libc_start_main| main' || true
echo
echo "--- libc_nonshared.a 中与 csu 相关的符号 ---"
nm "$OUT/libc_nonshared.a" 2>/dev/null | grep -E '__libc_csu|stack_chk' || true

echo
echo "=== [6] 清理临时解包目录 ==="
rm -rf tmp_libc6 tmp_libc6-dev
echo "done: $OUT"
