#!/bin/bash
# 按 SHA256SUMS 校验课程题目二进制与参考 libc 的完整性
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
