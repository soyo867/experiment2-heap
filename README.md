# 实验 2B 源码：堆内存溢出的利用

《软件与系统安全》实验 2B 的可复现源码、题目与运行证据。

## 目录结构

```
assigned/            指定题：Large Bin Attack 复现与利用
  src/poc/           how2heap glibc 2.35 PoC + 2.30+ 检查触发程序 + unsorted bin 对照程序
  src/oldglibc/      CTF-Wiki 原版示例（旧版 glibc 2.23/2.25）复现材料
  src/challenge/     自建 CTF 题 NoteVault（源码、Makefile、二进制、flag.txt）
  src/exp/           NoteVault 的 pwntools 端到端 exp
  src/run_*.sh       各复现脚本（run_all.sh 一键，失败时退出码非 0）
  gdb/               gdb 批处理脚本
  RUNBOOK.md         复现手册
design/              自拟题：CloudNote（UAF + tcache poisoning + GOT 覆盖）
  src/challenge/     题目源码、Makefile、二进制、flag.txt、README
  src/exp/           解题 exp、偏移标定脚本、run.sh
  src/solution.md    独立题解
  dev/               生成证据日志用的辅助脚本
  player/            选手版题面（不含漏洞/解法/真实 flag），教师材料仍在 src/
  RUNBOOK.md         复现手册
extra_challenge/     第二道自拟题：FastPad（fastbin dup + tcache stashing + GOT 覆盖）
  src/challenge/     fastpad.c、Makefile、二进制、flag.txt、参考 libc.so.6
  src/exp/           解题 exp 与运行脚本
  RUNBOOK.md         复现手册
evidence/
  assigned/          指定题运行日志（PoC、gdb、缓解检查实测、CTF 题 exp）
  design/            自拟题运行日志（环境、编译、gdb、tcache、exp、20 次稳定性）
  extra/             第二道自拟题 FastPad 运行日志（checksec、单次运行、6/6 稳定性）
SECURITY.md         故意漏洞与运行隔离说明
SHA256SUMS          题目二进制完整性清单
verify_binaries.sh  按 SHA256SUMS 校验
requirements.txt    固定 pwntools 4.15.1
```

说明：重新运行脚本会把日志写入 `assets/`（已被 `.gitignore` 忽略）；已提交的原始实验证据在 `evidence/`，
两者分开存放，避免复跑覆盖历史证据。

## 环境

- Windows + WSL2，Ubuntu 22.04 LTS（glibc 2.35-0ubuntu3.15，x86_64）
- GCC 11.4.0、Python 3.10 + pwntools 4.15.1、gdb

## 复现

```bash
# 指定题：PoC + 缓解检查 + 自建题
cd assigned/src && bash run_all.sh

# 自拟题：编译并运行 exp
cd design/src/exp && bash run.sh
```

以上命令退出码为 0 表示通过；详细步骤与实测输出见各目录 RUNBOOK/README。

## 代码仓库

- 2B 源码仓库：https://github.com/soyo867/experiment2-heap

## 安全与隐私

- 本仓库包含**故意设置漏洞**的课程题目，仅用于授权的本地教学实验，详见 `SECURITY.md`。
- 建议以普通用户、在隔离环境中运行；脚本本身不要求 root。
- 题目二进制完整性见 `SHA256SUMS`。
