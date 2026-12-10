# 陶四能_202618015059011_ex2B_src

软件与系统安全 实验 2B：堆内存溢出的利用（源码、题目与证据）。

## 目录结构

```
assigned/            指定题：Large Bin Attack 复现与利用
  src/poc/           how2heap glibc 2.35 PoC + 2.30+ 检查触发程序 + unsorted bin 对照程序
  src/challenge/     自建 CTF 题 NoteVault（源码、Makefile、二进制、flag.txt）
  src/exp/           NoteVault 的 pwntools 端到端 exp
  src/run_*.sh       各复现脚本（run_all.sh 一键）
  gdb/               gdb 批处理脚本（观察 large bin 链表 / vip_score 改写）
  RUNBOOK.md         复现手册
design/              自拟题：CloudNote（UAF + tcache poisoning + GOT 覆盖）
  src/challenge/     题目源码、Makefile、二进制、flag.txt、README
  src/exp/           解题 exp、偏移标定脚本、run.sh
  src/solution.md    独立题解
  dev/               生成证据日志用的辅助脚本
  RUNBOOK.md         复现手册
evidence/
  assigned/          指定题运行日志（PoC、gdb、缓解检查实测、CTF 题 exp）
  design/            自拟题运行日志（环境、编译、gdb、tcache、exp、20 次稳定性）
README.md
requirements.txt
```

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

详细步骤与实测输出见各目录的 RUNBOOK/README，报告中的运行结果均来自 evidence/ 下的原始日志。
