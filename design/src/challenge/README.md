# CloudNote v1.0 —— 堆利用实验题

一道面向「软件与系统安全」课程实验 2B 的原创堆漏洞 CTF 题目。题目故意保留了
一个 use-after-free 漏洞，需要选手组合 tcache safe-linking、unsorted bin 泄露、
tcache poisoning 与 GOT 覆盖完成利用，最终拿到 shell 并读取 `flag.txt`。

> 仅用于课程实验与本地练习，请勿部署到公网。

## 1. 环境要求

| 项目 | 版本 |
| --- | --- |
| 系统 | Ubuntu 22.04 LTS（WSL2 亦可） |
| glibc | 2.35（`ldd --version`，本题在 `2.35-0ubuntu3.15` 上验证） |
| gcc | 11 |
| 调试 | gdb、objdump、python3 + pwntools 4.15.1（仅 exp 需要） |

题目二进制为 64 位动态链接 ELF，依赖宿主机 glibc，不需要额外的 so 文件。

## 2. 编译

```bash
cd src/challenge
make            # 等价于 gcc -O0 -g -no-pie -fno-stack-protector -z noexecstack -Wall -o cloudnote note.c
```

`make clean` 删除二进制。编译完成后当前目录下即可运行：

```bash
./cloudnote
```

程序从**当前工作目录**读取 `flag.txt`（`cat flag.txt`），因此启动前请确认
`flag.txt` 与二进制在同一目录（或手动把 flag 放到启动目录）。

## 3. 运行与部署

本地：

```bash
./cloudnote
```

如果要做成「远程题」形式，可以用 socat 暴露一个 TCP 端口（socat 需自行安装）：

```bash
socat TCP-LISTEN:1337,reuseaddr,fork EXEC:"./cloudnote",stderr
```

然后 exp 通过 `--REMOTE=127.0.0.1:1337` 连接（见 `src/exp/exp.py`）。

## 4. 保护配置

编译参数刻意选择为：

| 保护 | 状态 | 说明 |
| --- | --- | --- |
| RELRO | Partial RELRO | `.got.plt` 可写，允许 GOT 劫持；保留懒绑定 |
| Canary | 关闭 | `-fno-stack-protector` |
| NX | 开启 | `-z noexecstack`，栈/堆不可执行 |
| PIE | 关闭 | `-no-pie`，代码与 GOT 地址固定 |
| SHSTK/IBT | 标记开启 | gcc 默认打上 CET 属性；本题不依赖（内核未强制启用） |

二进制**保留符号与调试信息**（未 strip），方便选手在 gdb 中分析；评分不以
「是否 strip」为考点。

## 5. 目录

```
src/challenge/
├── note.c       题目源码（含菜单、笔记表、四个基本操作）
├── Makefile     编译脚本
├── cloudnote    编译产物
├── flag.txt     flag
└── README.md    本文件
src/exp/
├── exp.py             pwntools 解题脚本（含详细注释）
├── probe_offsets.py   偏移标定工具（换了 libc 版本时用来重新测偏移）
└── run.sh             一键编译 + 运行 exp
```

题面只有程序本身，`flag.txt` 内容为
`flag{h34p_n0t3_n3v3r_f0rg3t_t0_null_th3_p01nt3r}`。

> 选手材料见 `player/`（题面与教师材料分离）：`../../player/README.md`；本目录源码、`src/solution.md`、`src/exp/` 与真实 flag 仍作为教师材料完整保留。
