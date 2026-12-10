# RUNBOOK —— 实验 2B 指定题（Large Bin Attack）复现步骤

本目录是 2B 指定题的完整交付：原理分析、how2heap PoC 复现、自建 CTF 题与 pwntools exp。
所有日志（`assets/run_*.log`）都是在本机 WSL Ubuntu 22.04 / glibc 2.35 中真实运行得到的原始终端输出。

## 1 环境要求

| 项目 | 要求 |
| --- | --- |
| 系统 | WSL2 Ubuntu 22.04（内核 x86-64） |
| C 库 | glibc 2.35（本机 `Ubuntu GLIBC 2.35-0ubuntu3.15`） |
| 工具 | gcc 11.4.0、make、gdb 12.1 |
| Python | `/usr/bin/python3`，已安装 pwntools 4.15.1 |
| 其他 | 无需联网、无需 apt install |

进入工作目录（WSL 内，路径含中文与空格，注意引号）：

```bash
cd '/mnt/f/软件系统与安全/_exp2_work/2b_assigned'
```

## 2 一键复现

```bash
bash src/run_all.sh
```

该脚本依次执行：

1. `src/run_poc.sh`：编译并运行 how2heap 2.35 PoC → `assets/run_poc.log`
2. `src/run_mitigation.sh`：验证 glibc 2.35 两条 large bin 检查 → `assets/run_poc_mitigation.log`
3. `src/run_poc_gdb.sh`：gdb 逐阶段观察 large bin 链表 → `assets/run_gdb_largebin.log`
4. `src/run_unsorted_compare.sh`：Unsorted Bin Attack 对照实验（被拦截）→ `assets/run_unsorted_compare.log`
5. `src/run_challenge.sh`：编译自建题、功能/UAF 演示、exp 端到端、gdb 观察 win 变量
   → `assets/run_challenge_build.log`、`run_challenge_manual.log`、`run_challenge_uaf.log`、`run_exp.log`、`run_gdb_challenge.log`

> **注意**：如果需要用现有日志生成报告截图（PNG），请**直接使用当前 `assets/*.log`**，不要先重跑脚本。
> 重跑时 ASLR 会改变每次运行的具体地址，导致日志数字与 `section.md` 正文引用的数字不一致（技术结论不变）。
> 如需重跑，请以新日志为准同步更新正文数字。

## 3 分步复现与预期输出

### 3.1 复现 A：how2heap Large Bin Attack PoC

```bash
cd src/poc
make clean && make
./large_bin_attack            # 退出码 0
```

预期（关键行，具体地址随 ASLR 变化）：

```text
[*] 攻击目标：target 全局变量
    &target = 0x..., 初始值 = 0x0 (0)
...
[8] 结果验证：
    &target = 0x..., target = 0x... (一个很大的十进制数) = 0x...
    p2 chunk = 0x...（与上面的 target 相同）
[+] 断言通过：target 已被覆盖为 p2 的 chunk 地址（一个很大的堆地址）
[+] Large Bin Attack（glibc 2.35，smallest 分支）复现成功！
```

### 3.2 复现 A 附加：两条 large bin 检查

```bash
cd src/poc
make large_bin_attack_mitigation
./large_bin_attack_mitigation 1   # 预期：malloc(): largebin double linked list corrupted (nextsize)
./large_bin_attack_mitigation 2   # 预期：malloc(): largebin double linked list corrupted (bk)
```

两次运行都会因 `malloc_printerr` 触发 SIGABRT（bash 退出码 134），这是**预期行为**，用于证明 glibc 2.30+ 的两条检查真实生效。

### 3.3 复现 A：gdb 观察

```bash
bash src/run_poc_gdb.sh
# 等价于：
cd src/poc
gdb -q -batch -x ../../gdb/largebin_poc.gdb ./large_bin_attack
```

gdb 默认关闭 ASLR，因此日志中地址为 `0x5555...` / `0x7ffff7...` 的固定形式；可以观察到：

- `free(p1)` 后 `p1->fd/bk` 指向 unsorted bin 头（`main_arena+96`）；
- `malloc(0x438)` 后 `p1->fd/bk` 指向 large bin 头（`main_arena+1104`），`fd_nextsize/bk_nextsize` 指向自身 chunk；
- 篡改后 `p1->bk_nextsize = &target - 0x20`；
- 最终 `*(&target) = p2 chunk 地址`。

### 3.4 对照实验：Unsorted Bin Attack 在 2.35 被拦截

```bash
cd src/poc
make unsorted_bin_attack_blocked
./unsorted_bin_attack_blocked     # 预期 abort，退出码 134
```

预期输出包含：

```text
malloc(): unsorted double linked list corrupted
```

说明 2.35 中经典 unsorted bin attack 已不可用，这也是 2B 选择 Large Bin Attack 的原因之一。

### 3.5 复现 B：自建 CTF 题 NoteVault

```bash
cd src/challenge
make clean && make               # 生成 challenge（-no-pie，vip_score @ 0x4040e0）
./challenge                      # 手动交互（flag.txt 需在当前目录）
```

目标变量地址可用 `nm challenge | grep vip_score` 确认：

```text
00000000004040e0 B vip_score
```

正常交互示例（对应 `assets/run_challenge_manual.log`）：add 两个笔记 → show → vip center（`vip_score = 0`）→ exit。

UAF 泄露示例（对应 `assets/run_challenge_uaf.log`）：`add(0,0x428)`、`add(1,0x18)` 作为 guard、`delete(0)`、`show(0)`，
dump 的前 16 字节即 unsorted bin 的 `fd/bk`（libc 地址）。

端到端利用：

```bash
cd src/exp
python3 exp.py
```

预期：exp 逐阶段打印堆布局、libc/heap 泄露、篡改字段，最终输出：

```text
[+] [7] 程序输出: VIP check passed! vip_score = <p2 chunk 地址> >= 0x10000
[+] [8] 收到 flag: flag{L4rge_B1n_4tt4ck_1n_gl1bc_2.35_NoteVault}
[RESULT] flag = flag{L4rge_B1n_4tt4ck_1n_gl1bc_2.35_NoteVault}
```

### 3.6 复现 B：gdb 观察 win 变量

```bash
bash src/run_challenge.sh         # 其中会先用 exp --record-input 生成重放输入，再执行 gdb
# 或手动：
cd src/challenge
gdb -q -batch -x ../../gdb/challenge_vip.gdb ./challenge
```

`gdb/challenge_vip.gdb` 在 `check_vip()` 上下断点，可看到攻击前 `vip_score = 0`，触发 large bin attack 后
`vip_score` 变成 `p2` 的 chunk 地址（gdb 环境 ASLR 关闭，值为 `0x4056e0`，十进制 4216544），随后程序打印 flag。

> 重放输入 `assets/challenge_exp_input.bin` 是 exp 实际发送的字节。gdb 环境地址与记录时不同，
> 但 smallest 分支不会解引用 `p1->fd/bk/fd_nextsize`，所以仍然能成功——这本身也验证了对分支行为的理解。

## 4 关键路径与文件

| 路径 | 说明 |
| --- | --- |
| `src/poc/large_bin_attack.c` | how2heap 2.35 PoC 的改编版（逻辑一致，增加打印/断点/断言） |
| `src/poc/large_bin_attack_mitigation.c` | 故意触发 2.30+ 两条检查的对照程序 |
| `src/poc/unsorted_bin_attack_blocked.c` | unsorted bin attack 在 2.35 被拦截的对照程序 |
| `src/challenge/challenge.c` | 自建 CTF 题源码（菜单 + UAF 漏洞 + vip_score win 判定） |
| `src/challenge/challenge` | 已编译好的 Linux x86-64 ELF（-no-pie，带调试信息） |
| `src/challenge/flag.txt` | 题目 flag（自建题，内容为出题人指定） |
| `src/exp/exp.py` | pwntools 端到端利用脚本 |
| `gdb/*.gdb` | 两份 gdb batch 脚本 |
| `assets/run_*.log` | 全部真实运行日志（报告证据） |

## 5 遇到的问题与解决

1. **gcc 默认 PIE 导致全局变量地址随机**：`section.md` 4.2 节的自建题要求 `vip_score` 地址固定，编译时加 `-no-pie`；验证方式 `readelf -h` 输出 `Type: EXEC`、`nm` 得到固定 `0x4040e0`。
2. **如何保证 win 判定读到被覆盖的值**：把 `vip_score` 声明为 `volatile`，并用 `-O0` 编译，防止编译器把“从未被程序赋值”的全局变量优化成立即数。
3. **UAF 演示一开始 show 不到 unsorted bin 指针**：`free(p1)` 时 `p1` 紧邻 top chunk，被合并进了 top，内容仍是原数据；在 `p1` 后面增加一个 `0x18` 的 guard chunk 后，再 free 就进入 unsorted bin，dump 前 16 字节为 libc 指针。
4. **exp 的地址断言过严**：最初用 `fd > 0x7F0000000000` 判断是否泄露 libc，实际 ASLR 下 libc 可能映射在 `0x75...`，改为 `fd > 0x100000000000` 并通过 `fd == bk` 校验。
5. **没有 pwndbg/gef**：环境只有原版 gdb，因此全部观察用 `gdb -q -batch -x script.gdb` + `x/`、`printf` 完成，没有依赖任何插件。
6. **pwntools 的 BytesWarning**：运行 exp 时加 `-W ignore::BytesWarning` 使日志干净，不影响功能。
7. **目录名含中文/空格**：脚本内部全部用 `"$(cd "$(dirname ...)" && pwd)"` 自定位，不依赖调用时的当前目录。


## 六、原版实例复现（CTF-Wiki 引用示例，旧版 glibc 2.23）

为对应指导书链接页面的原始示例（how2heap 旧版 `large_bin_attack.c`，`stack_var1/stack_var2` 版本），
在隔离目录中使用旧版 glibc 2.23（Ubuntu 16.04 的 `libc.so.6` + `ld-2.23.so`）复现；**不替换系统 libc**。

```bash
cd assigned/src/oldglibc
# 已附带：原版源码、旧 libc 运行库、已链接产物 large_bin_attack_original
./large_bin_attack_original          # 使用相对 .interp/RUNPATH 指向 libc223/
# 或重新构建（需要 downloads/ 中的 deb；提交包不包含 4.5MB deb，按 get_oldglibc.ps1 重新下载）
bash build_and_run.sh
```

实测关键结果（完整日志 `../assets/run_oldglibc_original.log`）：

```text
p1 chunk = 0x555560a9d000  p2 chunk = 0x555560a9d360  p3(victim) chunk = 0x555560a9d7a0
&stack_var1 = 0x7ffddcce2928 (0)   &stack_var2 = 0x7ffddcce2920 (0)
stack_var1 = 0x555560a9d7a0   stack_var2 = 0x555560a9d7a0   (= victim chunk)
[+] original Large Bin Attack reproduced on glibc 2.23
```

说明：CTF-Wiki 页面写的是“用 glibc 2.25 的 loader”；2.25 并非 Ubuntu 默认版本（16.04=2.23、16.10/17.04=2.24、17.10=2.26），
2.23–2.25 的 large bin 插入路径相同且均无 tcache，因此使用 2.23 复现原示例等价且可验证；正文 2.6 节与 notes 已说明该版本口径。
