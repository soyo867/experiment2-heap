# CloudNote v1.0

> 本题是「软件与系统安全」课程实验 2B 的自拟 Pwn 题，面向 64 位 Linux 平台。

## 1. 题目信息

| 项目 | 内容 |
| --- | --- |
| 题目名称 | CloudNote v1.0（云笔记） |
| 题目类型 | Pwn（Linux x86-64） |
| 难度 | 中等 |
| 题目目标 | 读取与程序同目录下的 `flag.txt` 文件内容 |
| flag 格式 | `flag{...}` |
| 附件 | `cloudnote`（题目程序）、`flag.txt`（占位 flag） |

## 2. 背景故事

「灵感速记」团队开发了一款随手记录灵感的云笔记服务，CloudNote v1.0 是它的第一个公开版本。程序把用户创建的笔记保存在运行时分配的内存中，并通过一个命令行菜单提供新建、查看、修改和删除笔记的功能。

上线前做例行安全自查时，团队发现服务端目录里除了 `cloudnote` 程序之外，还放着一份记录着真实 flag 的 `flag.txt`。现在你拿到了服务端程序的二进制副本和一份用于本地练习的占位 `flag.txt`，请对 CloudNote v1.0 进行安全测试，读取与程序同目录的 `flag.txt`。

> 本题仅用于课程实验与本地练习，请勿将程序部署到公网，也不要对任何非本人可控的服务器进行测试。

## 3. 程序功能

程序启动后打印标题并进入循环菜单：

```
  1. New note
  2. Edit note
  3. Show note
  4. Delete note
  5. About
  0. Exit
> 
```

各选项的功能与交互如下：

| 选项 | 功能 | 交互说明 |
| --- | --- | --- |
| `1. New note` | 新建一条笔记 | 依次输入槽号 `slot>`、笔记大小 `size>` 和笔记内容 `data>`，成功后提示 `note created` |
| `2. Edit note` | 修改一条笔记 | 输入槽号 `slot>`，再输入与创建时长度相同的新内容，提示 `note saved` |
| `3. Show note` | 查看一条笔记 | 输入槽号 `slot>`，程序打印 `content: ` 后输出笔记内容 |
| `4. Delete note` | 删除一条笔记 | 输入槽号 `slot>`，提示 `note removed` |
| `5. About` | 关于信息 | 打印版本与程序简介 |
| `0. Exit` | 退出 | 打印 `bye` 后退出 |

补充说明：

- 笔记槽位固定为 16 个，槽号范围为 `0`～`15`。
- 每条笔记的大小限制为 `0x10`～`0x4f0` 字节（十进制 16～1264 字节）。
- 已被占用的槽位不能重复创建笔记；非法槽号会提示 `invalid slot`，大小越界会提示 `unsupported size`。
- 菜单中的数字按行读取，行首空白会被忽略。
- 输入笔记内容时，程序会连续读取恰好 `size` 字节的**原始数据**，不会额外补换行或结束符；因此二进制内容、多行内容都可以作为笔记。在交互式终端中，回车产生的换行符也会被当作 1 个内容字节计入长度，建议使用脚本精确发送 `size` 字节。

## 4. 运行环境

| 项目 | 要求 |
| --- | --- |
| 操作系统 | Linux x86-64；Ubuntu 22.04 LTS（WSL2 亦可） |
| glibc | 2.35（题目在该环境的 `2.35-0ubuntu3.15` 上验证） |
| 其他依赖 | 题目程序为 64 位动态链接 ELF，依赖宿主机 glibc，不需要额外的 libc 或 ld 文件 |
| 调试工具 | gdb、objdump 等可选，非必需 |

本地运行方式：

```bash
# 将 cloudnote 与 flag.txt 放在同一目录，然后：
chmod +x cloudnote
./cloudnote
```

Windows 下可使用 WSL2（Ubuntu 22.04）：

```bash
wsl -d Ubuntu-22.04 -- bash -lc "cd /mnt/f/<题目所在目录> && chmod +x cloudnote && ./cloudnote"
```

本题为本地靶机形式，没有额外的远程连接地址；`flag.txt` 与程序位于同一工作目录。

## 5. 程序保护信息

对题目程序执行 `checksec` 的真实结果如下（环境：Ubuntu 22.04 / glibc 2.35）：

| 保护项 | 状态 |
| --- | --- |
| RELRO | Partial RELRO |
| Stack Canary | No canary found（未启用） |
| NX | NX enabled（开启） |
| PIE | No PIE (0x400000)（未开启） |
| SHSTK / IBT | Enabled（gcc 默认打上的 CET 属性，当前主机未强制启用） |
| 符号 / 调试信息 | not stripped，含 debug_info |

程序信息：

```
cloudnote: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically
linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0,
with debug_info, not stripped
```

## 6. 注意事项

1. 本题仅用于课程实验与本地安全练习，请勿部署到公网或对他人环境发起测试。
2. 附件中的 `flag.txt` 为**占位值**（格式与真实 flag 相同，仅用于本地练习）；正式评分以课程靶机中部署的 `flag.txt` 为准。
3. 请使用题目提供的原始二进制进行测试，不要替换、重编译或重新打包后再提交结果。
4. 本题的 `flag.txt` 需与程序位于同一工作目录；如果启动目录中缺少该文件，请将 `flag.txt` 复制到启动目录。
5. 题目程序保留了符号与调试信息，允许使用 gdb 等工具进行分析。
6. 若程序在某个操作后直接退出，请检查槽号是否合法、输入长度是否与笔记声明的大小一致。

## 7. 提交

读取到真实 flag 后，按 `flag{...}` 格式提交。
