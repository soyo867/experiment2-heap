# 选手材料说明（player/MATERIALS.md）

本目录 `player/` 存放 CloudNote v1.0 的**选手材料**，用于模拟正式 CTF 赛题
「题面与附件单独分发」的形式。它与同仓库内的教师材料分离：选手材料只包含
题面和可运行附件，不包含漏洞分析、利用思路、题解与真实 flag。

## 1. 文件清单

| 文件 | 说明 |
| --- | --- |
| `README.md` | 选手题面：题目名称、背景故事、程序功能与菜单、目标、运行环境、保护信息、注意事项 |
| `cloudnote` | 题目程序（与教师材料 `../src/challenge/cloudnote` 为同一二进制副本） |
| `flag.txt` | **占位 flag**（`flag{placeholder_only_for_local_deploy}`），仅用于本地部署演示，不是本题真实 flag |
| `MATERIALS.md` | 本文件，说明选手材料与教师材料的关系 |

## 2. 与教师材料的关系

完整的教师材料保留在同一仓库的上层目录 `../src/` 中，未做任何删减或裁剪：

| 教师材料 | 路径 | 内容 |
| --- | --- | --- |
| 题目源码 | `../src/challenge/note.c` | 完整 C 源码 |
| 编译脚本 | `../src/challenge/Makefile` | 编译参数 |
| 出题说明 | `../src/challenge/README.md` | 编译、部署与出题视角说明 |
| 完整题解 | `../src/solution.md` | 漏洞分析、利用链推导与运行结果 |
| 参考利用脚本 | `../src/exp/` | `exp.py`、`probe_offsets.py`、`run.sh` |
| 真实 flag | `../src/challenge/flag.txt` | 本题真实 flag |

`player/cloudnote` 与 `../src/challenge/cloudnote` 内容完全相同；`player/flag.txt`
只放占位值，真实 flag 仅保留在 `../src/challenge/flag.txt`。

## 3. 关于「代码开源」要求

本目录只是在同一仓库内额外增加一份「去泄题」的选手版分发副本，用于展示正式
CTF 赛题的题面与教师材料分离形式。完整源码、出题说明、题解、参考 exp 与真实
flag 仍然公开保留在 `../src/`，可复现、可审阅，因此不违反课程「代码开源 /
材料可复现」的要求。选手材料与教师材料是同一仓库内的两套并列视图，不存在
任何代码或报告的删减。

> 注意：请勿将真实 flag 复制进本目录；本目录的 `flag.txt` 必须保持占位值。
