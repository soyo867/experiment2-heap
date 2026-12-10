# SECURITY

本仓库是《软件与系统安全》课程实验 2B 的提交材料，**故意包含存在漏洞的堆题目**
（`assigned/src/challenge/` 的 NoteVault、`design/src/challenge/` 的 CloudNote、`extra_challenge/src/challenge/` 的 FastPad）以及利用脚本。

- 这些程序仅用于**授权的本地教学实验**，不得部署为网络服务，也不得用于未授权目标。
- 建议在隔离的虚拟机/容器中以**非 root 普通用户**运行；脚本不要求 root。
- 二进制完整性可用 `bash verify_binaries.sh` 按 `SHA256SUMS` 校验。
- 实验脚本生成的日志写入 `assets/`（已被 `.gitignore` 忽略）；已提交的原始证据位于 `evidence/`。
