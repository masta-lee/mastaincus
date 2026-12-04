# B1 转发修复与恢复接续

2026-12-04（北京时间）。本轮继续已授权的安全修复、真实备份隔离恢复、完整可信候选热更新与正式发行。当前仍未正式发行或新生产部署。

## 当前实际状态

R40 作用域 `bc381cc0855b469bb817f395ef989e1d` 在 606.678 秒内完成原 OS／SSH pin／新鲜 conntrack 资格，原受保护后端 1.372 秒健康；真实 conntrack adoption 已通过。之后第二次 SSH 自环没有新 banner，在原 30 秒期限以 `B1_SELF_SSH_DEADLINE` 拒绝，尚未建立 strict NFT、安装 C2 或开始 restore。原 actor／QEMU 均自然退出 0、正常关机、无 forced、端口释放，累计 43 次实际启动。

该正常停止盘为 8904572928 字节，SHA256 `61142fdd4c61befb17578ae44c7bd0e10f7b8be08426efc8f06379ac8663b1de`，原 NTFS FileID 保持。R41 停止锚 SHA256 `70a887cf91b6f78433f24316a40037d3bab7e0b4d58ab0869ce802beb174996d`；输入、预算与原生元数据摘要分别为 `17ff4196d5d1c97d8b40adcd4e03b24f01c85527f14840cc414b81e83a955887`、`e5c81db9c718392d78288b4a373a0d3c819e6186b7992d8a78cf5c83c444e597`、`a0cb863a6385c2bdad419d82d67bb5032aa4f2a947d9479efcab28ab06b10e42`。

新 R41 作用域为 `9691f0af0ef947af9be5256f4da6d8eb`。18 项来源／资格／接口／实际旧回执／预算／转发绑定控制自然通过。原生停止守卫 72.150 秒自然 0，453 份私有回执及 210 份原来源完整 pin，没有重算整盘 SHA。原盘准备 SHA256 `83845d0851fc45edd4f0a21439e06ffaf8fed19603d15db9647c44108d024edc`。随后实际启动第 44 次，QEMU PID 13512，creation FILETIME `134408205004205187`；当前尚待资格、真正隔离、原程序恢复续接及正常收口。不能将控制中模拟的两动作输出当成真实恢复通过。

当前 operator 为 131040 字节，SHA256 `7f9d4e98af67da38ede7821fdbe6516f1890b0d80686057f36b7577410c24b8a`；固定 plan SHA256 `a45cd60eb8742c092fa822de8ec4113bb130d3b4c142dc82ecd9b58c83bfee54`。原 128 KiB 来源上限与 7200／420／120／230 秒预算保持。一次性入口为本机忽略目录 `logs/security-b1-recovery-20261204-r41/reviewed/ENTRY.json`，执行中的 session 为 68499；不得再调用旧入口或重新消费当前入口。

## Windows 转发的实际根因与控制

原 QEMU guestfwd 的 TCP chardev 复用一条到 SSH 服务的流；keyscan 结束后，新 guest 连接没有新的 SSH 握手。改为每个连接单独启动 command relay，仍使用原 `restrict=on`、原 hostfwd／guestfwd 地址和端口、原 SSH 身份及 guest 30 秒 banner 期限。

单纯 Win32 pipe／标准 SOCKET 三项控制自然通过，却不足以证明 QEMU 的启动调用。因此在任何新 VM 前，额外调用 QEMU 实际使用的 ARM64 GLib 2.90.1、原 libslirp 所用 `G_SPAWN_SEARCH_PATH=4` 和原始 SOCKET 参数：首先发现 protected runtime 未包含 gspawn 辅助程序；从原已认证 GLib 包精确读出两个辅助程序、仅保存到新私有目录后，又实际报 `Failed to dup() in child process (Bad file descriptor)`。

官方固定源码 `libslirp v4.9.7` 与 `GLib 2.90.1` 确认 SOCKET／CRT fd 的不一致；不把 master 资料冒称固定运行版本。此处只增加本机测试的严格转发适配器：仅接受固定 Python／固定 SHA 的 relay／当前隔离 scope、只允许本机 IPv4 stream socket，用真实 `CreateProcessW` 和原 GLib 管道同步传递真实子进程句柄；不写产品、数据库或恢复成功回执。适配器持有自身 SOCKET 到对应 relay 结束，避免 Winsock cleanup 提前重置共享连接。原 QEMU 运行库未修改，新辅助目录与 relay 源码在本次根执行全程禁止写入和删除。

实际 ARM64 GLib 两次连续新连接均通过：8192 字节完整二进制往返，两次真实子进程 PID／creation 核验、自然退出 0，relay 私有记录也均为 0；无 VM、备份或客户操作。relay SHA256 `19bb4c56f80610aaf7544dca35e81c3a03203960083b4af8924195598bf7d094`；适配器源码 SHA256 `a7de5621ce41fc73101f53bb9af24c2968acc9738d6f781c7fd70bf3d2e7c6ed`，编译二进制 SHA256 `570dc5c82222de8f205de2f3de32e4f91851619937de08cedd48cd19aa0279d7`。固定转发绑定 SHA256 `43f285c8f2685e439e7781a42892242fc4e86e7aae17319071c05506bda10224`。这项为 Windows ARM64 测试宿主的转发控制，不能替代 Linux ARM 的安装、内核或恢复验收。

## Owner 提供的 ARM 测试机已实际使用

- Debian 13 ARM／真实 PostgreSQL 16 的 UTC 连接选项和隔离核验已执行，原后端／PG PID及身份保持。真实 3116 的 147 表／资金／身份核对也有隔离证据，其中 systemctl 适配器范围继续单列，不称完整 systemd 恢复已通过。
- 自动维护 pending 回执在该原 pin ARM 上真实执行了关闭／开启两个分支，原进程保持，零服务动作／零 VM。
- 本轮两次连续 keyscan 及新连接 banner 均核原 SSH 身份，4.72 秒自然 0，原后端／PG PID保持，零 VM／备份读取／服务动作。入口为本机 `logs/security-b1-recovery-20261204-r41/check-owner-arm-ssh.py`，源码 SHA256 `dadbc4f35d66632eec15ad4b8f924974d6d911931d13c7cafbbac2c2919d8562`。

连接资料、原日志、数据库、SSH 身份与凭据仅保存于原仓库外私有目录，不能提交、打印或放入发行资产。

## R41 收口及 R42 实际接续

R41 已完成原开机资格、受保护后端健康、实际 conntrack 及严格隔离和 C2 工具安装，随后恢复工具对原受保护文件的属组断言拒绝。原恢复按 root/incudal、0640 保存该文件；工具误按其它秘密文件的 root/root 规则检查。原失败保留，本轮没有执行 restore。actor/QEMU 自然退出 0、正常关机、无 forced，累计 44 次实际启动；原停止盘 8907325440 B，SHA256 `4572c6ae6b5c17a41bcbf77d890d6a1f97d9dad96eb21bb0c89532a9cd9985fb`，原 NTFS 身份保持。

R42 工具仅对原恢复持有的受保护文件准确检查原属组，完整内容、权限、身份及前后保护仍必须一致，其它秘密文件仍要求 root/root。新工具 15724 B，SHA256 `0a78831b06da8477b5d3de6d83fda27d2cc8343f0f0c482a0532599b7102dab6`。Owner 提供的原 pin Debian 13 ARM 机已实际运行 21 场景，零 skip，原 backend/PG、boot、代码、版本、网络和身份八组保护均保持；完成回执为 `logs/security-b1-recovery-20261204-r42/NEW_ARM_RECOVERY_TOOLS_OWNER_CONTROLS.json`。这项不代表 B1 已恢复成功。

作用域 `43235482fdfb413094ad8d9195ad738c` 已通过来源、停止守卫和原盘准备，于 10:34:48 实际启动第 45 次，QEMU PID9712、creation FILETIME `134408252887078749`。当前原 SSH 已认证，等待本 boot 初始化资格；实际 isolate/restore、完整恢复及正常收口待查。唯一入口 `logs/security-b1-recovery-20261204-r42/reviewed/ENTRY.json` 已消费，不得重新执行。原 128KiB 来源上限与 7200/420/120/230 秒预算保持；operator 只删空行和缩进，完整 AST 保持，新内容 131007 B。

## 最新同提交候选独审

`22553d26e275174f3d02062b60f777179a154799` 的 CI47223279684 attempt2 已核 30/30 成功，完整预览47223441732 attempt1 已核 17 个必需 job 成功、Release 预期 skipped。此前 502 使准备在下载前拒绝；该失败保留，后续取得完整逐 job 元数据后，双包独审已自然成功，无重复派发 CI。

AMD64 tar 221455114 B、SHA256 `46412dddc3623145f3273cf5d35fcf6c6b103886489035188d35036fdf6b90d8`；ARM64 tar 220498043 B、SHA256 `084f82a071320194912f8b25f030a4e48cfc96266f256abad5fe162533216a92`。每架构实际 ZIP/API digest/size、原 Ed25519 发行签名、321 份固定 Git 源码、8 个 ELF、两套组件、权限、链接及完整 tar/gzip 尾块均已核验；各下载一次至 RAM、自然 exit0、stderr 空。完成回执为 `logs/mastaincus-named-22553d26-independent-artifacts/completion.json`。候选版本仍为 `v1.8.14-test.22553d2`，尚未正式发行或新生产部署。

## 本轮执行错误与下一次检查

1. 初始 R41 operator 为 131791 字节，被原 131072 字节上限拒绝。只删除 11 个实际 COMMENT token，比较完整 AST（含 type comments、不含位置）保持一致，压为 130941 字节；随后唯一实际 `serve` 环境增加已验证辅助目录后为 131040 字节。没有提高上限或改变嵌入程序字符串。
2. 原生 GLib 控制准确否定了仅依据 pipe／Win32 子进程测试就开机的推断。缺辅助程序和 CRT fd 错误分别保留；固定版本官方源码及真正 GLib 调用通过后才绑定当前入口。
3. 自写适配器首轮 `GetStartupInfoW` 的返回指针误用可回收 string 字段，独立辅助进程发生 heap corruption；改成不拥有的 IntPtr 字段，保留旧源码／编译物／失败。之后又因过早 Winsock cleanup 使继承 SOCKET 中断；先真实复现，再持有到子进程结束。两类修正均在新 VM 前完成。
4. 新加载器沿用了旧入口至少三参数的检查，只传来源 SHA 时在任何动作前拒绝。仅新加载器改成准确两参数，原加载器保持；重新核来源绑定后才进入实际停止守卫和本次唯一启动。
5. 辅助编译器不正确解析正斜杠参数，改为保有 Windows 绝对路径的 response file；复制含中文审核脚本时默认 CP1252 解码拒绝，改为显式 UTF-8／二进制保存。两次均在读取／构造阶段拒绝，不记验证通过。后续继续使用明确编码和结构化参数。

源码仍为 `22553d26e275174f3d02062b60f777179a154799`。最新 CI [47223279684](https://github.com/masta-lee/mastaincus/actions/runs/47223279684) attempt 2、完整预览 [47223441732](https://github.com/masta-lee/mastaincus/actions/runs/47223441732) attempt 1 的 run 元数据均为 completed／success。本次逐 job API 返回 502，审计准备以 `AUDIT_SOURCE_OR_API_READ_FAILED` 在下载前拒绝；保留该失败，继续取得完整逐 job 与实际双包证据，不据此重跑 CI、跳过包审计或正式发行。

原应用 `v1.8.14-test.a241daf`、备份 3116、R34 原失败／任务及 hold、原 72h 失败、客户／资金／权限／平台身份及两个 OCIWorker 保护目录保持。真实 OSS 云传输、公网 DNS／A 整机失联、全部失陷宿主整机可信重建仍未验收。
