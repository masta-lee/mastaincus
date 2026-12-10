# MastaIncus 操作与发行手册

先读 [OWNER_REQUIREMENTS.md](OWNER_REQUIREMENTS.md)，再读 [AGENTS.md](AGENTS.md) 与 [HANDOFF.md](HANDOFF.md)。当前状态集中在HANDOFF；本文件只保留操作入口、边界和流程。原完整阶段记录保存于[历史操作台账](docs/archive/handoffs/OPERATIONS-through-2a0309c0.md)。

## 维护来源与正式资产

唯一仓库：[masta-lee/mastaincus](https://github.com/masta-lee/mastaincus)，PUBLIC，默认main。最新正式[v1.8.18](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.18)及配套[Agent v1.0.21](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.21)固定产品来源`39b7d90e69bfecdae3c0ba04fed3a091e7505345`。十条同源CI/预览/原生/正式发行全部成功，双签名包、8面板/6Agent公开资产匿名下载、原签名负控/API摘要大小及双OTA清单独立通过。生产#72失败后按原受信helper恢复，#73正常更新成功，唯一后端18健康；208台Agent21运行源已逐台核验，仍23台不可售。追加v1.8.19/Agent22修复未发行/部署，见[当前修复与事故记录](docs/host-pool-kernel-finalization-repair-2026-12-10.md)。旧tag/资产/签名保持，上一版见[v1.8.17验证](docs/release-v1.8.17-validation.md)，历史Debian13 ARM安装仍见[v1.8.15验证](docs/release-v1.8.15-validation.md)。全池48h、真实OSS/公网整机失联及历史灾备/整机可信未验范围保持。

匿名首装：

```bash
curl -fsSL https://raw.githubusercontent.com/masta-lee/mastaincus/main/scripts/install-panel.sh -o install-panel.sh
sudo bash install-panel.sh
```

新脚本支持精确识别并迁移已安装旧官方仓库值，保留自定义仓库与原凭据。用于匹配退役值的历史代码不是当前下载入口；禁止机械替换匹配值、重打旧包或重新seal使不可信内容通过。

原官方安装的更新来源配置：

```dotenv
SYSTEM_UPDATE_RELEASE_REPOSITORY=masta-lee/mastaincus
INCUDAL_AGENT_RELEASE_REPOSITORY=masta-lee/mastaincus
```

## 部署与更新

- 私有业务后端只能有一个Node进程，监听127.0.0.1:3001；用户端与管理端独立源和cookie域。
- 安装根为/opt/incudal，原子OTA使用releases与current软链。原程序/服务/平台/WireGuard/SSH身份保持。
- 已有原子布局使用管理员“版本更新”及原OTA worker；install-panel.sh --upgrade仅供旧式非原子布局。
- Node24 LTS / pnpm9.14.2 / PostgreSQL16；运行版本与已加载库须实证，不按安装版本推断全部生效。
- 安装/OTA/签名组件或发行前必读[v1.8.7事故复盘](docs/postmortem-v1.8.7-upgrade-2026-11-12.md)，保留双架构原旧worker正常升级、已迁移状态、后半程故障回退再升级和实际tar完整核验。

Owner当前已授权本轮项目修复、正式发行及正常主控/Agent更新，v18/Agent21已完成；追加修复仍需相关守卫、双架构、原旧包/原Agent、实际CLI和同源发行门槛，再正常更新核库存。原v18 CLI直接spawn存在权限缺陷，已有原子安装先沿网页“版本更新”的固定root单元；本次受控环境接续不作为后续默认CLI验收。主控现场源码补丁、手改维护hash/journal/期限/重启屏障、清门禁标绿、生产还原或客户操作不在范围。完整签名、DB/支付就绪、原身份与客户保护保持；RUN_DB_CHECKS=0只能在owner明确批准时使用。

## Private Backend Must Run As A Single Instance

The private backend at `127.0.0.1:3001` must run as exactly one Node.js process. Treat a second backend replica as an unsupported deployment. Before enabling multiple processes, move the process-local locks, nonce replay protection, delivery finalization and configuration cache to shared storage with coordinated invalidation.

## 测试与发行顺序

1. 先读受影响代码与守卫，只改必要问题；同批源码冻结后运行对应类型/守卫和可执行实机验证。
2. 源码Git/CI交付按[AGENTS §7.1](AGENTS.md)：已验证实质批次先提交推送工作分支，核完整远端SHA，不反复要求owner重复每步授权；新的暂停/只读限制优先。
3. 跟进同SHA必要CI，保全失败日志并最小修正复验；必要CI全绿后再安全同步main、推送并核main远端/CI，不覆盖别人提交。
4. 正式发版/OTA仍需专项授权与对应门槛：完整双架构预览必需job成功后独立核实际包签名、SHA、来源、权限、链接与完整尾块；全部本轮相关项通过后才沿授权原worker热更新、验证原钱/权限/身份/客户与指定账户流程。
5. 最后沿正式发行授权tag/Release并核公开资产。固定源码交付授权不包括正式发行/生产，Release预期skipped、台账提交、静态测试或候选包不代表正式发行或生产生效。

测试窗口须先备好可执行修复/继续入口，再启动。原失败/旧窗口保留；不要因观察超时就重复启动或用新测试预算放宽产品限制。

签名面板候选的旧worker验收须明确传入与该提交绑定的semver版本：`gh workflow run release.yml --ref <已验证源码分支> -f tag=v<package.json版本>-test.<完整SHA前7位>`。源码分支的该输入不会发布Release，正式发行仍要求真实`refs/tags/v*`及全部必需门槛成功。留空生成的`preview-<SHA7>`不能被旧worker夹具重新标为稳定版本；签名绑定的版本与OTA清单目标必须相同。2026-12-10首轮漏传标签造成12项正确验签拒绝及独立读取版本门禁拒绝，原日志保留，随后在同一SHA用明确semver输入重新构建验证；不得改包、重seal或放宽校验。

## 连接、备份与资料

- 主控/测试机的完整资料保存在 C:/Users/adminuser/.codex/private/payincus/TEST_MACHINES.md 和 ssh-connections.private.json；先复用原身份，不打印/提交密码、token、cookie、私钥或原始数据库。
- Owner已自行轮换主控SSH密码；不使用旧聊天密码或添加新公钥。此前DD机器的IP/密码已按要求删除，不复用。
- 本阶段恢复验收使用真实主控备份保存本机后的隔离模拟，生产未配置阿里OSS；网络隔离先于解密和恢复，保留recoveryHeld。
- 原3116备份应用版本为1.8.14-test.a241daf，先用完全同版原签名包首装/恢复/核账目身份，再另验原worker升新候选；不得改旧manifest/version/tag、重seal或先生产热更绕版本门禁。
- 平台备份不含客户VPS磁盘；恢复面板不能重建客户磁盘、重置密码、账期或网络。

## 当前未闭环

原安全20项中17项已有源码及对应验证，S11/E03/E04仍有完整恢复、系统自动生效与内核实启回滚缺口。具体结果、CI运行和下一步以[HANDOFF](HANDOFF.md)及[当前实机进度](docs/security-validation-progress-2026-11-27.md)为准；不从旧历史“在途/待审”字样推断现在状态。

历史操作台账原文SHA256：82aabc8ca80d73a372275c2f48b34122d2b25fac8d40e1f8197b5a5c597180a0。
