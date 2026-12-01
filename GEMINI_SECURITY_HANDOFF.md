# 给 Gemini 的安全、系统补丁与备份恢复交接

本文保留11月30日交给Gemini时的详细历史快照。2026-12-01 owner已明确要求“看交接本和代码情况，接着做”，已恢复原授权的安全20项、分批验证提交推送及CI接续；本文件下文的327源码、R24和“停止新增”均为历史证据。当前结论以[HANDOFF.md](HANDOFF.md)顶部接续为准。尚未完成的工作不能因这份交接被记成完成。

12月1日接续：48a5d58a已推两分支；源码CI46524305789终态27成功／3个POOL_DISK_OPERATIONS_PENDING失败，完整预览46524307934终态15成功／双fresh失败／Release跳过。10个旧worker升级全成功，原ARM rollback/current已越过旧失败。当前仅修原生准备等待、首次缺status及共享PG断言，产品9e／GateFalse保持；本地类型、host-pool、28自动控制及完整system-update已自然0，新同来源CI／预览待。R25实际累计第28次启动后正常关闭，3116未读；新停止盘8335785984B／891a1f24…，R26仅解析候选未prepare／启动。原72小时终点2026-11-30T09:05:07.355Z已过且未完成，不重置。两个OCIWorker保护目录保持。

上述测试修复已保存d12959f0并实际完成源码CI46539458981的30／30及完整预览46539520432的17必需任务；两架构自然timer运行库激活、幂等、hold／坏回执拒绝与共享PG零重启的完整日志已核，GateFalse／nativePackageUpdatesFalse保持。当前本批产品已改为b466c6f7…（429373B），新增完整签名Before索引的私有证据续接，旧9e／spend／12请求20秒／所有权限与原包proof保持；planner287本地自然0（77原平台或新增Linux专用skip）、lab122（5原skip）及28自动控制和相关守卫已过，新同来源CI／ARM完整事务待。B当前4349捕获已自然0并私有保存2份完整catalog；超过旧4084上限且原72h已过，未accepted／VM／3116。以HANDOFF顶部最新实际证据为准，不将本段或下文旧快照当整体完成。

证据时间使用工具实读 UTC，避免本机、客户端和旧聊天日期混用。本文主快照取于 `2026-11-30T04:06:18Z`，最终CI状态复核于 `2026-11-30T04:26:29Z`，后续日志补充见末节。原备份恢复 72 小时窗口的绝对终点是 `2026-11-30T09:05:07.355Z`，接手先读当前 clock，不能沿用本文的“剩余时间”。

## 1. 先看这几个结论

1. 原安全清单共 **20 项**：**17 项已有源码修复及对应验证，S11／E03／E04 三项仍未整体闭环**。17 项不代表所有生产环境都已经生效，也不代表全平台灾备已经通过。
2. 当前源码 HEAD 为 `327480962ddfde83ecb2a44d711fe7bc11af8530`，已经原子推送到公开仓库 `masta-lee/mastaincus` 的 main 和工作分支。最新一批只有测试诊断与交接记录，没有新增产品放行。
3. 当前32748096源码 CI **46349822895 已终态30／30成功**。前一提交4a的46341774943也30／30成功。源码CI不能代替下面失败的完整实机链路。
4. 4a 的完整预览 **46341775425** 失败：**14 个必需任务成功、3 个失败、Release skipped**。失败为双架构 fresh-install 和 ARM `rollback/current`；10 个原 worker 升级场景是 **9 成功、1 失败**，不是全部成功。
5. 内核运行 **46341779194**：AMD64 完整启动及回滚成功，ARM64 原期限内失败。ARM 完整 kernel payload 解析耗 **16917ms，CPU 16913ms**；进入它前 cold 已用 **55584ms**，已超过真实 gateway→host 的 55 秒期限。单纯再省几次 SHA 不能解决完整冷准备流程。
6. 新独立 ACK/DROP 运行 **46349847835** 已双架构失败，但新诊断终于定位到明确位置：固定 `/usr/sbin/ip` 在 `os.open(..., O_NOFOLLOW)` 返回 **errno 40／ELOOP**。nft 的只读查询正常、完整文件身份及 SHA 前后相等。**具体 vendor alias 目标尚未核实，兼容修复尚未实施，真正 NS ACK／DROP 还没有跑起来。**
7. B1 的原 3116 备份 **尚未读取或恢复**。R24 已正常关机；没有新 B1 VM 在运行。第 3761 行的真实后台失败已查明，但历史专项接续候选 **尚未编写、冻结、独审或远程执行**。旧 adapter 仍正确拒绝它。
8. 正式版仍 **v1.8.14**。目标主控最近验证为任务 68 的 **v1.8.14-test.ad2ca04**。本轮没有再部署、正式发版、生产恢复、DNS 切换、客户数据操作或凭据轮换。

## 2. 项目目标、授权与不可削弱的边界

接手顺序：

1. `C:/payincus/OWNER_REQUIREMENTS.md`
2. `C:/payincus/AGENTS.md`
3. `C:/payincus/OPERATIONS_HANDOFF.md`
4. `C:/payincus/HANDOFF.md`
5. 本文及对应专项证据。

Owner 的原目标是：**A 单机同时担任唯一主控和管理网关，A 完全失联后，在 B 全新安装并从真实 OSS 恢复，原宿主自动重连 B，客户实例及账目保持正常。** 管理 UI 必须完整、简单，本机不填本机 SSH；外部网关再填外部地址和密码。恢复面板备份不能覆盖或重建客户 VPS 磁盘。

原会话已授权分批验证、commit／push、同提交 CI、专用隔离测试，最后完整可信候选热更新及指定测试账户验收、条件式发行。此次交接停止本 agent 的新实现；后续模型仍须遵循 owner 的既有授权和最新指令，不能把交接里的建议当作额外高危动作授权。

仍未授权：生产还原、生产 DNS／客户数据操作、凭据轮换、现场改源码、重新 seal 或放宽签名／身份。不得修改旧备份 manifest／version／tag 使其匹配新包。

业务后端必须且只能有 **一个 Node 进程实例**。保持原资金、权限、平台／WireGuard／SSH／Incus 身份和客户数据。恢复保护 `recoveryHeld` 不能人工清绿。原 55／59／60 秒网络期限、12 请求／20 秒 before-source 预算、128KiB 内核脚本上限和所有内容校验不能扩大来换取通过。

安装／OTA／发行相关改动先读 `C:/payincus/docs/postmortem-v1.8.7-upgrade-2026-11-12.md`。原旧包 worker、迁移留库回退状态、后半程故障回滚再升级、实际 tar 全内容核验分别是门槛，首装通过不能代替。

本阶段生产未配置阿里 OSS；当前 B1 是真实主控备份保存本机后的隔离恢复演练。Owner 此前说明没有可用于独立公网演练的 DNS 更新权限，真实公网 DNS 切换与 A 整机完全失联由 owner 后续测试。因此不能把本机夹具／独立 NS／短时断网说成真实公网 OSS 灾备完成。

## 3. 当前工作区与保存批次

仓库：`https://github.com/masta-lee/mastaincus`，公开，唯一维护来源。旧官方仓库已退役；保留在源码里的旧值可能是精确迁移匹配值，不要机械替换。原 v1.8.14 和 Agent v1.0.16 资产、tag、签名保持。

工作目录：`C:/payincus`；PowerShell；执行环境为 Windows。审批策略 `never`、文件权限 unrestricted；不要传 `sandbox_permissions`。本机检查工具 Node v24.18.0、Python 3.14；Linux CI 常为 Python 3.12，AST 序列化曾因此发生差异。

工作分支：`codex/financial-integrity-audit`。HEAD：`327480962ddfde83ecb2a44d711fe7bc11af8530`。交接前产品工作区干净，保留无关未跟踪项：`.taste-skill/`、`0`、`logs-temp-hardening-types.txt`。不要擅自删除它们。本文及本次交接快照是新文档，另看最终 `git status`。

| 提交 | 已保存内容 | 限制 |
| --- | --- | --- |
| ae8624edb33c9253182724793092f4167bef99b8 | fresh 内核副本 FD／proof 绑定；原 service／timer 自动激活测试 | 不等于 ARM 内核或自动激活全部成功 |
| af04f6eae3a1dc621049034184a793968f6c3115 | ARM Debian 同架构 TCG 入口；旧静态守卫入口修正 | 不伪称 KVM；完整 ARM 事务未通过 |
| 5feef77d90b962257302a1144e12a4ea07195263 | fresh helper 去两次冗余完整读取；成员 64KiB；稳定 AST 空字段布局 | 保全部 source 前后 SHA 和最终 cache 全核 |
| 54ddde146fe912f7c78fdfe95070a4b07a4ce312 | 独立真实 ACK／DROP 和 POSIX 清理 CI | CI 无平台 DB，不能代替 B 全保护 |
| 4a3b67a8066152de9c7f43c9647a6634c1671cc2 | 自动激活固定安全诊断、完整 payload span、Linux7.0 counter 兼容 | 新真实运行仍发现失败 |
| 327480962ddfde83ecb2a44d711fe7bc11af8530 | 原 snapshot budget 数字诊断；NS 固定 errno／受信源码位置诊断；HANDOFF 当前结论 | 仅诊断，未修 vendor alias／分阶段协议／3761接续 |

327 本地验证：14 架构控制自然 0；全 lab **114 方法，109 执行通过／5 原平台 skip，37.583 秒**；server type-check、安全修复、平台备份、平台备份中断守卫均自然 0；Bash 语法及 diff-check 通过。没有因为这批仅测试诊断重复双端前端构建，也没有宣称全量 `pnpm test` 在最终 HEAD 全跑。

## 4. 原 20 项：做了哪些，验证到了哪一层

权威逐项台账：`C:/payincus/docs/security-audit-2026-11-22.md`、`C:/payincus/docs/security-repair-2026-11-22.md`。下表汇总已保存结果；原台账的旧“在途”描述是历史，不能直接当当前状态。以下本地／隔离验证不自动变成生产部署证据。

| 编号 | 已修源码／已验证范围 | 当前计数 |
| --- | --- | --- |
| S01 | 刷新 token 摘要不再作为外部登录凭据；真实 PG／HTTP 正常与攻击拒绝、认证资料恢复回归 | 17项内 |
| S02 | DB 写者伪造会话／权限资料的认证防护，真实 PG 伪造拒绝及正常业务 | 17项内 |
| S03 | 2FA 恢复码严格认证、原子一次性消费，正常密码／恢复及篡改拒绝 | 17项内 |
| S04 | 远程存储连接期 DNS、重定向和数据通道 SSRF 门禁；本机 S3／WebDAV／SFTP／FTPS 流 CRUD、坏身份／私网拒绝 | 17项内；生产存储未全面验 |
| S05 | Incus 终端 HTTP／WS／重连、旧 host test 共用登记服务器 pin；假 TLS 零 POST、缺／坏 pin 拒绝、受信迁移与排队控制 | 17项内；所有真实宿主效果另验 |
| S06 | OAuth code／refresh 锁内当前权限与原子消费；真实 PG 并发每凭据只成功一次，封禁／禁用／撤销拒绝 | 17项内 |
| S07 | 配置／通知凭据严格加密、旧资料迁移；PG、SMTP 真 TLS／错误证书／明文 AUTH 零发送、邮件／TG 业务回归、加密恢复 | 17项内；外部 TG 单独核 |
| S08 | SFTP 固定 host key，实际传输／坏服务器身份拒绝 | 17项内 |
| S09 | FTPS 控制和数据 TLS、证书验证、控制字符拒绝；实际上传／下载／删除及坏身份控制 | 17项内；旧不安全服务不能自动冒认可信 |
| S10 | 应用／审计／通知／更新输出脱敏，Nginx 票据 URL 不记录、语法／reload／幂等 | 17项内；生产日志 ACL／旁路及旧 worker 历史日志未全面核 |
| S11 | 业务／迁移角色分离、低权限 dump、root restore、DDL／迁移写拒绝、147表加密恢复；原 PG22 和两端原生客户端控制 | **未闭环：完整3116恢复／B全保护** |
| R12 | 有界流／响应／XML／解析／并发预算，取消后实际退出前仍占槽，429 后恢复；四协议本机流 | 17项内；未以32GiB满额实传作为证据 |
| R13 | Agent HTTPS、origin／redirect、防重放、响应动作 HMAC、独立 Ed25519 包签名、版本／架构／二进制hash与重启中断控制 | 17项内；最新生产旧 Agent 升级效果另核 |
| R14 | 管理员15min／用户1h、CSP、外置主题、生产Cookie边界；双端 build、Chrome 三语 CSP／inline 拒绝、Nginx配置 | 17项内；最终生产入口仍须核 |
| R15 | Action 固定 SHA、最小发布权限、PGDG／Zabbly key 固定、可变快捷命令退役、artifact认证／预算 | 17项内；最新完整包与失败升级要继续 |
| E01 | 内嵌 Incus 安全基线及原功能 patch，7.0.1→7.6；真实 UUID／PID／boot／磁盘／sysinfo、跨版前进及回退再升 | 17项内；不据此允许任意宿主热换 |
| E02 | Agent Go／内嵌 daemon 编译和传递依赖升级；双架构编译／原生14场景及 Go 公告适用性检查 | 17项内；系统运行库与最终发行身份另核 |
| E03 | 主控／网关 Node／PG／glibc／相关程序的受控事务及恢复，AMD Debian13完整八阶段成功 | **未闭环：自然timer／ARM完整事务／生产生效** |
| E04 | 宿主包／库／服务／内核受控维护；AMD Alpine3.24 linux-virt grub启动与回滚成功 | **未闭环：ARM完整内核／后续更高补丁／完整许可矩阵** |
| E05 | JS 工具链、前端与出站库公告／实际可达性核查与传递依赖修复，相关构建／业务回归 | 17项内 |

资金链另见 `C:/payincus/docs/financial-audit-2026-11-22.md`；已做真实 PG 篡改、回调、余额、购买、续费、加密备份往返。不要承诺能凭旧快照恢复从未备份的较新付款。数据库行连同签名一起删除、整组历史签名重放、最高主机权限与信任根整体失陷仍是实际能力边界；安全事件见 `C:/payincus/docs/security-incident-2026-11-24.md`。

## 5. S11／B1：恢复仍卡在哪里

### 5.1 已真实通过的范围

- 原独立 PostgreSQL **22** 个场景已完成；原 source／target 两端 **6 个原生客户端控制**已完成。累计实际 source26／target25 是启动／操作次数，不是26／25个成功产品场景。
- R30 target 真实自然关机、QEMU exit0、句柄／端口／两路输出收口；统一 B after 核旧行、72认证、七组及 SQL3a 保持。范围名为 `fixed-pg-api-caller-fixture`，不代替整平台恢复。
- B1 R24 原两组件完整 verifier **23.320432491 秒**，达到原25秒调度余量门槛，原30／180秒限制保持。
- R24 prefix／verifier通过后，在 isolate 因 `B1_ESTABLISHED_EGRESS_ACKED` 拒绝，未读取3116。actor自然0、正常guest关机、无forced清理、日志已排空。

### 5.2 原 ACK 判据的问题与新独立测试

原 TCP_INFO offset24 是 `tcpi_unacked`。它为0不能独立证明远端收到了真实 ACK。原 output -150 默认 drop，仅放 lo 和 sport22 的 established管理回复；测试源端口≥1024不匹配sport22放行。旧失败不能直接解释成真实泄漏。

新测试要求同时观察同socket cookie／state、bytesAcked不变、bytesSent实际增加、notSent或unacked保留、精确tuple DROP counter增长、peer不收数据，且解除仅新匿名NS的DROP后有真实peer／ACK正对照。原parent网络／modules／其它六namespace必须前后一致；自身进程组定向清理。NS只在一次性无平台数据库的runner执行，原B仍须全库保护。

代码入口：

- `C:/payincus/scripts/fixtures/backup-isolation/native-ack-netns.py`
- `C:/payincus/scripts/fixtures/backup-isolation/test-real-posix-lifecycle.py`
- `C:/payincus/scripts/test-backup-isolation-ci.sh`
- `C:/payincus/scripts/test-controller-runtime-architecture.py`
- `C:/payincus/.github/workflows/host-kernel-alpine.yml`，显式 `backup-isolation`，默认仍 `kernel`。

前轮46331875515：Linux7.0没有独立nft_counter，尚未执行NS。已查官方7.0 Makefile：counter编入nf_tables、Kconfig无独立NFT_COUNTER。只接受已加载独立counter，或明确7.0并已加载nf_tables；旧／未知缺模块仍拒绝，实际counter／DROP仍要规则实证。

46341783050：两架构5个真实POSIX控制均过，NS parent snapshot前OSError，旧日志没errno。

**最新46349847835**：两架构POSIX控制均过，随后 `main:515 → parent_snapshot:294 → command:270`，固定 `ip` 的 NOFOLLOW open **errno40**。nft只读已自然exit0且root/root、单链接、完整9字段身份和SHA前后一致。未进NS，`failureEvidence=null` 不能解释成parent-after完整通过。

下一候选只能在核实实际发行版alias后处理固定vendor别名：仍NOFOLLOW打开canonical目标；严格核alias／父目录／target root身份、单链接、安全mode、前后身份和完整SHA。不接受任意resolve、不删NOFOLLOW、不宽泛吞OSError。**目前连alias的确切目标都还没有取证，不要把 `/usr/sbin/ip → /usr/bin/ip` 写成已核事实。**

最新完整私有日志（各完整job只取一次）：

| 文件，位于仓库外 `C:/Users/adminuser/.codex/private/payincus/security-gemini-handoff-20261130-r1/` | 字节 | SHA256 |
| --- | --- | --- |
| ns46349847835-amd64.full.log | 42682 | 4d8516e56654c2c3ccada4dc891014696e796ad0ae63119defac203795ce874c |
| ns46349847835-arm64.full.log | 43315 | 6d3c0b498812740959079b3f17b9bdb52817674bea0fa1c9b18c7b98e203d6b8 |

### 5.3 B1真实停止锚、预算与旧盘陷阱

正确最后停止锚来自 `C:/payincus/logs/security-b1-r24-budget-lineage-20261130-r1/BUDGET_AND_STOP.json`：

- scope：`8ce9a97f4b094ac0a37ca9afa70e2703`
- boot：`1993bc9e-0570-4240-9f03-78c0745269b4`
- 原QEMU PID17256／creation134404569197491681，已正常停止；PID不能当现在仍运行。
- 盘：`C:/Users/adminuser/.codex/private/payincus/security-b1-firstboot-6e15084184674be0bda1ce2fbd8eff23/disk.qcow2`
- **8281849856B／SHA256 `8c19002544ba3702d2818558ab8320fe023a4f3f0a15eec26e0cc00e500a4007`**。
- 原identity／ACL／单链接／无reparse及normal stop锚保持；新boot前先独审精准继续来源，不随手重建盘／key／seed。
- 原窗口：7200总／420 SSH／120 probe／230 finalize reserve，verifier25 margin／30 worker／180 standalone。旧R24窗口剩余 **0**。
- 原实际started共 **27**：working disk 25（含最初firstboot1＋standalone24），旧overlay诊断2。不是27次成功；失败开机也必须计入。
- 只曾计划额外最多 **1 次**具名恢复，仍未独审冻结／执行，不把别的PG预算套给B1。

**陷阱：** `logs/security-b1-recovery-20261130-r24/current-stopped-disk.json` 是R24准备时继承R23的旧输入，仍写 `077c27…／8281194496B`。不能拿它当R24最终停盘。正确是上面的BUDGET_AND_STOP及对应R24 finalStop。

72小时：起点`2026-11-27T09:05:07.355Z`，终点`2026-11-30T09:05:07.355Z`。不能随新cut／新scope重置。交接主clock04:06:18Z距终点约4h58m49s，这只是当时值。

### 5.4 3294／3572检查点与3761失败

旧3294：884行，331025B，完整SHA `256db85f…`。已真实成功3572：1162行，452173B，完整SHA `4ace2e12…`；原成功receipt `847088…`。原非日志SQL保护投影：

`3a2f4cfe7342fd61f5c688bf389d109b77dec1f8a0e5ef9b0c9d6b3d10ec15ba`。

原a80 adapter只接3294。R3曾误交3572，触发`B_R30_CHECKPOINT_WITNESS_CHANGED`，未NS／VM／3116；R4纠正角色后准确拒绝真实3761。

新root-only `C:/payincus/logs/security-b1-checkpoint3572-20261130-r2/adapter3572.py`：15420B，SHA `a581b9a59187359ca54406ad3f1d019ca2359e12952abea77ab8457a54060254`；17纯控制过，**未远程执行**。先用原a80全核3294→3572，再固定已成功3572作为cut；原future函数对象／bytecode、512条及72h终点保持。仍拒3761，没有新远程entry。

截至最后3785捕获，3294 suffix491／512只余21；3572 suffix213／512余299。现在实际seq没有重新读取，不能把299当当前余量。3572窗口超过4084仍必须拒绝，不能自动将失败capture变成accepted checkpoint。

3761：

- action `system.expiry_enforcement`，真实failed，failureCount2，`EXPIRY_AUTO_RENEW_SCAN_FAILED`。
- run `04f3f14b-e8a4-4085-be7f-5649af1daaa9`；没有matching START。
- 固定原backend PID279415／boot／NRestarts18的journal：22:40:13.246595出现 **Expiry run history write failed**，随后auto-renew，22:40:18.478968 Prisma **P2028／不能在规定时间开启事务**；同期多worker连接／事务获取超时。
- 源码允许START best-effort写失败后继续，本轮final独立create留下真实failed。已确认直接失败机制；**为何当时连接获取超时，CPU／I/O／连接容量原因尚无实证**。
- 之后3762–3785 **12轮自然START／FINISH，全部failureCount0／lastError null**，同PID／boot／NRestarts；原884／1162全行、72认证和SQL3a保持。未靠B写入／重启造恢复。
- observer没有保存完整全库catalog向量。因此八个core及SQL比较不是“当前七组live全过”。后续原live auditor仍须读完整catalog及七组。

证据：

- `C:/payincus/logs/security-b1-failure3761-journal-analysis-20261130-r1/JOURNAL_ANALYSIS.json`，SHA `ead62a1505e4b0e2dce2abda9c232b16a7981bb71a6a3893a5d733d1fb55eee4`。
- 同目录`CONTINUATION_REVIEW.md`，SHA `c36316f2785b28fa79ddfb862f564967927dc845581692f99b9533f2f57840ae`。
- 原journal：仓库外`C:/Users/adminuser/.codex/private/payincus/security-b1-failure3761-journal-8f5ae79b58c24c90a6ab4cf473d6ab3f/stdout.bin`，249066B／SHA `b4d10d92e52233cc7b456ee1ddca4dc4fae28f27ad22a7b6b47a4d903c1c5139`。
- 3785完整历史SQL投影1561540B／SHA `47077493e217f8f66cc70b4dc9710a25790e9b3d20875d48323f994dd3d5b72d`；只当观测证据，未当accepted。

### 5.5 历史接续方案究竟有没有做

**没有。** 只完成方案与clock／容量检查。本轮没有写3761专项候选代码，没有冻结／独审／控制验证／B调用／VM／3116读取。

Root仅原则认可可以对已经查清且自然恢复的单条真实历史失败进行显式审查；这不是owner额外授权，也不是已经接受3761，更不是准许放宽未知future。接手者必须自行审清是否可在原授权内实施。

方案需要明确改变原两条历史规则：固定id3761＋完整rowSHA／六字段／NULL actor／时间在原future判定前识别；孤儿列表2901／3176另增加仅3761。仍输出failed／count2／原错误，不合成START，不关闭任何active run，不按错误码／超时泛化允许。

附加必须绑定原成功3572来源、旧884／1162全行、完整3785 SQL／journal／12轮rowSHA、原72认证／SQL3a／backend身份、当前live catalog与七组、原future函数bytecode／512／72h／300秒最多3读4MiB。任何一项不一致仍拒绝。原副本与失败证据不改。若不认可专项改变，旧规则继续拒绝3761并明确B未通过。

产品持久化缺口（START写失败如何使最终历史可查且幂等）只是后续最小改进方向，未实现。不能通过加大连接超时、伪造历史或删掉3761让恢复绿。

### 5.6 真正备份恢复剩下的链路

原3116备份应用版本 **1.8.14-test.a241daf**。必须先完全同版原签名包首装／恢复原库及平台／网关／SSH／Incus身份，保持recoveryHeld、核备份之后较新钱／权限／任务，再单独验原worker升级新候选。不能拿最新327包直接恢复旧备份、改manifest或重新seal。

在原B保护和真实网络隔离通过前不得解密／读取3116。随后还需完整恢复、原客户／账目保持、恢复保护解除条件、原worker可信升级、指定流程实验。真实OSS／公网DNS／A整机失联／原宿主自动重连／客户持续连接是独立验收，当前均不能声明完成。

## 6. E03：主控／网关系统维护

产品文件：`C:/payincus/scripts/system-security-inventory.py`，**424718B**，完整SHA：

`9e17814cafdf4a20cc72fdd7ed54c5589bc2b30c8f827eddb493c7212bb0a432`。

`AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED=False`（第88行），生产Gate保持关闭。一次性首装测试仅翻受信来源的唯一编译bool进行原自动入口测试，不是产品开放。

### 6.1 已通过

- 原27个Linux/root客户端／Boot恢复方法有同AST通过证据；Windows跳过不能覆盖这些Linux证据。
- AMD Debian13／glibc2.41 完整八阶段 **46307797935**：install→candidate→installed→reboot→database→client→recovery→complete全部pass，原backend／PG／配置／资金／认证及libc maps保持，原single PG launch与客户端自主恢复，QEMU自然0及正常poweroff。
- 该运行工具来源45a、候选run46286811745／f84完整SHA已固定。不要无输入变化重跑已成功AMD八阶段。
- 已有Node／PG精确APT事务、原native dump、停止／启动确认、配置／env／unit／include／maps恢复、半包故障自主恢复与真实PG控制。它们不能代替自然timer完整路线。

### 6.2 自然timer首装失败

af04预览46325368010：15必需成功／双fresh失败，10旧worker升级成功；AMD约12秒，ARM约4分52秒，只输出通用`NATIVE_RUNTIME_LIBRARY_ACTIVATION_FAILED`，当时不能判断是否同根因。

4a补四个test-only安全诊断：

- `scripts/test-runtime-automatic-worker.py`：21212B／98d5319d…
- `scripts/test-runtime-automatic-adapter.py`：14752B／56b1d1ea…
- `scripts/test-runtime-library-activation.py`：15104B／849183f8…
- `scripts/test-automatic-worker-controls.py`：17532B／17a62ed9…

仅实际codeID／globals／module code绑定的固定类型／字面码、phase及已有unit结果，最多4KiB；不打印未知对象／args／env／paths／locals。原6native helper／argv／scope／MainPID／Invocation／预算不变。21控制及cleanup2零skip通过。冻结证据在`C:/payincus/logs/e03-automatic-diagnostic-20261130-r1/FINAL_FREEZE.json`。

4a fresh最新已确认：

- AMD：prepare中原MainPID零断言遇到**10630活动worker**，真实失败是此断言，尚未修复。
- ARM：local `activate_runtime_libraries` 调用数断言失败，最新unit自然exit0。不能把日志中的旧`PLAN_REJECTED`历史输出当成本轮产品抛错。
- 代码解释候选：`set_due`经persist，patchState为failed时会重设+300秒，第一次自然tick可能只更新Gate策略而未执行激活。**实际applyReturns.kind尚未取到，不能把这个候选当已确认运行路径。**
- 两fresh完整日志与进一步来源说明见末节代理冻结补充。当前没有产品修复。

另有ARM `rollback/current` job141599337770失败，完整日志已保存到本次仓库外交接目录：`preview46341775425-arm64-rollback-current.full.log`，123925B／SHA `77895c263beee373178fed6a21419779db7f328049b3d03765cd28bb2df45d0b`。**交接时尚未完成该第三失败根因分析，必须单列继续，不能说9个旧升级成功就全部完成。**

### 6.3 ARM完整系统事务

入口显式ARM64同架构TCG，官方Debian13镜像337641472B／SHA：

`178e4a70e7a35e1dc7f3b5c319fb30dea8878a948d0ae7447756597871f12b7c`。

原候选：run **46286811745**／commit **f84b6a70ac8e56607f483efe761a2b70d0b98acf**／arch **arm64**。不采用workflow旧默认ad2。

46330001091：97预检零skip、artifact认证成功，真实guest启动／安装成功（安装约20分钟）；candidate在`SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE_L535_FROM537`失败，后续installed／reboot／database／client／recovery／complete未到。失败SIGTERM不是自然关机成功。

第535行实际是`snapshot_read.spend`的原**12请求／20秒预算检查**，不是vendor不存在的证据。本轮327只读取原受信9e闭包requests及elapsed数字并附到原错误，预算不改。

327源码：lab58845B／SHA `27bddcaaf7d89127d9716651a194c5803fbea2c431a0050b3aae1001f2d0efd1`；test72749B／SHA `59b717c9444bee138ff29a6613ad1dbc9c5411f0711354bb6828e412add89852`。预算8新控制自然0，代理全113自然0／35.361秒，Root加NS控制后全114自然0。

新具名运行 **46349961687**：同327测试工具、上述原f84候选／arm64；job141620977679，最终复核已completed **failure**。预算数字和完整日志补充见末节，没有实施新的预算修复。

### 6.4 未集成package／matrix候选

`C:/payincus/logs/e03-package-native-20261130-r1/FINAL_FREEZE.json` 保存原型：产品430391B／SHA fe79c3b1…，3原函数变、204保持，GateFalse；300 guards，226执行／74Linux skip，22新增全过。

逻辑是旧live版本升级不强加新的before安全floor、target满足已有startupfloor，unknown tuple／依赖整份defer，旧认证journal先恢复，无真实vendor delta明确exit4。没有真实APT／VM／SSH／vendor delta。**未集成、未生产、不能复制后直接开Gate。** 先解决真实fresh首因，再独审此候选。

## 7. E04：宿主包与内核

产品：`C:/payincus/server/templates/host-kernel-maintenance.py`，**130704B**，SHA：

`8801fb4540b4295033b13a02e95c8dd319684c86014595c1f897eec66f1cfea6`。

生产许可：`C:/payincus/server/src/lib/host-kernel-maintenance-plan.ts:157` 的 `NATIVE_VALIDATED_HOST_KERNEL_PAIRS` 仍 `Object.freeze([])`。只验一个tuple不允许未知branch／lts／extlinux。

### 7.1 已修的真实问题和保留的防护

- 真实depmod生成模块模式0644→0600差异：仅该子进程umask022修正，原mode检查不松。
- fresh副本仅允许两次rename造成的ctime变化，持原NOFOLLOW FD；source-before／temp／source-after三次fullSHA保留。helper仅省staged/native两次对同已完整temp proof的冗余读取，不能复用未知缓存。
- 成员read64KiB、tar流仍10KiB。真实41812652B APK基准1279成员／372DTB结果完全一致；Windows基准不当ARM真实加速。
- 最终完整cache_manifest、两次offline simulate、默认copy／旧中断／reactivation路径保留；128KiB上限、1672／2104诊断锚、原8／10／59秒不变。
- read1基准约1.6%墙钟差／CPU相同，未据此改产品。

### 7.2 真实结果与新根因

AMD64 **Alpine3.24／linux-virt／grub** 多轮完整启动及两类回滚成功；4a的46341779194 x86_64 job141594893619成功。两架构6个真实Linux端口控制零skip；SO_REUSEADDR测试通过。旧errno98缺真实端口状态，不能擅定TIME_WAIT为原根因。

成功包含回滚后**同候选reactivation**，不等于第三个更高版本patch事务。后续更高补丁、其它tuple与完整生产许可仍未验。

ARM4a job141594893263失败，span：

- payload整段16917ms，selfCPU16913ms。
- 进入剩3416ms，返回剩-13501ms。
- 两原APK fullSHA 592／599ms；主体解析＋逐member SHA＋DTB／metadata校验约15726ms／CPU15724ms。
- cold在payload前已用55584ms。不是网络wait或fresh helper耗时占主因。
- 原helper三copy SHA仍3calls，helper两SHA正常，9个公开摘要无drop／unavailable。

真实通道是gateway→host **55秒**、native wire **59秒**、外层SSH **60秒**。直接native59秒成功也不能自动证明gateway55秒通过。

精确诊断三源：

- `scripts/test-host-kernel-boot-native.sh` 33387B／SHA `8198f5ea41eedc23f1a31662ea5146a307e93288e380ea0f3c986eedc47009fd`
- `scripts/host-kernel-lab.py` 40053B／SHA `4cb02f48311861a4271cb8e869c564aa23afbe86327591e29cc91116c3165fd2`
- `scripts/test-host-kernel-maintenance.py` 378293B／SHA `96f9dac319dcf37d30ef156ea08995ff99c9e1462099a6f45864dec37a1ee620`

241守卫规划，141执行通过／100Linux专用skip；实际code／globals／filename三独立负对照拒绝。证据目录`C:/payincus/logs/e04-payload-span-20261130-r1/`。其中SOURCE_AUDIT的`newNativeSpanExecuted=false`是CI前历史快照，不覆盖之后实际span结果。

### 7.3 尚未实施的分阶段方向

候选方向：把已完整认证的cold源准备，与完整payload＋两simulate＋末次全核拆成两个原期限有效nonce步骤。第一阶段仅源准备、不做pkg／boot写；第二次必须重新完整核当前源／身份／绑定，原内容／漂移／并发／重启／中断／过期保护保持。

这涉及inspect持久阶段、可信缓存绑定、队列规则和旧协议兼容，不是简单性能优化，**尚未实现或批准spec**。Gemini需审真实调用链与现有测试后定精确方案，不能照本文擅自开放协议。

现有inspect合法blocked结果原6小时重查、transport异常5分钟重试；prepare原20分钟／最多2次特定错误重试。暖缓存新nonce重查还未实际验，不能盲改harness或把重跑碰巧过当产品正确。

## 8. 执行中犯过什么错误，哪些已纠正

这些是agent／验收流程的问题，不能当作已经修复的产品漏洞，也不能隐去失败。

| 错误事实 | 已做纠正／仍需避免 |
| --- | --- |
| 把阶段汇报、交接或局部通过当成持续修复终点；活动CI只留“在途”未核终态 | Owner多次明确要持续闭环；本文列全部活动／失败ID。此次停止新修复是owner明确改为交接，不是宣称完成 |
| 对空闲／已完成代理用send_message，以为能启动新工作，遗漏真实日志分析 | 已改用followup_task；send_message不会唤醒idle。交接时各代理已收到停止新增实现要求 |
| R3把3572／1162新witness交给只接受3294／884的旧adapter | R4恢复输入角色；新3572副本单独全核旧链，原失败留存，仍拒3761 |
| 从通用BEFORE_SOURCE_UNAVAILABLE或相邻legacy代码推断vendor不存在／产品要求未来dump | 逐函数读准确入口；L535是原budget spend，3670是validated_runtime_package_plan。新数字诊断只观测不绕过 |
| Windows上大量Linux skip仍容易被当整体通过；Python3.14 AST空字段与3.12不同造成静态守卫假失败 | 分列执行／skip／实机；固定旧Git来源的稳定AST空字段布局，不能与当前实现自身比较 |
| 旧Linux恢复fixture未映射固定路径、没持旧FD导致inode可能复用、没支持真实ActiveState | 仅修fixture并在Linux续跑原27方法；不能放松产品路径／身份／停止确认 |
| 默认root umask导致depmod0644变0600，只有内容hash诊断未显示mode | 新mode差异诊断定根因，子进程umask最小修正，原严格mode仍保 |
| 多轮ARM每次只加局部diagnostic或省小读取，未先量完整payload主耗时 | 新span终于定位16.9秒CPU主体；不能继续靠重复同输入或松期限修；分阶段正确性仍待 |
| 原tcpi_unacked=0被误当远端ACK证明 | 改真实字节计数／DROP／peer正负控制方案，实际NS仍未运行通过 |
| 没预先核新Linux7.0 counter模块布局和实际ip vendor alias，连续CI在准备期失败 | counter有官方来源最小兼容；新ip errno40明确定位，但alias目标及修复未做。不得删除NOFOLLOW |
| 最新预览曾只聚焦双fresh，遗漏第3个ARM rollback/current失败 | Root在交接逐job核14success／3failure，保存第三失败完整日志，单列未分析 |
| B1累计27started，多个旧scope／prepare计划仍混杂，可能把R23盘SHA当最终R24 | 已核最终8c190…及normal stop，历史started全计、旧窗口0；额外最多1具名boot尚未执行 |
| `gh run view --log`未终态有时不给完整日志，0B或观察超时易误认终态；同run并发抓日志可invalid ZIP | 按固定job串行取完整日志一次，私有存SHA；0B不算证据、观察超时不重派 |
| 本轮Root直接`pnpm test -- --only`被PowerShell／pnpm拒；把only当regex又无匹配 | 改用`node scripts/run-tests.mjs --only security-repair`及`--only platform-backup`，真实3守卫自然0；两个失败命令不算测试通过 |
| 两个run-tests并行同秒生成相同日志目录 | 本轮依据各真实命令自然exit和输出，不把可能覆盖的summary当独立证据；后续分批避免同名summary冲突 |

没有证据证明本轮违反生产凭据／客户数据边界。原主机整体失陷事件的root密码登录→pubkey线索、准确add命令／秘密外传仍未完全查清，不能声称彻底清除或未经授权轮换。

## 9. 给 Gemini 的建议接手顺序

这是建议，不代替独立审查，也不放宽owner授权。

1. 读owner／AGENTS／操作手册／本文，核git与clock；保存已有日志，不清理原失败。327源码CI46349822895已成功、ARM46349961687已失败，先复用完整失败日志取准确预算原因。当前没有Root PTY／本机B1 VM等待。
2. 从最新NS errno40定位固定ip别名，先取得真实vendor／包文件来源，做严格canonical＋alias身份控制和有意义负对照，再同提交两架构ACK／DROP；不触碰原B网络／数据。
3. 独立审B1原成功3572链／3761单条历史方案，若决定允许实施，完整证据和原future bytecode必须保持；查当前seq与72h余量，不accepted失败capture。当前七组live/catalog仍缺，必须原auditor真正执行。
4. NS和原B保护全部通过后，才审额外最多1次新具名B1恢复；使用正确R24停盘及原a241daf同版签名包，先原3116恢复，再原worker升新候选。不能因72h快到便绕门槛。
5. E03两fresh：分别处理AMD原MainPID断言与ARM实际applyReturns／persist调度路径；第三ARM rollback/current失败另查。保原自然timer与phase，不将历史PLAN_REJECTED当最新原因，先定位再改最小根因。
6. ARM完整系统事务用新数字预算诊断区分12请求耗尽或20秒耗尽；原签名before proof／source约束不变。package/matrix原型之后单独审，Gate不开。
7. E04先审分阶段inspect的正确性、协议兼容／缓存／漂移／nonce／queue，保55／59／60秒和全部核验；AMD已验tuple结果保留，补ARM／后续更高候选／实际gateway通道，之后才评许可矩阵。
8. 相关源码／类型／守卫／实机／完整预览全部通过，再独立核新两架构tar签名／SHA／全部路径与权限，原worker可信热更新及指定账户流程；最后条件式发行。每批实质代码修复按owner原规则保存push并核同提交CI，不提前发布。

安全的只读检查入口：

```powershell
git status --short
git rev-parse HEAD
gh run view 46349822895 --json headSha,status,conclusion,jobs
gh run view 46349961687 --json headSha,status,conclusion,jobs
gh run view 46349847835 --json headSha,status,conclusion,jobs
gh run view 46341775425 --json headSha,status,conclusion,jobs
```

不要无必要重抓已有同run完整日志；复用下面私有证据和SHA。`pnpm test:check`只是清单校验；专项可以`node scripts/run-tests.mjs --only <一个字面关键字>`。改前端必须route守卫／类型／双端build／实浏览器。Linux原生行为必须Linux验证，Windowsskip不代替。

## 10. 私有资料与证据位置

凭据只在仓库外本机私有档案，不打印、不贴给远端模型、不上传Git／CI artifact／Release：

- `C:/Users/adminuser/.codex/private/payincus/TEST_MACHINES.md`
- 同目录`ssh-connections.private.json`
- 同目录`TEST_MACHINES_STATUS.md`。Owner最新已确认前两台专用公网机不可用，仅第三台可用；沿原SSH身份核，不接受未知新指纹、不重复索取已有密码。三台用途原授权可按测试需要重分配，但生产边界保持。

如果Gemini只收到本文、没有本机文件访问，它无法取得原backup／private witness／disk／完整日志。需要owner让它在同一工作区接手或提供必要的**脱敏**证据；不要把私有目录整体发到外部。

关键公开本地证据目录：

- `C:/payincus/logs/security-b1-r24-budget-lineage-20261130-r1/`
- `C:/payincus/logs/security-b1-recovery-20261130-r24/`
- `C:/payincus/logs/security-b1-checkpoint3572-20261130-r2/`
- `C:/payincus/logs/security-b1-failure3761-journal-analysis-20261130-r1/`
- `C:/payincus/logs/e03-automatic-diagnostic-20261130-r1/`
- `C:/payincus/logs/e03-snapshot-budget-diagnostic-20261130-r1/`
- `C:/payincus/logs/e03-package-native-20261130-r1/`
- `C:/payincus/logs/e04-payload-span-20261130-r1/`

`logs/`大部分是忽略的本地材料，不能假定全在GitHub。原始数据库／journal／SSH／备份／失败日志在仓库外私有目录，公开目录通常只含脱敏摘要和固定hash。

较旧总体进度文件`docs/security-validation-progress-2026-11-27.md`、`logs/security-active-root-state.json`有落后字段。本文和本次交接快照优先；原历史留存，不从旧“仍在途／未提交”推断现在。

## 11. 最后冻结补充与运行终态

最终只读状态：`2026-11-30T04:26:29Z`。源HEAD仍32748096，不因交接改产品／开启Gate／派新运行。此刻原72h距终点约4h38m38s，暂停不会停止计时。

- 327源码CI：46349822895，completed success，30／30。
- 原f84 ARM事务：46349961687／job141620977679，completed failure。
- NS46349847835已completed failure，双架构errno40位置已保存。
- 4a源码CI46341774943成功30／30；4a完整preview46341775425失败14／3；4a内核46341779194 AMD成功／ARM失败，预期跳过其它模式不当通过。

B1子任务已完成交接冻结，无自己的活动PID／session，没有新B调用／VM／3116／Git／测试：

- `C:/payincus/logs/security-b1-failure3761-journal-analysis-20261130-r1/GEMINI_SUBTASK_HANDOFF.md`，SHA `82cf2774454bdbdea323306d8e6fb03370ab7f495b2a9815071154a65c9ff88d`。含完整3294／3572／a80／R29-R30来源与私有witness定位，建议本机接手优先读此附录。
- 同目录`PAUSE_STATUS.json`，SHA `0ce42a4980c5dc97894e33a3521ed750f4bb1b260fe33f7890ef60c342a67f1d`。

用户要求交接后本agent不再推进新修复。此前活动CI没有取消，最终已取得上述终态；没有将失败标为通过，也没有为交接延长原72h窗口。
