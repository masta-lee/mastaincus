# Gemini R35 接手

Owner随后最新明确「你做完吧，修完修好。发新版」，当前agent继续收口本批并完成恢复／候选／发行；本文件保存原交接锚与失败证据，不代表任务已结束。已核仍无新R35入口或原B1运行进程，接续前必须核唯一执行人，禁止两个模型并发启动同一盘。最新授权以OWNER_REQUIREMENTS.md为准，下文原分工和阶段记录保留。

Owner明确：Codex完成本批验证、提交推送后，由Gemini接手R35。先读OWNER_REQUIREMENTS.md、AGENTS.md、OPERATIONS_HANDOFF.md、HANDOFF.md，再读本文。本文件只交接实际状态，不授予额外生产操作或重置原验收期限。

本批产品／测试源码为`f14182a1652f98fb6460c9bc33dd2a20552e6b11`，已原子推main和工作分支并核完整SHA；后续只有交接记录更新。[同提交CI 47132492232](https://github.com/masta-lee/mastaincus/actions/runs/47132492232)已终态30/30成功，Tiny Cloud两架构在原条件和期限下通过。[同提交预览47134301023](https://github.com/masta-lee/mastaincus/actions/runs/47134301023)已终态16项必需成功／1项ARM旧worker回滚验收失败／Release skipped；双首装通过，但未放行新候选或正式发行。R35接续归Gemini，Codex没有启动它。

### 新候选的发版阻碍

固定失败job为144358426084（arm64／rollback／legacy）。原v1.8.14包校验、80项Linux归一化控制及旧版基线通过；回滚场景的`verify:production`退出70是预定故障注入。日志随后记录`Auto rollback completed successfully`及旧后端health ready。实际未通过项是`scripts/smoke-legacy-online-upgrade.mjs:106`的`hasCompletedRepositoryStartup(snapshot)`断言，未留下断言所用的D-Bus执行字段，完整回滚／身份验收没有继续完成。

不能把此前基线curl 502或已恢复health作为这个断言的根因或通过证据。下一步需取实际ActiveState／SubState、InvocationID／MainPID、ExecMainStartTimestampMonotonic／ActiveEnterTimestampMonotonic及ExecStartPost的pid／退出状态／起止时间；核清是尚未结束的启动、被daemon-reload清掉的执行字段还是实际失败。保留现有完整启动／有绑定的历史回执判定，不能只凭health接受、放宽期限或重新seal标绿。

完整失败日志仅在`C:/Users/adminuser/.codex/private/payincus/security-fix-20261203/preview-f14182a1-job144358426084.private.log`，29652B／SHA256 `eefb751b985840da083d7d78b0a1ca81ae87ae520bfe021291b5db13665141d8`。本批未进一步改产品或此测试判定，未执行包独审。包独审启动器已仅绑定f141源码／47134301023预览／47132492232 CI，保留在`logs/mastaincus-named-f14182a1-independent-artifacts/`，尚未执行prepare／control／下载或审包。

## 本批代码

UTC修复已经以 `63e42d17b371190e5dcb42c739ec9bbfe86e2d1e` 原子推送main和工作分支。CI 47110270256已终态29项成功、1项失败，唯一失败为Pool delivery and deletion integration (3)中的登录刷新浏览器夹具；双架构预览47110879756已17必需成功、Release skipped，实际包独审尚未执行。

链接批处理和浏览器夹具已以`f718eb330d1f9973da4e7432640b911ec5841320`原子推送main及`codex/financial-integrity-audit`，两个远端完整SHA均已核对。同提交[CI 47129344081](https://github.com/masta-lee/mastaincus/actions/runs/47129344081)已终态29成功／1失败，原失败的登录刷新步骤已通过；[双架构预览47129516582](https://github.com/masta-lee/mastaincus/actions/runs/47129516582)已终态17必需成功／Release skipped，实际包未独审。该轮Tiny Cloud失败保留，随后仅补测试诊断并保存f14182a1。

该CI的Alpine 3.21 Tiny Cloud原生任务144334443422已失败于DNS修复后的组合检查，原日志只保留命令返回1，尚不足以判断是resolver工具／dhcpcd状态／nameserver或外部解析失败。完整日志114375B／SHA256 `24f4bfea8636fe792514041f8ca66517e5217d820a9d4711d1b638aed825fe36`保存在仓库外`security-fix-20261203/ci-f718eb33-job144334443422.private.log`。后续仅为该原生测试补末尾4KiB脱敏输出和固定无凭据DNS检查的执行跟踪，原断言、15秒命令期限及8秒解析期限保持。server类型和交付守卫已自然exit 0；该测试诊断不等于DNS根因已修复。

已提交的两个小批修复：

- `deploy/incudal-online-task.sh.example` 将逐链接readlink改为GNU readlink的NUL批处理。原两次完整SHA、精确链接清单、外部链接拒绝及共享.env例外保持；批处理捕获退出状态，完整输出后仍返回失败的生产者也必须拒绝。
- 原完整helper `5ab311eb30e4eff76c6f1fd96939f73bc7315fce9b695a5c10c517d7be4dcf23` 保存于 `scripts/fixtures/recovery-pre-batch-root-helper.sh`。安装器增加该精确历史pin，保留原2c／15fd和a241规则；只有完整已知的较新launcher及逐字节相同的受保护secure copy可在回退时保留，反向降级拒绝。a241仍必须先认证原seal，不获pre-seal豁免。
- `scripts/fixtures/auth-refresh/main.js` 的请求准入观察改为同时观察实际HTTP和refresh；原3秒期限不变。原客户端5秒refresh冷却合法地直接发送请求，旧夹具只等新refresh会超时。新增真实同文档冷却回归已先在旧夹具复现同一超时，再在修正后通过。客户／管理员API实现未改。

当前新helper完整SHA256：`c2a63020a260a24eeae8a1cd583c422a4918e3cd2365e62df8dd339989ed9ea4`。

## 当前验证

- UTC：server类型／完整构建、备份／资金／启动／恢复中断守卫及ARM真实PG 8场景通过。
- 本批：ARM私有RAM／网络／PID namespace中，链接与共享环境23项、启动归一化63场景均零skip自然exit 0；原后端／PG PID及身份文件保持。原正式15fd可选整包矩阵已随预览的80项Linux控制通过；f141完整ARM旧worker回滚验收仍未通过。
- 完整登录刷新浏览器回归自然exit 0，包含28个失效预刷新回执、双入口重试、跨账户／会话／角色与冷却期直接准入。
- 仓库来源守卫、前端路由守卫、平台备份守卫、安全修复守卫及两个Bash源码语法检查均通过。
- `scripts/test-install-panel-guards.sh`已自然exit 0；其中坏SHA、不安全tar及缺失helper为预期拒绝控制。
- `test:system-update-guards`已自然exit 0；实际Bash／dotenv环境矩阵193场景、原可信回滚及下载故障控制通过。Windows链接权限和进程组终止的原平台限制仍由Linux CI／原生验证覆盖。
- 曾误调用不存在的`test:system-security-fix-guards`，pnpm虽返回0但没有执行脚本，不计作证据；正确的`security-repair-guards`已通过。
- 原始工具结果在 `logs/security-fix-20261203/`；f141源码CI已30/30，预览失败与实际签名包独审待办见本文顶部，不能用63e42d17旧预览代替新helper的包。

## 原B1交接停止锚

截至Codex交接，已逐份核原36次历史started回执及R34的新回执，真实累计37次，原工作盘35次（包含最初一次及34次standalone）。以下为R35接续所用的原停止锚；Gemini后续启动及结果应另记，不从旧锚推断新状态。R35未由Codex派生或启动。

| 项目 | 实际值 |
|---|---|
| 最新作用域 | `3c73c094669a439bacf94d0de58481c8`，R34 |
| bootId | `43811333-4d36-4113-b0ef-2732328845e7` |
| 已退出QEMU | PID5152，creation `134407528691358497` |
| 停止 | normalGuestShutdownConfirmed=true，qemuExitCode=0，forced=false，端口已释放 |
| 最新盘 | 8894152704 B；SHA256 `76eca90ec3e950efa90675f727ebe90421b2a3d67babd9358ecda832045ce73b` |
| 原NTFS FileID | `f02b020000000f000000000000000000`，保持 |
| 恢复结果 | `failed / manual_recovery_required / OSS_BACKEND_SERVICE_FAILED` |
| journal／hold | `protected_start`；hold存在且绑定原restore |
| 原应用及备份 | 同版 `v1.8.14-test.a241daf`、完整a241daf2196dcdd1ca2d2475c856c9701a54f61d、真实3116保持 |

盘和收口材料仅在仓库外：

- `C:/Users/adminuser/.codex/private/payincus/security-b1-firstboot-6e15084184674be0bda1ce2fbd8eff23/disk.qcow2`
- 上述目录的 `standalone-continuation-3c73c094669a439bacf94d0de58481c8/`
- `C:/Users/adminuser/.codex/private/payincus/security-b1-recovery-host-3c73c094669a439bacf94d0de58481c8/`

`logs/security-b1-recovery-20261203-r34/reviewed/ENTRY.json`已消费；它的current-stopped-disk.json仍绑定执行前R33盘，不能当当前R34盘直接运行。先沿R34正常停止和原37份记录建立新绑定，再审R35入口；新启动最多一次，不重计37次或原72h。

## 启动失败与下一步

R34已完成原preview、原数据恢复及hold／recovery-operator落盘。R32离线安全巡检占锁的问题已在R34的隔离前停止timer／service并核flock，再于安装工具后复核。不得重复把本轮启动失败归到已解决的旧占锁。

Codex用journalctl在ARM私有RAM namespace解码原停止盘已捕获的system.journal，同boot1874条记录完整读取；原始输出仅留私有目录。服务06:52:53 UTC开始受保护启动，06:54:27 UTC收口时控制进程TERM退出。没有得到足够执行身份证据确定卡住的具体子程序；链接批处理是已验证的候选优化，尚未证明它已解决原B1启动。

私有解码：`C:/Users/adminuser/.codex/private/payincus/security-fix-20261203/r34-current-boot-eof-r2.private.jsonl`；安全摘要 `logs/security-fix-20261203/r34-systemd-failure-summary.json`。Gemini本轮自己的停止盘解码也应保留并作为对照。

接续要点：核最新停止盘和原失败；核新helper的实际可信候选；保持a241原应用／worker／seal、原管理和财务身份。先取得启动前控制进程的真实身份／耗时，再验证完整原恢复与金额／权限／身份。当前源码f92之后按实际systemd预算等待，原a241的service调用仍为90秒，两版本需分别说明；本批未修改任一等待预算。

保持recoveryHeld及客户／资金保护，不以删除hold、改旧version／manifest、重seal、改客户数据或放宽身份使结果变绿。原72h为2026-11-27T09:05:07.355Z至2026-11-30T09:05:07.355Z，失败事实保持。生产／DNS／秘密轮换、209台SSH范围和两个OCIWorker保护目录的原边界保持。独立QEMU14180仍属其他用途。
