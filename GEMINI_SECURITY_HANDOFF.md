# Gemini 接手：安全 20 项、系统维护与完整备份恢复

Owner最新安排：Codex本批链接批处理／浏览器夹具验证提交后，R35由Gemini接手。专用入口为[GEMINI_R35_HANDOFF.md](GEMINI_R35_HANDOFF.md)，包含最新R34正常停止盘、37份真实启动回执、已验证源码和待验候选；下文历史状态保留。

2026-12-03复核补记：今天新增3cecce56／b7182a78两笔修复，当前本地及远端main为b7182a78；源码CI30/30、3cecce56双架构预览17必需、双包独审、E03双架构Debian恢复演练和E04双架构内核实际启动／回滚均已成功。本地163／327测试均exit0；原B1最新R34正常停止但恢复仍以OSS_BACKEND_SERVICE_FAILED停在protected_start，hold保持，尚未完成S11。另已复现连接地址options覆盖UTC的配置漏项。最新证据与验证边界见[12月3日修复复核](docs/gemini-fix-review-2026-12-03.md)；下文12月2日交接及失败记录完整保留，不能用旧HEAD／R31状态代替最新结果。

更新：2026-12-02；本次状态取证截至 13:56:58 UTC。Owner 本次要求“写个交接本来，我给gemini看看”。已收口本轮运行中的程序，不再新增实现、启动演练或派发 CI。交接不是安全验收完成。

**先读 OWNER_REQUIREMENTS.md，再读 AGENTS.md、OPERATIONS_HANDOFF.md、HANDOFF.md 和本文。本文是当前交接；11 月 30 日的旧交接已完整归档，不能按旧 HEAD、R24 或“在途”文字接手。**

## 1. 先看当前结论

- 原安全清单仍是 **17/20 项已有源码与对应验证；S11、E03、E04 三项未闭环**。没有新的正式发行或生产部署。
- 当前本地 HEAD、远端 main 和工作分支为 **7e26ec8d5912ecf575d1545c8381f8b0af041fe4**，分支 codex/financial-integrity-audit，唯一公开仓库 masta-lee/mastaincus。
- 该提交源码 CI 46877842689 已 **30/30 成功**。具名预览 46877898679 第二轮 **16 个必需任务成功、1 个失败，Release skipped**；不是预览通过。
- 本轮留下 **4 个未提交测试／演练文件改动**，另有交接文档。E04 的 14 项本地专项通过；E03 当前完整测试 **163 项，2 failures、5 errors、9 skipped，退出 1**，不能提交为已验证修复。
- 原 B1 最新是 **R31，第 34 次实际启动后已正常关机**。完整组件核验程序自然成功，但未满足原 25 秒调度余量；未进入本轮隔离、新工具安装、3116 读取或数据库置换。**没有第 35 次启动，没有本轮 B1 在运行。**
- 新 ARM 机器已用于原生文件、签名和完整恢复工具主流程的隔离控制。原 Debian 13／aarch64、项目 v1.7.4、原面板／PG／身份保全。**12 项恢复工具主流程通过不等于 ARM 完整恢复、真实 systemd 重载或灾备完成。**

## 2. 目标、授权和不可改变的边界

首要目标仍是：A 单机同时为唯一主控和管理网关，A 整机完全失联后，B 全新安装并从真实 OSS 恢复，原宿主自动重连 B，客户实例、网络、身份及账目保持正确；管理网关 UI 完整、简单，本机不填本机 SSH。

现有授权允许分批修源码、完成对应验证后提交推送及同提交 CI、使用原专用测试环境，最后按完整验收门槛进行可信候选热更新和条件式发行。后续模型按 Owner 最新指示继续，交接建议不授予额外权限。

必须保持：

- 不直接补生产源码／配置，不代生产还原、DNS、客户停删／重建、退款或凭据轮换；不重新 seal、改旧 manifest／version／tag 来通过门禁。
- 私有业务后端只能有一个 Node 实例。客户磁盘不在面板数据库备份中，不能借恢复覆盖客户磁盘或重置身份／账期。
- 保留 recoveryHeld、付款／续费／退款对账、原平台／WireGuard／SSH／Incus 身份和全部失败。不能人工清绿。
- 不扩大原 25／30／180 秒恢复限制、55／59 秒管理通道、12 请求／20 秒 before-source、128KiB 内核源码／64KiB 配套源码限制。
- **C:/ociworker 和 C:/OCIWorker-dist 及其内容绝对不能删除、移动、改名或修改。** 不做 git reset、checkout --、clean 或删除无关未跟踪文件。
- 原恢复 72h：2026-11-27T09:05:07.355Z 至 2026-11-30T09:05:07.355Z，已失败／未完成。新作用域、换机器、清理或交接均不能重计或写成已通过。

本阶段生产未配置阿里 OSS；B1 是真实主控备份保存本机后，在隔离测试环境恢复。实际公网 DNS 更新权限未提供，A 整机失联／公网切换要另验，不能用本机隔离夹具冒充。

正式版仍 v1.8.14，配套正式 Agent v1.0.16。历史主控部署证据在 docs/security-urgent-controller-update-2026-11-28.md；本轮没有重新核线上最新版本，不能把历史版本写成当前实读。

## 3. 未提交改动：现在先审这些

| 文件 | 改动 | 验证与缺口 |
| --- | --- | --- |
| scripts/test-host-kernel-boot-native.sh | 原准备续接只允许独立 preparation.json，不接受同请求已进入主 journal 的 packages-installed／boot-staged 等阶段；现在限定同完整 identity、同 plan、已验证 journal 和原 prepareHash 来源后允许续接 | 14 项本地 Python 专项通过；仍最多六次原 59 秒调用。没有新 ARM 14 项实跑、没有本批完整内核 CI |
| scripts/test-host-kernel-maintenance.py | 两个新增控制：同当前事务续接、身份／计划／阶段／未知 hash 漂移拒绝 | 专项通过；完整套尚未跑。原完整套 325 项是上一批来源结果，不是当前改动结果 |
| scripts/controller-runtime-transaction.py | SIGKILL 后原轮询调用只接受稳定状态的产品 execution validator，遇到正常 deactivating 立即失败；新增只读停止观察器，限定原 invocation、PID／执行时间和原 20 秒窗口，稳定结束后再交原 validator | 当前完整测试未过，尚未实机验证；产品 scripts/system-security-inventory.py 没有修改 |
| scripts/test-controller-runtime-lab.py | 七个停止观察控制，涵盖过渡、异常重启／身份、坏原生字段、期限和产品保持拒绝过渡状态 | 新类未列失败；完整套的旧 FaultCheckpointTests 有 2 failures／5 errors，必须先处理 |

本地完整测试已自然结束：

~~~powershell
& 'C:/Users/adminuser/AppData/Local/Programs/Python/Python314/python.exe' -I -B -X utf8 scripts/test-controller-runtime-lab.py
# 163 tests / 43.720s / failures=2 / errors=5 / skipped=9 / exit 1
~~~

主要失败在 controller-runtime-transaction.py:261：旧 FaultCheckpointTests 的 module.command 夹具没有提供新 systemctl show 的原生字符串，先触发 PG_FAULT_NATIVE_STATE_INVALID，遮住后续原 KeyError／客户端拒绝控制。

**不要只改断言让它绿。** 先审测试夹具，再核新停止观察器的 invocation／PID／时间约束及稳定态结果。还要检查新加 saved(...fault-pg-stop-observation...) 是否只是诊断：若只是诊断，写失败不得改变原流程或替换原业务异常；旧 progress 写失败守卫必须保持。

本次完整测试 stdout 没有单独落成完整日志文件；结果和报错在本会话工具输出中。不要称它已有完整文件日志。

所有新补丁尚未完成对应全量、ARM 原生、类型／来源守卫、同提交 CI，因此没有提交推送。已提交的 7e26 批次与这些本地改动分开。

## 4. S11／原 B1：最新正常停止锚

最新 **R31**，作用域 2380b701fea74a428229a508145b780f：

| 项目 | 当前值 |
| --- | --- |
| 实际累计启动 | 34；没有第 35 次 |
| 原 QEMU | PID 3104，creation 134406901895255306，已退出 |
| 本轮 bootId | adec544a-e01f-441c-a591-96b5aa16f645 |
| 最新盘大小／SHA | 8759083008 B；6c2800f183c65d210aff6ed0b8e52f9ab8c4a72c36abe33ced240ddc19954613 |
| 原 NTFS FileID | f02b020000000f000000000000000000，原创建身份保持 |
| cleanup SHA | a540142daa1622e80f636e83fc191f7a7ccc92d9f0f393870b964f98d0b8013b |
| started SHA | 3ed48001854094fcb826702b7dbdd9160fe484469048a17897f30cfc7e3364ba |
| context SHA | 857e0bd8dda3493b0ae6c5d8a34b85398e357fde4e15fdb084b8a533ba16a16d |
| settlement SHA | 60a3407a8839a6476842ff63700f18161c894607e29380d25c3d8ba3f6c31e81 |
| verifier stderr | 995 B；0646c762a3f2fcbc7c31b660bc8c3e96c66d694c1530520e6881a31d02f20cea |

actor 自然 0、QEMU 正常关机自然 0、forced=false、端口释放，原 key／seed／准备及磁盘创建身份保持。旧 QEMU 14180 属于别的用途，不能误杀。

盘和最新私有收口资料：

- C:/Users/adminuser/.codex/private/payincus/security-b1-firstboot-6e15084184674be0bda1ce2fbd8eff23/disk.qcow2
- 上述目录下 standalone-continuation-2380b701fea74a428229a508145b780f/
- C:/Users/adminuser/.codex/private/payincus/security-b1-recovery-host-2380b701fea74a428229a508145b780f/

**logs/security-b1-recovery-20261202-r31/reviewed/ENTRY.json 是已消费的执行入口，不能再运行其中 --run 命令。** 它的 current-stopped-disk.json 指向执行前 R30 停止盘，不是现在 R31 停止盘。任何新执行必须先绑定最新 R31 停止、34 次历史和具体失败，再独立审新作用域／预算。

### 4.1 R31 实际失败和最先要做的事

prefix 成功，原 pin SSH 第 13 次在 96.473 秒认证成功。之后原完整组件 verifier 程序自然 0，确认两架构 original components、verified=true、canWrite=false；计时门槛失败：

**B1_ORIGINAL_ENROLLMENT_BUDGET_NOT_READY**

本地原调用源码是 logs/security-b1-same-version-20261128-r2/guest-caller.py:365–377：

- 执行原 APP/scripts/enroll-gateway-controller.py --verify。
- 测量调用 timeout=180。
- 原产品 worker timeout=30。
- 必须 elapsedSeconds < 25 才 readyWithSchedulingMargin=true。
- 原调用先写 verifier-timing.private.json，再检查时间。

**具体 elapsedSeconds 尚未从最新停止盘取证，不要猜时间、放宽 25 秒或直接再开第 35 次。**

下一步先只读原停止盘的小材料，预期目标：

/root/security-b1-3116/actions/recovery-2380b701fea74a428229a508145b780f/verifier/verifier-timing.private.json

Caller.stage=actions/action，Caller.write 在其下落文件。先核最新正常停止／PID／creation／FileID／事实，再用原纯 Python NTFS／QCOW2／ext4 只读工具获取计时和相关摘要；无需启动 VM、挂载、修复、解密备份或再 hash 整个盘。

现成读取器：

- logs/security-b1-recovery-20261202-r29/read-stopped-worker.py
- logs/security-b1-recovery-20261202-r30/read-stopped-tools.py
- logs/security-b1-recovery-20261202-r31/read-stopped-authority.py
- logs/security-kernel-native3261-disk-inspect.py

这些现成入口分别绑定旧 R29／R30。尤其 r31/read-stopped-authority.py 仍绑定 R30，**不能原样运行后把旧证据说成 R31**。应派生新只读入口，保原完整 reader SHA 和拒绝边界，绑定最新 R31 收口。

### 4.2 R30 安装拒绝已查清，修正还没在原 B1 真正执行

原备份 3116 必须先同版恢复：

- 原应用 v1.8.14-test.a241daf。
- 原完整来源 a241daf2196dcdd1ca2d2475c856c9701a54f61d。
- APP /opt/incudal/releases/security-b1-a241-restore-test。
- 原应用助手 9a12a1a9b680ba2b86d6d232f24962aae1dea7bee6c3a93af6f4292f3007e77c。

R30 原工具错误读取 version.json 的 sourceCommit。真实旧版本只有 gitCommit=a241daf2196d；版本文件 269B，SHA c10e47c3ad9a0d8167a5bde38f4ad9bde7a5342884692c8993328288caa46c33。原管理 SSH 密钥尚不存在，旧工具还错误地要求它必须存在。

修正工具：

logs/security-b1-recovery-20261202-r31/install-verified-recovery-tools.py

SHA：130e6376e1feb6fd025e0e9964d87783c5f8c1725d92c82913c8f6a8c3112d4c。

它用原完整 component-authority.mjs（SHA8b68e27b...）、原发行公钥和双签名清单认证完整 40 位来源；短 gitCommit 不单独授予安装。密钥存在或原本不存在均保持原状态，链接／坏权限仍拒绝。原应用、worker、seal、版本和身份不改。

原公共材料由正常停止盘导出，报告 SHA711395038a90cfc8f603e32145d64da0096308d53a7680a341526e19c0482f35；没有读凭据或 backup 正文。完整主流程在新 ARM 私有 mount namespace 控制中真正执行原／新 Python main、实际候选安装器和归一化程序，12 场景／零 skip／3.225 秒通过。只替身 daemon-reload，没有真正重载原面板服务。

结果 logs/security-b1-recovery-20261202-r31/NEW_ARM_RECOVERY_TOOLS_MAIN_R2.json；私有 result SHA e7857878db720e3e2373314cdca1a54b5fec9253dc942fa71f5bbae1aaaad424，实际原面板／PG／软件／网络／身份八组保护一致。

R31 在这个工具运行之前就因计时门槛失败。因此不能说修正已在原 B1 安装、生效或完整恢复成功。

3116 不是“历史上从未读取”：R27／R29 先前已经读过原上传材料、解密／临时整库和资金核验并进入过原 worker 失败路径。本轮 R30／R31 未继续读备份／置换数据库；原已上传输入必须保留，不重打包或重传来抹掉历史。

## 5. E03：新日志已经定位到故障停止轮询

本轮用已独审 6dd 候选 46859077222，调用器是 7e26，身份必须分开记录：

| 架构／run | 固定 job | 完整日志／SHA |
| --- | --- | --- |
| AMD 46883393575 | 143468119742 | 53330B；0af95d550364c3e491c0fe1821b3a303116ce0e78bdc4287e1a8bdaaf17abd3a |
| ARM 46883403728 | 143468141383 | 51947B；872b70bad2b655d9b4d0b217cb592975176ae8cd4c3a3416686f633ec873acb2 |

两架构均在 database／FAULT_KILL_BEFORE 后以 SYSTEM_SECURITY_DATABASE_PROCESS_CHANGED_L2035 失败。

查看源码可以确认：旧 fault() 已发 systemctl kill，然后轮询 runtime_boot_database_execution()；最后只看到 KILL_BEFORE 不能推断没发 kill。该产品方法转交稳定态 validator，故意不接受 deactivating。演练却在杀进程后用它立即读取，导致正常过渡被判失败。

当前本地改动只修演练观察器，**没有放宽产品执行身份 validator**。要保原 invocation／PID／出生时间、原 20 秒／0.25 秒轮询，稳定失败／无 PID 才确认；未知新启动、身份漂移必须立即拒绝。

先完成第 3 节的旧夹具、异常保留和对应测试；再用原 ARM 测机验证真实 systemd 停止过渡及保护，最后同提交双架构完整 Debian 八阶段。不要把观察器的七个控制当作数据库灾备已闭环。

## 6. E04：备份阶段与当前事务续接条件漏分支

7e26 的 kernel run 46877907584：AMD 完整启动／两类回滚成功；ARM job143448872190失败，完整日志65875B，SHA8d7280444167dab8e65222d99f65ea962d5b0e73fbddee7fef1a11f01f1addea。

本次失败在 pre-rollback 的 prepare：copy_modules:785 和 stage_boot:2105 的 current_request 报 HARDENING_REQUEST_EXPIRED。不是新增 rollback 续接的完成验证。

原 owned_preparation_retry() 只允许独立 preparation.json 的 prepared-artifacts，并拒绝同请求的主 kernel-maintenance.json。实际已推进 packages-installed／boot-staged 后的合法原事务不能续接。当前本地补了这个同 identity／同 plan 的分支；仍保持完整原 reader、未知错误拒绝、原 hash 来源和最多六次 59 秒调用。

14 项专项在 **Windows Python 3.14** 执行自然 0，0.428 秒；不是新的 ARM 原生 14 项，也不是新的完整 kernel 实启。上一批 ARM 原生 12 项属于7e26提交前的不同来源控制。

两产品模板本轮未修改：server/templates/host-kernel-maintenance.py 和 server/templates/host-security-maintenance.py。不要为让 TCG 变绿改 gzip、内核／客户配置、跳过完整 hash 或扩大 wire／mkinitfs 时限。

下一步审当前 diff，跑完整 kernel 控制与原生 ARM 控制，保存批次后派发同提交 kernel workflow，跟到双架构实际原内核／候选启动及两类回滚终态。

## 7. 当前 CI、包与预览失败

### 已完整通过并独审的 6dd 候选

来源6ddcae964fe1b5ec1c2fefe290700a7a2c9022f5；CI46859076154 30/30、预览46859077222 17 必需成功、Release skipped；版本v1.8.14-test.6ddcae9。

独审入口 logs/mastaincus-named-6ddcae96-independent-artifacts/completion.json，SHA8a1c936370c8195157f1533d3122e035c762c56f97a0168a21fe662f272aeba1。双包 API ZIP digest、原签名、321 Git 文件、8 ELF、完整 tar 尾块／权限／链接通过；每架构一次 RAM 下载，没有归档落盘。

AMD 221456689B，SHA bbffeb5a768e67aa9d5c76a4e75efbc154ef1d8985c5a4cf26873934a3bc8082。

ARM 220498966B，SHA29766a658933ec693a73de59f3b00292309e17182fc2d883964ac944acd54f26。

### 当前 7e26 预览不能标绿

首轮 ARM Node24.22.3 官方下载 curl56 连接被重置；172817B日志／SHA ad724f0b36279b79efd661899c7e6d2694c98fcfd5ca5b76b8946cdcb8dc36d6已保存。官方 SHASUMS HEAD200后仅请求 --failed续跑；GitHub实际重跑了依赖矩阵，旧失败保留。

第二轮双构建、双首装、九条旧升级成功，AMD rollback/legacy job143471031947失败。日志61763B／SHA bc602d22e596eced6c81f18098b62f2235beadf6cb0bdadbb2d6864527575b4e。

失败断言：actual root startup correction must complete through the loaded backend unit，scripts/smoke-legacy-online-upgrade.mjs:106。日志有 pnpm verify:production exit70；该场景本来注入生产就绪失败，**不能把预期故障注入直接列成新首因**。先审实际 old worker 回滚和启动校正证据、repository-startup-execution-evidence.mjs及对应原生 observer。两次 curl502 后已经继续到 baseline pass，也不要只归因网络。

7e26 包没有做本轮独立完整审计，6dd 的成功不能代替它。当前本地四个源码改动也尚无新提交、CI或包。

## 8. 已知本地执行错误与残留

- 恢复工具主流程首轮夹具 write() 重声明目录，误把700改755，main:169拒绝。原失败证据保留；只修夹具后12项通过。原私有 result SHA82b5322d48d9639c35ee16f0265c58f2a4b12f3f88d2d66c823ff7e602609872。
- 新 ARM 首轮失败夹具 /root/payincus-native-recovery-main-b40e81dc089841b6941439a020c6ec30 仍保留；第二轮自己的文件／namespace 已清理。以后先核无活动进程、与原 intent／输入 SHA一致，保存必要失败证据后精确清理，不能遍历删原项目或保全档案。
- R31本地生成器误选第一个 replace，漏换预算 SHA并叠加旧数字替换；任何 plan／开机前发现，已从原R30实际计数函数精确重建，11控制和只读plan通过。同作用域未重计，错误提案在 logs/security-b1-recovery-20261202-r31/before-local-budget-binding-correction/，不要用那里入口。
- 当前 E03 完整测试未过，旧 FaultCheckpointTests 的原异常保留和写失败纪律还要验；不得称“已全部修复”。
- 原17项、25秒余量、旧72h失败、旧回滚失败和所有未完成公网验收都继续保留。

## 9. 私有资料与执行环境

工作目录C:/payincus，PowerShell，审批never、网络可用。不要传 sandbox_permissions。Python路径：

C:/Users/adminuser/AppData/Local/Programs/Python/Python314/python.exe

凭据只在仓库外：

- C:/Users/adminuser/.codex/private/payincus/TEST_MACHINES.md
- C:/Users/adminuser/.codex/private/payincus/ssh-connections.private.json
- C:/Users/adminuser/.codex/private/payincus/TEST_MACHINES_STATUS.md
- C:/Users/adminuser/.codex/private/payincus/ARM_TEST_MACHINE.md
- C:/Users/adminuser/.codex/private/payincus/ARM_TEST_MACHINE_SSH_PIN.private.json

按既有 pin 认证，不打印、提交或上传这些文件。原前两台测试机不可用，第三台与新增 ARM 用途／保全按私有档案；不要重复问 Owner 已提供的连接资料。

新 ARM：Debian13／aarch64，原项目v1.7.4、0宿主／0客户实例／1用户。没有KVM、QEMU、Docker或nspawn等工具；private mount namespace可用。原安装／数据库／身份已加密保全。连接封装 logs/security-resume-20261202-r3/new-arm-pinned-connection.py；私有Native writer每块≤1MiB，SFTP独占模式用wx。

本轮末没有新增生产操作／正式发行／凭据轮换／其它聊天消息。已启动的本轮QEMU和全量测试全部收口；旧无关QEMU14180别动。

## 10. 建议接手顺序

1. 先读Owner要求、当前git diff和本文，确认无别的模型同时改这四个文件。保留 .taste-skill/、0、logs-temp-hardening-types.txt。
2. 只读取R31 verifier-timing；不要开第35次。按实际耗时、原调用／原守卫定位，保25秒门槛。
3. 优先收尾本地 E03 观察器／旧夹具／异常保持，跑专项和全量；再验 ARM 实际停止过渡。E04新分支跑完整控制及原生ARM。
4. 已验证批次才commit／push；核同完整SHA CI、具名双架构预览、Debian和kernel终态，失败先取证不盲重跑。
5. 原B1沿最新停止锚、原34次历史及可信6dd恢复工具输入继续；新作用域和根审通过后只允许一次启动，仍先同版a241恢复再另验原worker升候选。
6. 原S11／E03／E04、账目／客户／身份及完整验收都通过后，再按授权处理可信目标更新和条件式发行。当前不能跳到这一步。

可先单跑：

~~~powershell
$py='C:/Users/adminuser/AppData/Local/Programs/Python/Python314/python.exe'
& $py -I -B -X utf8 scripts/test-controller-runtime-lab.py OwnedDatabaseFaultStopTests FaultCheckpointTests
& $py -I -B -X utf8 scripts/test-host-kernel-maintenance.py KernelNativePreparationResumeTests KernelNativeRollbackResumeTests
~~~

原20项细表与既有17项证据在 docs/security-audit-2026-11-22.md、docs/security-repair-2026-11-22.md；资金链在 docs/financial-audit-2026-11-22.md。当前范围S01–S10、R12–R15、E01／E02／E05属17项，S11／E03／E04未闭环。不要把源码／CI／包／生产／公网灾备合并统计。

安装／OTA／发行必读 docs/postmortem-v1.8.7-upgrade-2026-11-12.md。旧详细交接完整保存在 docs/archive/handoffs/GEMINI_SECURITY_HANDOFF-through-20261202-before-r31.md，原文SHA7497d97949f5d0ccbe42cd8a99740fc5b562676b9df961f6cfdfd4c853a75d66；旧文件中的HEAD、R24、“在途”和剩余窗口都是历史。

补记Owner问的补丁：原报告说的是OpenSSL11月17日公告、计划12月1日发行，CVE-2026-35190／107493／124709，均Low，目标3.5.10／4.0.4／4.1.1；不是OpenSSH12月1日补丁，也未证明用户机器已更新。原公告 https://openssl-library.org/news/secadv/20261117.txt，保存在 logs/security-resume-20261202-r3/internet-openssh-20261202/。
