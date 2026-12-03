# 自动维护发布资格与恢复接续

日期：2026-12-04（北京时间）。本批继续 owner 的修复、验证、可信候选热更新及正式发行要求。下文区分源码资格、候选验证和部署；本批尚未正式发行。

## E03：发布开关

`scripts/system-security-inventory.py` 的发布常量由 `False` 改为 `True`。该文件只变更这一布尔值，437559 字节的新内容 SHA256 为 `c813626528512eac8b553a8f33815543a38c1175e69cdcb96be8492aad62192e`；反向还原这一常量后，完整 SHA256 仍是原已审的 `77d25503fb421ec960a27532af4a66499bf9e8b4a198c62e6c44b74604ba87de`。函数、维护锁、恢复保护、签名、系统版本、备份和服务激活边界均保持。

开启依据是原 d674db13 完整预览 [47179275830](https://github.com/masta-lee/mastaincus/actions/runs/47179275830) 的两次真实首装，已逐项读取其终态日志：

| 架构 | 固定 job | 自动入口与保护结果 |
|---|---:|---|
| AMD64 | 144521657753 | 原 `--maintain`、自然 timer、自然重复、恢复 hold 拒绝、坏完成回执拒绝、两份真实 dump、配置/身份/资金保持；共享 PostgreSQL 重启数为 0 |
| ARM64 | 144521658002 | 同上，完整验证成功 |

这两次测试将原关闭源码的唯一编译常量设为开启；当前开启源码经 `test-automatic-worker-controls.py` 核验，编译代码与实际开启源码完全相同。该自然 timer 场景使用相同库字节制造已加载映射失效，不声称进行了自动 APT 包升级。签名包事务、重启和原数据库故障恢复另沿用 [47017448570](https://github.com/masta-lee/mastaincus/actions/runs/47017448570) / [47017453325](https://github.com/masta-lee/mastaincus/actions/runs/47017453325) 的实际证据；对应产品源码与本批除发布常量之外完整相同。

新签名候选 [47212628482](https://github.com/masta-lee/mastaincus/actions/runs/47212628482)（源码 `6ece4ade86daa65f32277899b0544c4368c9d84d`）已终态 17 个必需任务全部成功，Release 预期 skipped。固定首装 job 144641640725 / 144641640218 均确认 `sourceGate=true`、`onlyTestCompiledConstant=false`，完整激活、自然 timer、重复执行、hold 拒绝、坏完成回执拒绝、两份真实 dump 与配置/身份/资金保持通过，共享 PostgreSQL 重启数为 0。它是新包实际开启源码的证据，不代表生产部署。

## E04：实际回滚后的再次事务

原 [47017457874](https://github.com/masta-lee/mastaincus/actions/runs/47017457874) 已完成双架构实际启动及两类回滚，固定客机是 Alpine 3.24.3 / linux-virt / GRUB。原测试结束在回滚后，尚缺实际回滚后的再次更新。

本批在原流程之后增加再次准备、原单次重启门禁和真实候选内核启动。原回退只读 FAT 启动介质在下次客机请求重启时让该 QEMU 自然退出，再用同一根盘及原固件状态启动已写入的候选；不修改 uname、原身份或原内核程序。保留 59 秒请求、原准备/回滚重试次数、150 秒正常 QEMU 收口及原 110 分钟运行上限。

限定 JSON 回执须核两份不同的真实回滚事务、原身份、回滚后的启动 ID、新事务、候选内核及精确 branch/flavor/bootloader/architecture，并保存至 Actions artifact。计划哈希及已安装版本可因不同事务正常变化；每个事务仍保持自身原请求和计划。

新原生运行 [47212635936](https://github.com/masta-lee/mastaincus/actions/runs/47212635936) 已终态成功，固定 AMD64 job 144633810821、ARM64 job 144633811389 均通过；未选择的独立备份隔离 job 预期 skipped。两份限定 artifact 的实际 ZIP、API digest/size、单个 JSON、完整 head、启动 ID、原身份、两个回滚事务及再次事务已独立核验。每架构真实 boot 为 5 次，QEMU start 为 4 次；实际候选内核为 `6.18.66-0-virt`，包版本 `6.18.66-r0`。

| 架构 | ZIP SHA256 | 原生组合 |
|---|---|---|
| AMD64 | `f7dc40e98eac64b4060d147150536ca08952ce37e4230ff0e74be75ad823bb53` | `alpine-kernel-patch-v1:3.24:linux-virt:grub:x86_64` |
| ARM64 | `39c3cc0d1cd742e5a73a6ab01ef05d82036d0c3902208ca23796454e167c7491` | `alpine-kernel-patch-v1:3.24:linux-virt:grub:aarch64` |

随后经原主控和逐台原 SSH pin 的管理路径，只读检查 208 台宿主；206 台 AMD64、2 台 ARM64 全部属于 Alpine 3.24 / linux-virt / GRUB，无失败。探针 SHA256 `0c98c9329065bcbdd757f2824815727eec0a7582dcca76cb3e1bf8f38e53301f`，只读清单 SHA256 `1a9907fe92b8f18ef871e7537c926bd452436ff5849aeea264f26b45552159c5`。没有安装包、重启、修改配置或操作客户。

源码许可只开放上述两个精确组合。新增 24 个分支/风味/引导器/架构组合检查及非 available/未知架构反控制；其它组合继续要求原生验收。原 Python 内核模板、维护权限、空宿主门禁、身份、客户、单次重启和回滚流程保持；最终同来源 CI/预览和实际部署仍需跟进。

## 本地验证

- 后端 type-check 自然通过。
- 系统安全规划 304 项通过，79 项 Linux 专用在 Windows 明确跳过。
- 自动执行器 29 项通过，无跳过；含实际开启源码无编译布尔覆盖的检查。
- 主控运行维护 163 项通过，9 项平台专用跳过；原八阶段及全部原执行/观察期限的 AST 保持，仅精确核发布常量演进。
- 内核 328 项通过，128 项 Linux 专用跳过；新增回滚后再次事务的身份、版本、请求及启动反控制。
- 完整升级守卫自然通过；实际 Bash/dotenv 193 场景通过，下载、回退、恢复观察及子进程边界通过。
- `test:security-repair-guards` 自然通过；Python / Bash / YAML 校验通过。
- 精确内核许可修改后，后端 type-check、24 组合及状态/未知架构反控制、328 项 Python 内核测试自然 0（128 Linux 专用 skip）；通过正式总入口限定执行关联 `security-hardening-guards`，12 秒自然 0，1/1 实际执行。

上述跳过由原 Linux CI/双架构原生环境承担；不计作 Windows 实机通过。

## S11：保留失败后的接续

R35 初始化顺序失败保留。R36 的 `restrict=on` 不发默认 DHCP 路由，旧资格检查因此拒绝；R36 正常关机，累计 39 次。R37 已在 608.064 秒内完成原 OS/SSH pin/新鲜 conntrack 资格，随后被实际恢复入口中漏改的重复默认路由检查拒绝；根失败 `B1_RECOVERY_BOUND_BOOT_CHANGED`，不是观测到启动身份变化。R37 的 actor/QEMU 均自然 0，正常关机，无 forced，端口释放；累计 40 次，尚未建立恢复 context 或进行恢复动作。

R37 停止盘为 8899395584 字节 / SHA256 `7ed5e17557f6898e62fb92c9179f77c69bfaf5f4c2658b9505dec81839375efc`，原 NTFS FileID 保持。R38 作用域 `08cbc3427971458ebbdc408a6ebe93da` 沿此盘接续，完成第 41 次启动；三处实际调用资格统一验证精确的受限单子网，并使 ACK/DROP 回执的对端与原生自环目的 `10.0.2.100:23116` 一致。管理回复继续仅允许原 `10.0.2.2:22`。

R38 在 618.504 秒完成 OS/原 SSH/原探针/新鲜 conntrack 资格，原受保护后端随后在 2.074 秒内健康。九份已审工具上传完成后，实际入口调用不存在的 `Inputs.directory(stage)`，在任何 isolate/restore 动作前抛出 `AttributeError`；完整栈和原失败已保全。actor/QEMU 均自然 0、正常关机、无 forced、端口释放；结束盘 8899461120 字节 / SHA256 `d589ffd53fb1ca295ac00c462f39d5572733dd36fd5307e59237a58500e46cb9`，原 FileID 保持。

R39 作用域 `eb9e5b6fb2ee42ed86488d391b39bdad` 沿此正常停止盘接续。目录调用改用原生 `sources.api.directory`；已存在的两份固定探针以原完整 SHA/大小/root 权限/身份/本 boot 只读核验复用，仍保原 exclusive upload，不覆盖旧文件。六项资格/来源控制、原失败复现/完整两动作路径/坏探针拒绝/原接口检查/实际私有目录创建共五项控制通过；原生停止守卫 63.009 秒自然 0，453 份私有回执与 210 份历史来源已 pin，无整盘重 hash。prepare SHA256 `e946c14c1244e075ed891ab3ef51bb6fb5789cf17626cb86557477c7281fbc21`，实际 06:49:24 启动，累计 42 次。尚在资格等待，不能将模拟动作控制或启动回执当真实恢复通过。

原 a241 应用、3116、资金/权限/身份、hold、R34 原任务/失败及原 72h 起止保持；不得删除 hold、手改 journal/result 或重 seal 旧包。

## 本批执行错误与纠正

1. R37 只修改了外层资格，遗漏实际恢复入口的重复资格，造成一次真实失败。保留全部原始失败、结束盘及第 40 次启动；增加直接执行两份根资格函数的实际 R37 正反控制，并查所有调用路径的网络谓词和自环对端，未经控制不得再启动。
2. R38 历史检查点模块使用当前 packet 的相对停止锚，原生停止守卫在任何 prepare/开机前拒绝。固定为原 R37 packet 的绝对历史路径，保留旧提案，同作用域纠正，不消费新启动。
3. 一次安全修复守卫名写错，pnpm 对不存在脚本返回 0。该返回未记为守卫通过；读取 `server/package.json` 后执行真实 `test:security-repair-guards` 并核自然 0。以后先核真实脚本键，不以 pnpm 的缺脚本退出码作为测试证据。

原始日志、连接资料、备份与完整运行记录仅保存在仓库外私有目录。原 72h 已失败、真实 OSS/公网灾备及整机可信重建的未验收范围继续保留；软件候选通过不代表所有宿主已恢复可信。

## 6ece4ade 云端检查纠正

已推源码 `6ece4ade86daa65f32277899b0544c4368c9d84d`。源码 CI [47212490811](https://github.com/masta-lee/mastaincus/actions/runs/47212490811) 的固定 job 144633284828 在 Linux 原生回执测试失败；新开启策略会按原 `persist` 逻辑将待激活项目安排在五分钟后重试，旧测试错误要求已过期截止不变。Windows 的该原生方法跳过，不能把本地304通过当此方法已验。

产品不变。本批仅使该方法分别检验关闭与开启，冻结时钟并断言实际策略的精确截止、原权限、pending 项目和计划保持。原 pin ARM 的真实隔离 RAM 单方法（两个布尔分支）自然 0；原后端／PostgreSQL PID保持，零服务动作／零新VM启动。304本机专项再次自然0，79平台skip保留。

原 CI [47212490811](https://github.com/masta-lee/mastaincus/actions/runs/47212490811) 最终为 28 成功、1 失败、1 传递 skipped，原失败保留。纠正测试后的 `12c12f15aee1aa475a57e57259811e3aa5a201b2` 对应 CI [47215660726](https://github.com/masta-lee/mastaincus/actions/runs/47215660726) 已终态 30/30 成功。6ece 候选预览与原生内核结果见上；它们和 12c 源码 CI 分别记录，最终许可修改仍需同一提交重新验证。

本轮另一次直接执行 `test:security-hardening-guards` 因没有 DATABASE_URL 在模块初始化阶段退出；未计作通过。仓库正式总入口会为纯守卫补占位 URL，后续使用该入口的限定专项，不连接真实数据库。停止盘 capture 派生中两个重复字段的数量断言曾拒绝，且一次错误继续调用尚未生成的文件；均在开机前发生。已按精确的两处字段映射纠正，串行入口逐步核退出码，原盘/预算不消费启动。
